const test = require("node:test");
const assert = require("node:assert/strict");
const { chain, ID, fakeProject } = require("./helpers");

const parse = require("../utils/parseLockfile");
const { analyze, evaluateGate } = require("../utils/analyze");
const { queryOsvBatchDetailed } = require("../utils/osvClient");
const { resetKevCache } = require("../utils/threatIntel");
const { toCycloneDx, toSpdx, toCsv, purlFor } = require("../utils/exporters");
const { bumpPackageJson, rangeFor, createFixPullRequest } = require("../utils/githubPr");
const { choosePreferred } = require("../utils/githubManifests");
const Scan = require("../models/Scan");
const Finding = require("../models/Finding");
const Project = require("../models/Project");
const evaluateLicense = require("../utils/licenseEvaluator");

// ---------- parsers ----------

test("npm: nested packages record the package they were installed for", () => {
  const lock = {
    lockfileVersion: 3,
    packages: {
      "": { dependencies: { a: "1.0.0" } },
      "node_modules/a": { version: "1.0.0", license: "MIT" },
      "node_modules/a/node_modules/b": { version: "2.0.0" },
      "node_modules/link-me": { link: true, version: "9.9.9" },
    },
  };
  const { packages } = parse(JSON.stringify(lock), "package-lock.json");
  const b = packages.find((p) => p.name === "b");
  assert.equal(b.parentPackage, "a");
  assert.equal(b.dependencyType, "transitive");
  assert.equal(packages.find((p) => p.name === "link-me"), undefined);
});

test("package.json and garbage are rejected with a clear 400, not a 500", () => {
  assert.throws(() => parse('{"name":"x","dependencies":{"a":"^1.0.0"}}', "package.json"), (e) => e.status === 400 && /package-lock\.json/.test(e.message));
  assert.throws(() => parse("{ broken json", "package-lock.json"), (e) => e.status === 400 && e.name === "ParseError");
});

test("requirements.txt: extras, markers and unpinned versions", () => {
  const r = parse("requests[security]==2.19.1\nFlask>=1.0  # web\nnumpy==1.0 ; python_version<'3.9'\n-r other.txt\n", "requirements.txt");
  assert.deepEqual(r.packages.map((p) => `${p.name}@${p.version}`), ["requests@2.19.1", "Flask@1.0", "numpy@1.0"]);
  assert.equal(r.warnings.length, 1);
  assert.match(r.warnings[0], /not pinned/);
});

test("go.mod: single-line require is read, replace blocks are not", () => {
  const text = "module a\nrequire github.com/x/y v1.2.3\nrequire (\n  a/b v1.0.0 // indirect\n)\nreplace (\n  c/d v1.0.0 => e/f v2.0.0\n)\n";
  const { packages } = parse(text, "go.mod");
  assert.deepEqual(packages.map((p) => [p.name, p.dependencyType]), [["github.com/x/y", "direct"], ["a/b", "transitive"]]);
});

test("pom.xml: properties and dependencyManagement versions resolve; plugins and comments are ignored", () => {
  const pom = `<project><properties><log4j.version>2.14.1</log4j.version></properties>
  <dependencyManagement><dependencies><dependency><groupId>g</groupId><artifactId>managed</artifactId><version>3.0.0</version></dependency></dependencies></dependencyManagement>
  <dependencies>
    <dependency><groupId>org.apache.logging.log4j</groupId><artifactId>log4j-core</artifactId><version>\${log4j.version}</version>
      <exclusions><exclusion><groupId>bad</groupId><artifactId>bad</artifactId></exclusion></exclusions></dependency>
    <dependency><groupId>g</groupId><artifactId>managed</artifactId></dependency>
    <dependency><groupId>g</groupId><artifactId>noversion</artifactId></dependency>
    <!-- <dependency><groupId>c</groupId><artifactId>commented</artifactId><version>1</version></dependency> -->
  </dependencies>
  <build><plugins><plugin><dependencies><dependency><groupId>p</groupId><artifactId>plug</artifactId><version>1</version></dependency></dependencies></plugin></plugins></build></project>`;
  const r = parse(pom, "pom.xml");
  assert.deepEqual(r.packages.map((p) => `${p.name}@${p.version}`), ["org.apache.logging.log4j:log4j-core@2.14.1", "g:managed@3.0.0"]);
  assert.match(r.warnings[0], /no resolvable version/);
});

test("yarn.lock (v1) finds versions and treats unreferenced packages as direct", () => {
  const yarn = `# yarn lockfile v1\n\nexpress@^4.17.1:\n  version "4.17.1"\n  dependencies:\n    qs "6.7.0"\n\nqs@6.7.0:\n  version "6.7.0"\n\n"@babel/core@^7.0.0", "@babel/core@^7.1.0":\n  version "7.1.2"\n`;
  const r = parse(yarn, "yarn.lock");
  assert.equal(r.format, "yarn.lock");
  assert.deepEqual(r.packages.map((p) => [p.name, p.version, p.dependencyType, p.parentPackage]), [
    ["express", "4.17.1", "direct", ""], ["qs", "6.7.0", "transitive", "express"], ["@babel/core", "7.1.2", "direct", ""],
  ]);
});

test("poetry.lock and Pipfile.lock", () => {
  const poetry = `[[package]]\nname = "flask"\nversion = "1.0.2"\n\n[package.dependencies]\nwerkzeug = ">=0.14"\n\n[[package]]\nname = "werkzeug"\nversion = "0.14.1"\n`;
  const p = parse(poetry, "poetry.lock");
  assert.deepEqual(p.packages.map((x) => [x.name, x.dependencyType]), [["flask", "direct"], ["werkzeug", "transitive"]]);
  const pipfile = JSON.stringify({ _meta: {}, default: { flask: { version: "==1.0.2" } }, develop: { pytest: { version: "==7.0.0" } } });
  const f = parse(pipfile, "Pipfile.lock");
  assert.deepEqual(f.packages.map((x) => `${x.name}@${x.version}`), ["flask@1.0.2", "pytest@7.0.0"]);
  assert.match(f.warnings[0], /direct from transitive/);
});

// ---------- licenses ----------

test("license evaluation keeps working with SPDX expressions", () => {
  assert.equal(evaluateLicense("(MIT OR GPL-3.0)", ["MIT"]), "low");
  assert.equal(evaluateLicense("LGPL-3.0", ["MIT"]), "medium");
  assert.equal(evaluateLicense("AGPL-3.0-only", ["MIT"]), "high");
});

// ---------- analysis: carry-over, diff, gate ----------

const pkgs = [
  { name: "lodash", version: "4.17.15", ecosystem: "npm", dependencyType: "direct", license: "MIT" },
  { name: "gpl-thing", version: "1.0.0", ecosystem: "npm", dependencyType: "transitive", parentPackage: "lodash", license: "GPL-3.0" },
];
const vuln = (over = {}) => ({ cveId: "CVE-2021-23337", severity: "high", summary: "x", fixedVersion: "4.17.21", isKev: false, epssScore: 5, ...over });
const vulnMap = (list) => new Map([["npm::lodash@4.17.15", list]]);
const prev = (over = {}) => ({ ecosystem: "npm", packageName: "lodash", installedVersion: "4.17.15", cveId: "CVE-2021-23337", status: "open", remediationNote: "", ...over });

test("analyze: first scan has no diff; counts and inventory include clean packages", () => {
  const a = analyze({ packages: pkgs, vulnMap: vulnMap([vuln()]), allowedLicenses: ["MIT"], prevFindings: null });
  assert.equal(a.diff, null);
  assert.equal(a.summary.totalPackages, 2);
  assert.equal(a.summary.severityCounts.high, 1);
  assert.equal(a.summary.licenseRiskCount, 1);
  assert.equal(a.inventory.length, 2);
  assert.equal(a.findings.length, 2); // CVE finding + license finding
});

test("analyze: accepted risk and notes carry over; patched-but-still-detected re-opens", () => {
  const accepted = analyze({ packages: pkgs, vulnMap: vulnMap([vuln()]), allowedLicenses: ["MIT"], prevFindings: [prev({ status: "accepted_risk", remediationNote: "Not reachable", updatedByName: "Ana" })] });
  const f = accepted.findings.find((x) => x.cveId);
  assert.equal(f.status, "accepted_risk");
  assert.equal(f.remediationNote, "Not reachable");
  assert.equal(f.updatedByName, "Ana");

  const patched = analyze({ packages: pkgs, vulnMap: vulnMap([vuln()]), allowedLicenses: ["MIT"], prevFindings: [prev({ status: "patched", remediationNote: "Done" })] });
  const g = patched.findings.find((x) => x.cveId);
  assert.equal(g.status, "open");
  assert.match(g.remediationNote, /Re-opened: still detected/);
});

test("analyze: a different version does not inherit an accepted risk", () => {
  const upgraded = [{ ...pkgs[0], version: "4.17.16" }];
  const a = analyze({ packages: upgraded, vulnMap: new Map([["npm::lodash@4.17.16", [vuln()]]]), allowedLicenses: ["MIT"], prevFindings: [prev({ status: "accepted_risk", remediationNote: "ok ok ok ok" })] });
  assert.equal(a.findings[0].status, "open");
});

test("analyze: diff reports new, resolved and new critical/KEV alerts", () => {
  const a = analyze({
    packages: pkgs,
    vulnMap: vulnMap([vuln({ cveId: "CVE-NEW", severity: "critical", isKev: true })]),
    allowedLicenses: ["MIT"],
    prevFindings: [prev({ cveId: "CVE-OLD" })],
  });
  assert.equal(a.diff.newCount, 2); // the new CVE and the GPL license finding
  assert.equal(a.diff.resolvedCount, 1);
  assert.deepEqual(a.diff.newAlerts.map((x) => x.cveId), ["CVE-NEW"]);
});

test("analyze: signature is stable and changes when findings change", () => {
  const one = analyze({ packages: pkgs, vulnMap: vulnMap([vuln()]), allowedLicenses: ["MIT"] });
  const same = analyze({ packages: [...pkgs].reverse(), vulnMap: vulnMap([vuln()]), allowedLicenses: ["MIT"] });
  const other = analyze({ packages: pkgs, vulnMap: vulnMap([vuln({ severity: "critical" })]), allowedLicenses: ["MIT"] });
  assert.equal(one.signature, same.signature);
  assert.notEqual(one.signature, other.signature);
});

test("gate: threshold, KEV, license and accepted-risk exceptions", () => {
  const base = { ecosystem: "npm", packageName: "p", installedVersion: "1", licenseRisk: "low", status: "open", isKev: false };
  const high = { ...base, cveId: "CVE-1", severity: "high" };
  assert.equal(evaluateGate([high], { gateSeverity: "critical" }).passed, true);
  assert.equal(evaluateGate([high], { gateSeverity: "high" }).passed, false);
  assert.equal(evaluateGate([{ ...high, status: "accepted_risk" }], { gateSeverity: "high" }).passed, true);
  assert.equal(evaluateGate([{ ...high, status: "accepted_risk" }], { gateSeverity: "high", gateIgnoreAccepted: false }).passed, false);
  assert.equal(evaluateGate([{ ...base, cveId: "CVE-2", severity: "low", isKev: true }], {}).passed, false);
  const lic = evaluateGate([{ ...base, cveId: null, severity: "none", licenseRisk: "high" }], {});
  assert.equal(lic.passed, false);
  assert.match(lic.reasons[0], /high-risk license/);
});

// ---------- OSV client ----------

function osvFetchMock(t, { results, details = {}, failDetail, kevOk = true }) {
  const calls = { detail: [], batch: 0, retried: 0 };
  t.mock.method(global, "fetch", async (url, opts) => {
    url = String(url);
    if (url.endsWith("/querybatch")) {
      calls.batch++;
      return { ok: true, status: 200, json: async () => ({ results: typeof results === "function" ? results(JSON.parse(opts.body).queries) : results }) };
    }
    if (url.endsWith("/query")) return { ok: true, status: 200, json: async () => ({ vulns: [{ id: "GHSA-page2" }] }) };
    if (url.includes("/vulns/")) {
      const id = decodeURIComponent(url.split("/vulns/")[1]);
      calls.detail.push(id);
      if (id === failDetail) return { ok: false, status: 500 };
      return { ok: true, status: 200, json: async () => details[id] };
    }
    if (url.includes("known_exploited")) {
      return kevOk ? { ok: true, status: 200, json: async () => ({ vulnerabilities: [{ cveID: "CVE-2021-1" }] }) } : { ok: false, status: 503 };
    }
    if (url.includes("epss")) return { ok: true, status: 200, json: async () => ({ data: [{ cve: "CVE-2021-1", epss: "0.5" }] }) };
    throw new Error(`unexpected ${url}`);
  });
  return calls;
}
const advisory = (id, cve) => ({ id, aliases: [cve], summary: id, database_specific: { severity: "HIGH" }, affected: [{ package: { name: "a" }, ranges: [{ events: [{ fixed: "1.0.1" }] }] }] });

test("OSV: results are enriched, pagination followed, shared advisories fetched once", async (t) => {
  resetKevCache();
  const calls = osvFetchMock(t, {
    results: [{ vulns: [{ id: "GHSA-1" }], next_page_token: "tok" }, { vulns: [{ id: "GHSA-1" }] }],
    details: { "GHSA-1": advisory("GHSA-1", "CVE-2021-1"), "GHSA-page2": advisory("GHSA-page2", "CVE-2021-2") },
  });
  const { vulnMap: m, warnings } = await queryOsvBatchDetailed([
    { name: "a", version: "1.0.0", ecosystem: "npm" }, { name: "b", version: "1.0.0", ecosystem: "npm" },
  ]);
  assert.deepEqual(warnings, []);
  assert.equal(m.get("npm::a@1.0.0").length, 2);
  assert.equal(m.get("npm::a@1.0.0")[0].isKev, true);
  assert.equal(m.get("npm::a@1.0.0")[0].epssScore, 50);
  assert.equal(calls.detail.filter((id) => id === "GHSA-1").length, 1);
});

test("OSV: a failing advisory lookup aborts the scan with a 502 instead of hiding the CVE", async (t) => {
  resetKevCache();
  osvFetchMock(t, { results: [{ vulns: [{ id: "GHSA-1" }] }], details: {}, failDetail: "GHSA-1" });
  await assert.rejects(queryOsvBatchDetailed([{ name: "a", version: "1.0.0", ecosystem: "npm" }]), (e) => e.status === 502 && /scan aborted/.test(e.message));
});

test("OSV: transient 503 is retried and then succeeds", async (t) => {
  resetKevCache();
  let n = 0;
  t.mock.method(global, "fetch", async (url) => {
    url = String(url);
    if (url.endsWith("/querybatch")) {
      n++;
      return n < 3 ? { ok: false, status: 503 } : { ok: true, status: 200, json: async () => ({ results: [{}] }) };
    }
    return { ok: true, status: 200, json: async () => ({ vulnerabilities: [], data: [] }) };
  });
  const { vulnMap: m } = await queryOsvBatchDetailed([{ name: "a", version: "1.0.0", ecosystem: "npm" }]);
  assert.equal(n, 3);
  assert.equal(m.size, 0);
});

test("OSV: KEV outage is reported as a warning, not hidden", async (t) => {
  resetKevCache();
  osvFetchMock(t, { results: [{ vulns: [{ id: "GHSA-1" }] }], details: { "GHSA-1": advisory("GHSA-1", "CVE-2021-1") }, kevOk: false });
  const { warnings } = await queryOsvBatchDetailed([{ name: "a", version: "1.0.0", ecosystem: "npm" }]);
  assert.ok(warnings.some((w) => /KEV feed was unreachable/.test(w)));
});

// ---------- exports ----------

const scanDoc = { _id: ID(7), scannedAt: new Date("2026-01-02T03:04:05Z"), inventory: [
  { name: "@babel/core", version: "7.1.2", ecosystem: "npm", dependencyType: "direct", license: "MIT" },
  { name: "clean-pkg", version: "1.0.0", ecosystem: "npm", dependencyType: "transitive", license: "(MIT OR Apache-2.0)" },
  { name: "org.x:lib", version: "2.0.0", ecosystem: "Maven", dependencyType: "direct", license: "UNKNOWN" },
] };
const finds = [{ ecosystem: "npm", packageName: "@babel/core", installedVersion: "7.1.2", cveId: "CVE-9", severity: "high", advisorySummary: "=cmd()", fixedVersion: "7.2.0", isKev: true, epssScore: 1, license: "MIT", licenseRisk: "low", status: "open", dependencyType: "direct" }];

test("CycloneDX export lists every package (not only vulnerable ones) and links CVEs to components", () => {
  const bom = toCycloneDx(scanDoc, { _id: ID(100), name: "Demo" }, finds);
  assert.equal(bom.bomFormat, "CycloneDX");
  assert.equal(bom.specVersion, "1.5");
  assert.equal(bom.components.length, 3);
  assert.equal(bom.components[0].purl, "pkg:npm/%40babel/core@7.1.2");
  assert.deepEqual(bom.components[1].licenses, [{ expression: "(MIT OR Apache-2.0)" }]);
  assert.equal(bom.components[2].licenses, undefined);
  assert.equal(bom.components[2].purl, "pkg:maven/org.x/lib@2.0.0");
  assert.equal(bom.vulnerabilities.length, 1);
  assert.deepEqual(bom.vulnerabilities[0].affects, [{ ref: "pkg:npm/%40babel/core@7.1.2" }]);
  assert.match(bom.serialNumber, /^urn:uuid:[0-9a-f-]{36}$/);
});

test("SPDX export has the mandatory document fields and one package per component", () => {
  const spdx = toSpdx(scanDoc, { _id: ID(100), name: "Demo" }, finds);
  assert.equal(spdx.spdxVersion, "SPDX-2.3");
  assert.equal(spdx.SPDXID, "SPDXRef-DOCUMENT");
  assert.equal(spdx.packages.length, 4); // root + 3
  assert.equal(spdx.packages[2].licenseDeclared, "(MIT OR Apache-2.0)");
  assert.equal(spdx.packages[3].licenseDeclared, "NOASSERTION");
  assert.ok(spdx.relationships.some((r) => r.relationshipType === "DESCRIBES"));
  assert.equal(spdx.relationships.filter((r) => r.relationshipType === "DEPENDS_ON").length, 2);
});

test("export falls back to findings for scans saved before 2.6, and CSV blocks formula injection", () => {
  const bom = toCycloneDx({ _id: ID(7) }, { _id: ID(1), name: "Old" }, finds);
  assert.equal(bom.components.length, 1);
  const csv = toCsv(finds);
  assert.ok(csv.startsWith("Ecosystem,Package,Version"));
  assert.ok(toCsv([{ ...finds[0], remediationNote: "=HYPERLINK(1)" }]).includes(`"'=HYPERLINK(1)"`));
  assert.equal(purlFor({ ecosystem: "PyPI", name: "My_Pkg", version: "1" }), "pkg:pypi/my-pkg@1");
  assert.equal(purlFor({ ecosystem: "Go", name: "golang.org/x/text", version: "0.3.7" }), "pkg:golang/golang.org/x/text@v0.3.7");
});

// ---------- GitHub: PR builder and manifest choice ----------

test("PR helper keeps the existing version range style", () => {
  assert.equal(rangeFor("~1.2.0", "1.2.9"), "~1.2.9");
  assert.equal(rangeFor("1.2.0", "1.2.9"), "1.2.9");
  assert.equal(rangeFor("^1.2.0", "1.2.9"), "^1.2.9");
  const pj = { dependencies: { a: "^1.0.0" }, devDependencies: { b: "~2.0.0" } };
  assert.equal(bumpPackageJson({ ...pj }, "b", "2.0.5").devDependencies.b, "~2.0.5");
  assert.equal(bumpPackageJson({ ...pj }, "zzz", "1.0.0"), null);
});

function githubMock(t, { putOk = true, hasDep = true } = {}) {
  const log = [];
  const pkg = Buffer.from(JSON.stringify({ dependencies: hasDep ? { lodash: "^4.17.15" } : {} })).toString("base64");
  t.mock.method(global, "fetch", async (url, opts = {}) => {
    const method = opts.method || "GET";
    log.push(`${method} ${String(url).replace("https://api.github.com", "")}`);
    const ok = (body) => ({ ok: true, status: 200, json: async () => body });
    if (String(url).includes("/contents/package.json") && method === "GET") return ok({ content: pkg, sha: "filesha" });
    if (String(url).includes("/contents/package.json")) return putOk ? ok({}) : { ok: false, status: 422, json: async () => ({ message: "boom" }) };
    if (String(url).includes("/git/ref/heads/")) return ok({ object: { sha: "basesha" } });
    if (String(url).endsWith("/git/refs") || String(url).includes("/git/refs/heads/")) return ok({});
    if (String(url).endsWith("/pulls")) return ok({ html_url: "https://github.com/o/r/pull/1" });
    return ok({ default_branch: "main" });
  });
  return log;
}
const lodashFinding = { packageName: "lodash", fixedVersion: "4.17.21", cveId: "CVE-1", severity: "high" };

test("PR: opens a pull request from a new branch", async (t) => {
  const log = githubMock(t);
  const url = await createFixPullRequest({ owner: "o", repo: "r", token: "t", finding: lodashFinding });
  assert.equal(url, "https://github.com/o/r/pull/1");
  assert.ok(log.some((l) => l.startsWith("POST /repos/o/r/git/refs")));
});

test("PR: nothing to change means no branch is created", async (t) => {
  const log = githubMock(t, { hasDep: false });
  await assert.rejects(createFixPullRequest({ owner: "o", repo: "r", token: "t", finding: lodashFinding }), (e) => e.status === 422);
  assert.equal(log.some((l) => l.startsWith("POST") ), false);
});

test("PR: a failed commit deletes the branch it created", async (t) => {
  const log = githubMock(t, { putOk: false });
  await assert.rejects(createFixPullRequest({ owner: "o", repo: "r", token: "t", finding: lodashFinding }), /Could not commit/);
  assert.ok(log.some((l) => l.startsWith("DELETE /repos/o/r/git/refs/heads/sbomshield/fix-lodash-")));
});

test("manifest choice prefers lockfiles over looser files in the same folder", () => {
  assert.deepEqual(
    choosePreferred(["package-lock.json", "yarn.lock", "api/requirements.txt", "api/poetry.lock", "web/yarn.lock"]),
    ["package-lock.json", "api/poetry.lock", "web/yarn.lock"]
  );
});

// ---------- whole-scan flow with mocked database ----------

test("executeScan saves the scan, its findings and the CI gate result, and hides raw data in the response", async (t) => {
  resetKevCache();
  const executeScan = require("../utils/runScan");
  osvFetchMock(t, {
    results: [{ vulns: [{ id: "GHSA-1" }] }],
    details: { "GHSA-1": { ...advisory("GHSA-1", "CVE-2021-9"), affected: [{ package: { name: "lodash" }, ranges: [{ events: [{ fixed: "4.17.21" }] }] }], database_specific: { severity: "CRITICAL" } } },
  });
  let created; let inserted;
  t.mock.method(Scan, "findOne", () => chain(null));
  t.mock.method(Scan, "create", async (doc) => { created = doc; return { _id: ID(50), ...doc, toObject() { const { toObject, ...r } = this; return { ...r }; } }; });
  t.mock.method(Finding, "insertMany", async (docs) => { inserted = docs; });
  const lock = JSON.stringify({ lockfileVersion: 3, packages: { "": { dependencies: { lodash: "4.17.15" } }, "node_modules/lodash": { version: "4.17.15", license: "MIT" } } });
  const out = await executeScan({ project: fakeProject(), rawText: lock, userId: ID(1), fileName: "package-lock.json", sourceType: "upload" });
  assert.equal(created.totalPackages, 1);
  assert.equal(created.severityCounts.critical, 1);
  assert.equal(created.gate.passed, false);
  assert.equal(inserted[0].scanId, ID(50));
  assert.equal(inserted[0].cveId, "CVE-2021-9");
  assert.equal(out.scan.rawSnapshot, undefined);
  assert.equal(out.scan.inventory, undefined);
  assert.equal(out.gate.passed, false);
});

test("executeScan removes the scan again if saving findings fails", async (t) => {
  resetKevCache();
  const executeScan = require("../utils/runScan");
  osvFetchMock(t, { results: [{ vulns: [{ id: "GHSA-1" }] }], details: { "GHSA-1": advisory("GHSA-1", "CVE-2021-9") } });
  let deleted;
  t.mock.method(Scan, "findOne", () => chain(null));
  t.mock.method(Scan, "create", async (doc) => ({ _id: ID(51), ...doc, toObject() { return {}; } }));
  t.mock.method(Scan, "deleteOne", async (q) => { deleted = q; });
  t.mock.method(Finding, "insertMany", async () => { throw new Error("disk full"); });
  const lock = JSON.stringify({ lockfileVersion: 3, packages: { "": { dependencies: { a: "1.0.0" } }, "node_modules/a": { version: "1.0.0", license: "MIT" } } });
  await assert.rejects(executeScan({ project: fakeProject(), rawText: lock, fileName: "package-lock.json" }), /disk full/);
  assert.deepEqual(deleted, { _id: ID(51) });
});

test("an OSV outage writes nothing to the database", async (t) => {
  resetKevCache();
  const executeScan = require("../utils/runScan");
  t.mock.method(global, "fetch", async () => ({ ok: false, status: 503 }));
  const create = t.mock.method(Scan, "create", async () => ({}));
  const lock = JSON.stringify({ lockfileVersion: 3, packages: { "": { dependencies: { a: "1.0.0" } }, "node_modules/a": { version: "1.0.0" } } });
  await assert.rejects(executeScan({ project: fakeProject(), rawText: lock, fileName: "package-lock.json" }), (e) => e.status === 502);
  assert.equal(create.mock.callCount(), 0);
});

test("monitor: unchanged results save nothing and send no alert; new critical sends exactly one alert", async (t) => {
  resetKevCache();
  const { runMonitorOnce } = require("../utils/monitorJob");
  const analysis = require("../utils/analyze");
  const lock = JSON.stringify({ lockfileVersion: 3, packages: { "": { dependencies: { a: "1.0.0" } }, "node_modules/a": { version: "1.0.0", license: "MIT" } } });
  const project = fakeProject({ autoMonitor: true, async save() { return this; } });
  t.mock.method(Project, "find", () => chain([project]));
  t.mock.method(Scan, "find", () => chain([{ _id: ID(60), fileName: "package-lock.json" }]));
  t.mock.method(Scan, "findById", () => chain({ rawSnapshot: lock, fileName: "package-lock.json" }));
  const create = t.mock.method(Scan, "create", async (doc) => ({ _id: ID(61), ...doc, toObject() { const { toObject, ...r } = this; return r; } }));
  t.mock.method(Finding, "insertMany", async () => {});

  // OSV reports no vulnerabilities -> signature equals previous scan's signature
  const calls = { webhook: 0 };
  let osvResults = [{}];
  t.mock.method(global, "fetch", async (url) => {
    url = String(url);
    if (url.includes("hooks.slack.com")) { calls.webhook++; return { ok: true, status: 200 }; }
    if (url.endsWith("/querybatch")) return { ok: true, status: 200, json: async () => ({ results: osvResults }) };
    if (url.includes("/vulns/")) return { ok: true, status: 200, json: async () => ({ ...advisory("GHSA-9", "CVE-2026-1"), database_specific: { severity: "CRITICAL" }, affected: [{ package: { name: "a" }, ranges: [{ events: [{ fixed: "1.0.1" }] }] }] }) };
    return { ok: true, status: 200, json: async () => ({ vulnerabilities: [], data: [] }) };
  });

  const clean = analysis.analyze({ packages: [{ name: "a", version: "1.0.0", ecosystem: "npm", dependencyType: "direct", license: "MIT" }], vulnMap: new Map(), allowedLicenses: ["MIT"] });
  t.mock.method(Scan, "findOne", () => chain({ _id: ID(60), signature: clean.signature }));
  t.mock.method(Finding, "find", () => chain([]));

  const first = await runMonitorOnce();
  assert.equal(first.rescanned, 1);
  assert.equal(first.changed, 0);
  assert.equal(create.mock.callCount(), 0);
  assert.equal(calls.webhook, 0);

  osvResults = [{ vulns: [{ id: "GHSA-9" }] }];
  const second = await runMonitorOnce();
  assert.equal(second.changed, 1);
  assert.equal(second.alerts, 1);
  assert.equal(calls.webhook, 1);
  assert.equal(create.mock.callCount(), 1);
});

test("monitor: one project's failure is logged and the job carries on", async (t) => {
  const { runMonitorOnce } = require("../utils/monitorJob");
  t.mock.method(console, "error", () => {});
  t.mock.method(Project, "find", () => chain([fakeProject({ name: "Broken" })]));
  t.mock.method(Scan, "find", () => { throw new Error("db down"); });
  const r = await runMonitorOnce();
  assert.equal(r.errors, 1);
});
