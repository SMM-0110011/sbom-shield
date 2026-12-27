// Runs the real aggregation pipeline with mingo (a JavaScript MongoDB query engine) over fixture data and
// checks it against a plain-JavaScript oracle. tests/integration/ repeats the check against a real MongoDB.
require("./helpers");
const test = require("node:test");
const assert = require("node:assert/strict");
// the main mingo entry registers every operator (including $unionWith and $facet)
const { Aggregator } = require("mingo");
const { buildPipeline, shapePackage, shapeSummary } = require("../controllers/inventoryController");

const P1 = "a".repeat(24), P2 = "b".repeat(24);
const S1 = "1".repeat(24), S2 = "2".repeat(24);

const inv = (name, version, o = {}) => ({ name, version, ecosystem: "npm", dependencyType: "transitive", license: "MIT", licenseRisk: "low", ...o });
const scans = [
  { _id: S1, projectId: P1, inventory: [inv("lodash", "4.17.0", { dependencyType: "direct" }), inv("left-pad", "1.0.0", { license: "GPL-3.0", licenseRisk: "high" }), inv("clean", "1.0.0")] },
  { _id: S2, projectId: P2, inventory: [inv("lodash", "4.17.0"), inv("requests", "2.0.0", { ecosystem: "PyPI", license: "" })] },
];
const fnd = (o) => ({ ecosystem: "npm", dependencyType: "transitive", license: "MIT", licenseRisk: "low", severityRank: 0, isKev: false, epssScore: 0, fixedVersion: "", status: "open", cveId: null, ...o });
const findings = [
  fnd({ scanId: S1, projectId: P1, packageName: "lodash", installedVersion: "4.17.0", cveId: "CVE-1", severity: "critical", severityRank: 4, isKev: true, epssScore: 12.5, fixedVersion: "4.17.21", dependencyType: "direct" }),
  fnd({ scanId: S2, projectId: P2, packageName: "lodash", installedVersion: "4.17.0", cveId: "CVE-2", severity: "high", severityRank: 3, status: "patched" }),
  fnd({ scanId: S2, projectId: P2, packageName: "requests", installedVersion: "2.0.0", ecosystem: "PyPI", license: "UNKNOWN", cveId: "CVE-3", severity: "medium", severityRank: 2, fixedVersion: "2.31.0" }),
];

function run(opts) {
  const pipeline = buildPipeline({ activeIds: [S1, S2], findingsCollection: "findings", ...opts });
  const [out] = new Aggregator(pipeline, { collectionResolver: (n) => (n === "findings" ? findings : []) }).run(scans);
  return {
    items: out.items.map(shapePackage),
    total: out.total[0]?.n || 0,
    ecosystems: out.ecosystems.map((e) => e._id),
    summary: shapeSummary(out.summary[0], out.projectIds.length),
  };
}

test("groups the same package across projects and merges inventory with findings", () => {
  const r = run({ query: {} });
  assert.equal(r.total, 4); // lodash, left-pad, clean, requests
  const lodash = r.items.find((p) => p.packageName === "lodash");
  assert.equal(lodash.worstSeverity, "critical");
  assert.equal(lodash.isKev, true);
  assert.equal(lodash.maxEpss, 12.5);
  assert.equal(lodash.dependencyType, "direct");
  assert.equal(lodash.fixedVersion, "4.17.21");
  assert.deepEqual(lodash.cveIds, ["CVE-1", "CVE-2"]);
  assert.deepEqual(lodash.projectIds.sort(), [P1, P2]);
  assert.equal(lodash.openCount, 1); // CVE-2 is patched
  const requests = r.items.find((p) => p.packageName === "requests");
  assert.equal(requests.ecosystem, "pypi");
  assert.equal(requests.license, "UNKNOWN");
});

test("packages with no vulnerabilities still appear (real inventory, not only findings)", () => {
  const clean = run({ query: {} }).items.find((p) => p.packageName === "clean");
  assert.equal(clean.worstSeverity, "none");
});

test("default sort is risk: KEV first, then severity", () => {
  const names = run({ query: {} }).items.map((p) => p.packageName);
  assert.deepEqual(names.slice(0, 2), ["lodash", "requests"]);
});

test("filters run in the pipeline", () => {
  assert.equal(run({ query: { kevOnly: "true" } }).total, 1);
  assert.equal(run({ query: { severity: "medium" } }).items[0].packageName, "requests");
  assert.equal(run({ query: { licenseRisk: "high" } }).items[0].packageName, "left-pad");
  assert.equal(run({ query: { fixableOnly: "true" } }).total, 2);
  assert.equal(run({ query: { ecosystem: "pypi" } }).total, 1);
  assert.equal(run({ query: { dependencyType: "direct" } }).total, 1);
  assert.equal(run({ query: { q: "cve-3" } }).items[0].packageName, "requests");
  assert.equal(run({ query: { q: "gpl" } }).items[0].packageName, "left-pad");
  assert.equal(run({ query: { q: "(" } }).total, 0, "regex characters are escaped, not executed");
});

test("project name search resolves through project ids", () => {
  assert.equal(run({ query: { q: "p2-name" }, projectIdsMatchingQuery: [P2] }).total, 2);
});

test("a single-project scope only counts that project's rows", () => {
  const r = run({ query: {}, projectId: P2 });
  assert.deepEqual(r.items.map((p) => p.packageName).sort(), ["lodash", "requests"]);
  assert.deepEqual(r.items.find((p) => p.packageName === "lodash").projectIds, [P2]);
  assert.equal(r.summary.totalProjects, 1);
});

test("paging is done by the database: total stays full, items are one page", () => {
  const p1 = run({ query: {}, page: 1, limit: 3 });
  const p2 = run({ query: {}, page: 2, limit: 3 });
  assert.equal(p1.total, 4);
  assert.equal(p1.items.length, 3);
  assert.equal(p2.items.length, 1);
  assert.equal(new Set([...p1.items, ...p2.items].map((p) => p.key)).size, 4);
});

test("summary covers the whole filtered scope, not just the page", () => {
  const s = run({ query: {}, page: 2, limit: 1 }).summary;
  assert.equal(s.totalPackages, 4);
  assert.equal(s.criticalCount, 1);
  assert.equal(s.kevCount, 1);
  assert.equal(s.licenseRiskCount, 1);
  assert.equal(s.fixableCount, 2);
  assert.equal(s.totalProjects, 2);
});

test("sorting options", () => {
  assert.equal(run({ query: { sort: "name" } }).items[0].packageName, "clean");
  assert.equal(run({ query: { sort: "projects" } }).items[0].packageName, "lodash");
  assert.equal(run({ query: { sort: "epss" } }).items[0].packageName, "lodash");
});

test("export mode returns every row, no paging stages", () => {
  const stages = buildPipeline({ activeIds: [S1], query: {}, paged: false });
  assert.ok(!JSON.stringify(stages).includes('"$skip"'));
});
