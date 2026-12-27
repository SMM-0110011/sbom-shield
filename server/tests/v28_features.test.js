const test = require("node:test");
const assert = require("node:assert/strict");
const bcrypt = require("bcryptjs");
const { makeRes, chain, ID, fakeProject, OWNER, DEV, OUTSIDER } = require("./helpers");

const User = require("../models/User");
const Project = require("../models/Project");
const Scan = require("../models/Scan");
const Finding = require("../models/Finding");
const Activity = require("../models/Activity");
const authMiddleware = require("../middleware/auth");
const requestLog = require("../middleware/requestLog");
const v = require("../middleware/validate");
const { signSessionToken } = require("../utils/tokens");
const { evaluateGate } = require("../utils/analyze");
const { computePostureScore } = require("../utils/riskScore");
const { diffScans } = require("../utils/compareScans");
const projectCtrl = require("../controllers/projectController");
const findingCtrl = require("../controllers/findingController");
const scanCtrl = require("../controllers/scanController");
const authCtrl = require("../controllers/authController");
const inventory = require("../controllers/inventoryController");

// ---------- project history ----------

test("every member can read the project history; outsiders get 404", async (t) => {
  t.mock.method(Project, "findById", () => chain(fakeProject()));
  t.mock.method(Activity, "countDocuments", async () => 1);
  t.mock.method(Activity, "distinct", async () => ["Owner", "Dev"]);
  t.mock.method(Activity, "find", () => chain([{ userName: "Dev", role: "developer", action: "marked a finding as patched" }]));
  for (const user of [OWNER, DEV]) {
    const res = makeRes();
    await projectCtrl.getActivity({ user, params: { projectId: ID(100) }, query: {} }, res);
    assert.equal(res.statusCode, 200);
    assert.equal(res.body.items.length, 1);
    assert.deepEqual(res.body.people, ["Dev", "Owner"]);
    assert.equal(res.body.pagination.total, 1);
  }
  const res = makeRes();
  await projectCtrl.getActivity({ user: OUTSIDER, params: { projectId: ID(100) }, query: {} }, res);
  assert.equal(res.statusCode, 404);
});

test("history filters by person and type, and rejects unknown types", async (t) => {
  t.mock.method(Project, "findById", () => chain(fakeProject()));
  let seen;
  t.mock.method(Activity, "countDocuments", async (f) => { seen = f; return 0; });
  t.mock.method(Activity, "distinct", async () => []);
  t.mock.method(Activity, "find", () => chain([]));
  const res = makeRes();
  await projectCtrl.getActivity({ user: DEV, params: { projectId: ID(100) }, query: { user: "Dev", type: "finding" } }, res);
  assert.equal(seen.userName, "Dev");
  assert.equal(seen.type, "finding");
  const bad = makeRes();
  await projectCtrl.getActivity({ user: DEV, params: { projectId: ID(100) }, query: { type: "nonsense" } }, bad);
  assert.equal(bad.statusCode, 400);
});

test("a finding set to patched is written to the history under the person's name and role", async (t) => {
  const finding = {
    _id: ID(5), projectId: ID(100), packageName: "lodash", cveId: "CVE-1", severity: "medium", status: "open",
    remediationNote: "", save: async () => {},
  };
  t.mock.method(Finding, "findById", async () => finding);
  t.mock.method(Project, "findById", () => chain(fakeProject()));
  const written = [];
  t.mock.method(Activity, "create", async (doc) => { written.push(doc); });
  const res = makeRes();
  await findingCtrl.updateFinding({ user: DEV, params: { findingId: ID(5) }, body: { status: "patched" } }, res);
  assert.equal(res.statusCode, 200);
  assert.equal(written.length, 1);
  assert.equal(written[0].userName, "Dev");
  assert.equal(written[0].role, "developer");
  assert.equal(written[0].userId, DEV.id);
  assert.equal(written[0].type, "finding");
  assert.equal(written[0].action, "marked a finding as patched");
});

test("automatic actions are recorded with a system name instead of a person", async (t) => {
  const written = [];
  t.mock.method(Activity, "create", async (doc) => { written.push(doc); });
  await projectCtrl.recordSystemActivity({ _id: ID(100) }, "CI pipeline", "ci", "ran a CI gate scan", "package-lock.json: gate failed");
  assert.equal(written[0].userName, "CI pipeline");
  assert.equal(written[0].type, "automation");
  assert.equal(written[0].userId, undefined);
});

// ---------- gate policy ----------

const crit = { cveId: "CVE-1", severity: "critical", status: "open", ecosystem: "npm", packageName: "a", installedVersion: "1" };
const kev = { cveId: "CVE-2", severity: "low", isKev: true, status: "open", ecosystem: "npm", packageName: "b", installedVersion: "1" };
const lic = { cveId: "", severity: "none", licenseRisk: "high", status: "open", ecosystem: "npm", packageName: "c", installedVersion: "1" };

test("gate: severity can be turned off, and KEV and license rules switched off separately", () => {
  const all = [crit, kev, lic];
  assert.equal(evaluateGate(all, {}).reasons.length, 3);
  assert.equal(evaluateGate(all, { gateSeverity: "none" }).reasons.length, 2);
  assert.equal(evaluateGate(all, { gateFailOnKev: false }).reasons.length, 2);
  assert.equal(evaluateGate(all, { gateFailOnLicense: false }).reasons.length, 2);
  const off = evaluateGate(all, { gateSeverity: "none", gateFailOnKev: false, gateFailOnLicense: false });
  assert.equal(off.passed, true);
  assert.deepEqual(off.policy, { severity: "none", failOnKev: false, failOnLicense: false, ignoreAccepted: true });
});

test("gate: 'low' fails on any vulnerability and accepted risks are ignored by default", () => {
  assert.equal(evaluateGate([{ ...kev, isKev: false }], { gateSeverity: "low" }).passed, false);
  assert.equal(evaluateGate([{ ...crit, status: "accepted_risk" }], {}).passed, true);
  assert.equal(evaluateGate([{ ...crit, status: "accepted_risk" }], { gateIgnoreAccepted: false }).passed, false);
});

test("project settings accept the new gate fields and the 'none' severity", () => {
  const res = makeRes();
  let body;
  const req = { body: { gateSeverity: "none", gateFailOnKev: false, gateFailOnLicense: 0, junk: 1 } };
  v.validateProjectUpdate(req, makeRes(), () => { body = req.body; });
  assert.deepEqual(body, { gateSeverity: "none", gateFailOnKev: false, gateFailOnLicense: false });
});

// ---------- score and comparison ----------

test("posture score is deterministic, clamped, and graded", () => {
  assert.deepEqual(computePostureScore({}), { score: 100, grade: "A", penalty: 0 });
  assert.equal(computePostureScore({ critical: 1 }).score, 82);
  assert.equal(computePostureScore({ critical: 1 }).grade, "B");
  assert.equal(computePostureScore({ critical: 50 }).score, 0);
  assert.equal(computePostureScore({ critical: 50 }).grade, "F");
  assert.equal(computePostureScore({ critical: -4, high: "x" }).score, 100);
});

test("scan comparison lists added, removed and upgraded packages and new/resolved vulnerabilities", () => {
  const f = (name, ver, cve, sev = "high") => ({ ecosystem: "npm", packageName: name, installedVersion: ver, cveId: cve, severity: sev });
  const d = diffScans({
    baseFindings: [f("a", "1.0.0", "CVE-1"), f("b", "1.0.0", "CVE-2", "critical")],
    targetFindings: [f("a", "1.0.0", "CVE-1"), f("c", "2.0.0", "CVE-3", "critical")],
    baseInventory: [{ name: "a", version: "1.0.0", ecosystem: "npm" }, { name: "b", version: "1.0.0", ecosystem: "npm" }, { name: "u", version: "1.0.0", ecosystem: "npm" }],
    targetInventory: [{ name: "a", version: "1.0.0", ecosystem: "npm" }, { name: "c", version: "2.0.0", ecosystem: "npm" }, { name: "u", version: "1.1.0", ecosystem: "npm" }],
  });
  assert.deepEqual(d.summary, { addedPackages: 1, removedPackages: 1, upgradedPackages: 1, addedVulns: 1, resolvedVulns: 1 });
  assert.equal(d.upgradedPackages[0].fromVersion, "1.0.0");
  assert.equal(d.upgradedPackages[0].toVersion, "1.1.0");
  assert.equal(d.addedVulns[0].cveId, "CVE-3");
  assert.equal(d.resolvedVulns[0].cveId, "CVE-2");
});

test("comparison endpoint: bad ids 400, same scan 400, other teams' scans 404", async (t) => {
  const run = async (query) => { const res = makeRes(); await scanCtrl.compareScans({ user: DEV, query }, res); return res; };
  assert.equal((await run({ base: "x", target: ID(2) })).statusCode, 400);
  assert.equal((await run({ base: ID(2), target: ID(2) })).statusCode, 400);
  t.mock.method(Scan, "findById", (id) => chain({ _id: id, projectId: ID(100), fileName: "a", inventory: [] }));
  t.mock.method(Project, "findById", () => chain(fakeProject()));
  t.mock.method(Finding, "find", () => chain([]));
  const ok = makeRes();
  await scanCtrl.compareScans({ user: DEV, query: { base: ID(2), target: ID(3) } }, ok);
  assert.equal(ok.statusCode, 200);
  const denied = makeRes();
  await scanCtrl.compareScans({ user: OUTSIDER, query: { base: ID(2), target: ID(3) } }, denied);
  assert.equal(denied.statusCode, 404);
});

test("trend returns the last scans of one file, oldest first", async (t) => {
  t.mock.method(Project, "findById", () => chain(fakeProject()));
  t.mock.method(Scan, "findOne", () => chain({ fileName: "package-lock.json" }));
  t.mock.method(Scan, "find", () => chain([
    { _id: ID(3), scannedAt: "2026-03-01", severityCounts: { critical: 0, high: 1 }, kevCount: 0, totalPackages: 9 },
    { _id: ID(2), scannedAt: "2026-02-01", severityCounts: { critical: 2, high: 4 }, kevCount: 1, totalPackages: 8 },
  ]));
  const res = makeRes();
  await scanCtrl.getTrend({ user: DEV, params: { projectId: ID(100) }, query: {} }, res);
  assert.equal(res.body.fileName, "package-lock.json");
  assert.deepEqual(res.body.points.map((p) => p.critical), [2, 0]);
  const out = makeRes();
  await scanCtrl.getTrend({ user: OUTSIDER, params: { projectId: ID(100) }, query: {} }, out);
  assert.equal(out.statusCode, 404);
});

// ---------- bulk triage ----------

function bulkSetup(t, findings) {
  t.mock.method(Scan, "findById", () => chain({ _id: ID(7), projectId: ID(100) }));
  t.mock.method(Project, "findById", () => chain(fakeProject()));
  t.mock.method(Finding, "find", () => chain(findings));
  const updates = [];
  t.mock.method(Finding, "updateMany", async (q, u) => { updates.push({ q, u }); return {}; });
  t.mock.method(Activity, "create", async () => ({}));
  return updates;
}
const rows = [
  { _id: ID(11), severity: "critical", remediationNote: "" },
  { _id: ID(12), severity: "low", remediationNote: "" },
];

test("bulk update: a developer cannot accept risk on critical rows, which are skipped and reported", async (t) => {
  const updates = bulkSetup(t, rows);
  const res = makeRes();
  await findingCtrl.bulkUpdateFindings({ user: DEV, params: { scanId: ID(7) }, body: { ids: [ID(11), ID(12)], status: "accepted_risk", remediationNote: "Not reachable in our code" } }, res);
  assert.equal(res.body.updated, 1);
  assert.equal(res.body.skipped.length, 1);
  assert.equal(res.body.skipped[0].id, ID(11));
  assert.deepEqual(updates[0].q._id.$in.map(String), [ID(12)]);
});

test("bulk update: owner can accept all with a reason; risk acceptance needs a written reason", async (t) => {
  const updates = bulkSetup(t, rows);
  const ok = makeRes();
  await findingCtrl.bulkUpdateFindings({ user: OWNER, params: { scanId: ID(7) }, body: { ids: [ID(11), ID(12)], status: "accepted_risk", remediationNote: "Accepted until next release" } }, ok);
  assert.equal(ok.body.updated, 2);
  assert.equal(updates[0].u.$set.remediationNote, "Accepted until next release");
  const noNote = makeRes();
  await findingCtrl.bulkUpdateFindings({ user: OWNER, params: { scanId: ID(7) }, body: { ids: [ID(11), ID(12)], status: "accepted_risk" } }, noNote);
  assert.equal(noNote.body.updated, 0);
  assert.equal(noNote.body.skipped.length, 2);
});

test("bulk update: validates ids and status, and hides other teams' scans", async (t) => {
  const run = async (user, body) => { const res = makeRes(); await findingCtrl.bulkUpdateFindings({ user, params: { scanId: ID(7) }, body }, res); return res; };
  assert.equal((await run(DEV, { ids: [], status: "patched" })).statusCode, 400);
  assert.equal((await run(DEV, { ids: ["nope"], status: "patched" })).statusCode, 400);
  assert.equal((await run(DEV, { ids: Array(201).fill(ID(1)), status: "patched" })).statusCode, 400);
  assert.equal((await run(DEV, { ids: [ID(1)], status: "bogus" })).statusCode, 400);
  bulkSetup(t, rows);
  assert.equal((await run(OUTSIDER, { ids: [ID(11)], status: "patched" })).statusCode, 404);
});

// ---------- sign out everywhere, change password ----------

const userRecord = (over = {}) => ({
  _id: ID(2), name: "Dev", email: "dev@x.io", role: "developer", tokenVersion: 0,
  passwordHash: bcrypt.hashSync("Oldpass12", 4), save: async function () { return this; }, ...over,
});

test("a token issued before 'sign out everywhere' stops working", async (t) => {
  const u = userRecord({ tokenVersion: 1 });
  t.mock.method(User, "findById", () => chain(u));
  const stale = signSessionToken(ID(2), 0);
  const fresh = signSessionToken(ID(2), 1);
  const run = async (token) => {
    const res = makeRes(); let nextArg = "not-called";
    await authMiddleware({ method: "GET", headers: { authorization: `Bearer ${token}` } }, res, (e) => { nextArg = e; });
    return { res, nextArg };
  };
  const a = await run(stale);
  assert.equal(a.res.statusCode, 401);
  assert.equal(a.nextArg, "not-called");
  const b = await run(fresh);
  assert.equal(b.nextArg, undefined);
});

test("logout-all raises the token version and clears the cookies", async (t) => {
  const u = userRecord();
  t.mock.method(User, "findById", async () => u);
  const res = makeRes();
  await authCtrl.logoutAll({ user: DEV }, res);
  assert.equal(u.tokenVersion, 1);
  assert.equal(res.body.loggedOut, true);
  assert.match(String(res.headers["Set-Cookie"]), /Max-Age=0/);
});

test("change password: wrong current, weak new and unchanged passwords are refused; success ends other sessions", async (t) => {
  const u = userRecord();
  t.mock.method(User, "findById", async () => u);
  const run = async (body) => { const res = makeRes(); await authCtrl.changePassword({ user: DEV, headers: {}, body }, res); return res; };
  assert.equal((await run({ currentPassword: "Wrong1234", newPassword: "Newpass123" })).statusCode, 400);
  assert.equal((await run({ currentPassword: "Oldpass12", newPassword: "short" })).statusCode, 400);
  assert.equal((await run({ currentPassword: "Oldpass12", newPassword: "Oldpass12" })).statusCode, 400);
  assert.equal((await run({})).statusCode, 400);
  const ok = await run({ currentPassword: "Oldpass12", newPassword: "Newpass123" });
  assert.equal(ok.statusCode, 200);
  assert.equal(u.tokenVersion, 1);
  assert.ok(bcrypt.compareSync("Newpass123", u.passwordHash));
  assert.match(String(ok.headers["Set-Cookie"]), /sbom_session=/);
});

// ---------- all packages ----------

const { Aggregator } = require("mingo");

// Scan.aggregate is answered by mingo (a JavaScript MongoDB engine) over fixture documents
function inventorySetup(t) {
  t.mock.method(Project, "find", () => chain([{ _id: ID(100), name: "Payments" }, { _id: ID(101), name: "=Evil" }]));
  const scans = [
    { _id: ID(20), projectId: ID(100), fileName: "package-lock.json", scannedAt: new Date("2026-02-01"), inventory: [
      { name: "lodash", version: "4.17.15", ecosystem: "npm", dependencyType: "direct", license: "MIT", licenseRisk: "low" },
      { name: "clean-pkg", version: "1.0.0", ecosystem: "npm", dependencyType: "transitive", license: "MIT", licenseRisk: "low" },
    ] },
    { _id: ID(19), projectId: ID(100), fileName: "package-lock.json", scannedAt: new Date("2026-01-01"), inventory: [{ name: "old-only", version: "1", ecosystem: "npm" }] },
    { _id: ID(21), projectId: ID(101), fileName: "requirements.txt", scannedAt: new Date("2026-02-02"), inventory: [{ name: "django", version: "3.0", ecosystem: "PyPI", license: "BSD" }] },
  ];
  const findings = [
    { scanId: ID(20), projectId: ID(100), ecosystem: "npm", packageName: "lodash", installedVersion: "4.17.15", cveId: "CVE-1", severity: "critical", severityRank: 4, isKev: true, epssScore: 90, fixedVersion: "4.17.21", status: "open", dependencyType: "direct", license: "MIT", licenseRisk: "low" },
  ];
  t.mock.method(Scan, "aggregate", (pipeline) =>
    Promise.resolve(new Aggregator(pipeline, { collectionResolver: () => findings }).run(scans)));
  t.mock.method(Scan, "find", () => chain(scans));
}

test("all-packages inventory: latest scan per file, includes clean packages, ranks KEV first", async (t) => {
  inventorySetup(t);
  const r = await inventory.runInventory(OWNER.id, {});
  const names = r.packages.map((p) => p.packageName);
  assert.ok(names.includes("clean-pkg"));
  assert.ok(names.includes("django"));
  assert.ok(!names.includes("old-only"), "older scan of the same file must not be counted");
  assert.equal(r.packages[0].packageName, "lodash");
  assert.equal(r.packages[0].isKev, true);
  assert.equal(r.packages[0].projects[0].projectName, "Payments");
  assert.equal(r.packages[0].sources[0].fileName, "package-lock.json");
  assert.equal(r.summary.totalPackages, 3);
  assert.equal(r.summary.kevCount, 1);
  assert.equal(r.summary.totalProjects, 2);
  assert.deepEqual(r.ecosystems, ["npm", "pypi"]);
});

test("all-packages filters, paging and spreadsheet-safe CSV export", async (t) => {
  inventorySetup(t);
  const only = await inventory.runInventory(OWNER.id, { kevOnly: "true" });
  assert.deepEqual(only.packages.map((p) => p.packageName), ["lodash"]);
  const eco = await inventory.runInventory(OWNER.id, { ecosystem: "pypi" });
  assert.deepEqual(eco.packages.map((p) => p.packageName), ["django"]);
  const search = await inventory.runInventory(OWNER.id, { q: "clean" });
  assert.equal(search.packages.length, 1);
  const byProject = await inventory.runInventory(OWNER.id, { q: "evil" });
  assert.deepEqual(byProject.packages.map((p) => p.packageName), ["django"]);
  const page = await inventory.runInventory(OWNER.id, {}, { page: 2, limit: 2 });
  assert.equal(page.packages.length, 1);
  assert.equal(page.total, 3);

  const listRes = makeRes();
  await inventory.listAllPackages({ user: OWNER, query: { page: "2", limit: "2" } }, listRes);
  assert.equal(listRes.body.pagination.totalPages, 2);

  const res = makeRes();
  await inventory.exportAllPackages({ user: OWNER, query: {} }, res);
  assert.match(res.headers["Content-Type"], /text\/csv/);
  assert.ok(res.body.startsWith("Ecosystem,Package,Version"));
  assert.ok(res.body.includes(`"'=Evil"`), "a project name that looks like a formula must be neutralised");
});

test("all-packages returns nothing for a user with no projects", async (t) => {
  t.mock.method(Project, "find", () => chain([]));
  const aggregate = t.mock.method(Scan, "aggregate", () => Promise.reject(new Error("must not be called")));
  const r = await inventory.runInventory(OUTSIDER.id, {});
  assert.deepEqual(r.packages, []);
  assert.equal(r.summary.totalPackages, 0);
  assert.equal(aggregate.mock.callCount(), 0);
});

// ---------- request id ----------

test("every request gets an X-Request-Id and a log line without the query string", () => {
  const lines = [];
  const original = console.log;
  console.log = (l) => lines.push(l);
  try {
    const handlers = {};
    const res = { headers: {}, setHeader(k, val) { this.headers[k] = val; }, on: (e, fn) => { handlers[e] = fn; }, statusCode: 200 };
    requestLog({ method: "GET", path: "/api/scans", url: "/api/scans?token=SECRET", headers: {} }, res, () => {});
    handlers.finish();
    assert.match(res.headers["X-Request-Id"], /^[0-9a-f-]{36}$/);
    assert.equal(lines.length, 1);
    assert.ok(!lines[0].includes("SECRET"));
    assert.equal(JSON.parse(lines[0]).path, "/api/scans");
  } finally {
    console.log = original;
  }
});
