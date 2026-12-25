const test = require("node:test");
const assert = require("node:assert/strict");
const { startServer, tokenFor, userLookup, ID, ID2 } = require("./helpers");
const User = require("../models/User");
const Project = require("../models/Project");
const Scan = require("../models/Scan");
const Finding = require("../models/Finding");
const Activity = require("../models/Activity");
const { evaluateGate, normalizeGatePolicy } = require("../utils/gatePolicy");
const { diffFindings, findingKey } = require("../utils/compareScans");
const { hashCiKey } = require("../utils/apiKey");

const alice = { _id: ID, name: "Alice", email: "alice@example.com", role: "developer", tokenVersion: 0 };
const auth = () => ({ Authorization: `Bearer ${tokenFor(ID)}`, "Content-Type": "application/json" });
const OID = (n) => "64b7f0c2a1b2c3d4e5f6" + String(1000 + n);

// ---------- CI gate policy ----------

test("gate policy: defaults block critical, KEV and license; high only when switched on", () => {
  const scan = { severityCounts: { critical: 0, high: 4 }, kevCount: 0, licenseRiskCount: 0 };
  assert.equal(evaluateGate(scan, undefined).failed, false);
  const strict = evaluateGate(scan, { failOnHigh: true });
  assert.equal(strict.failed, true);
  assert.deepEqual(strict.reasons, ["4 high CVEs"]);
  const lenient = evaluateGate({ severityCounts: { critical: 2 }, kevCount: 1, licenseRiskCount: 3 }, { failOnCritical: false, failOnKev: false, failOnLicense: false });
  assert.equal(lenient.failed, false);
  // junk input cannot weaken the policy: non-booleans fall back to the defaults
  assert.deepEqual(normalizeGatePolicy({ failOnCritical: "no", evil: true }), { failOnCritical: true, failOnHigh: false, failOnKev: true, failOnLicense: true });
});

test("project settings accept only boolean gate-policy switches", async (t) => {
  const saved = [];
  const project = { ownerId: ID, members: [], name: "P", gatePolicy: {}, toObject() { return { ...this }; }, save: async () => saved.push(JSON.stringify(project.gatePolicy)) };
  t.mock.method(User, "findById", userLookup(alice));
  t.mock.method(Project, "findById", async () => project);
  t.mock.method(Activity, "create", async () => ({}));
  const { base, close } = await startServer();
  t.after(close);
  const put = (gatePolicy) => fetch(`${base}/api/projects/${ID2}`, { method: "PUT", headers: auth(), body: JSON.stringify({ gatePolicy }) });
  assert.equal((await put({ failOnHigh: true })).status, 200);
  assert.equal(JSON.parse(saved[0]).failOnHigh, true);
  assert.equal((await put({ failOnHigh: "yes" })).status, 400);
  assert.equal((await put({ admin: true })).status, 400);
  assert.equal((await put([true])).status, 400);
});

// ---------- scan comparison ----------

test("diffFindings reports new, fixed and unchanged findings, most severe first", () => {
  const f = (pkg, v, cve, sev) => ({ packageName: pkg, installedVersion: v, cveId: cve, severity: sev });
  const baseline = [f("lodash", "4.17.15", "CVE-1", "high"), f("minimist", "1.2.5", "CVE-2", "critical"), f("mit-lib", "1.0.0", null, "none")];
  const current = [f("lodash", "4.17.15", "CVE-1", "high"), f("axios", "0.21.1", "CVE-3", "medium"), f("log4js", "6.3.0", "CVE-4", "critical")];
  const d = diffFindings(current, baseline);
  assert.deepEqual(d.summary, { added: 2, resolved: 2, unchanged: 1 });
  assert.deepEqual(d.added.map((x) => x.packageName), ["log4js", "axios"]);
  assert.deepEqual(d.resolved.map((x) => x.packageName), ["minimist", "mit-lib"]);
  assert.notEqual(findingKey(f("a", "1", "CVE-1")), findingKey(f("a", "2", "CVE-1"))); // same CVE on another version is a different finding
});

test("compare endpoint: same-project only, access checked, diff returned", async (t) => {
  const scans = { [ID2]: { _id: ID2, projectId: "p1", fileName: "a.json", scannedAt: new Date() }, [OID(1)]: { _id: OID(1), projectId: "p1", fileName: "a.json", scannedAt: new Date() }, [OID(2)]: { _id: OID(2), projectId: "p2", fileName: "a.json", scannedAt: new Date() } };
  let owner = ID;
  t.mock.method(User, "findById", userLookup(alice));
  t.mock.method(Scan, "findById", async (id) => scans[id] || null);
  t.mock.method(Project, "findById", async () => ({ ownerId: owner, members: [] }));
  t.mock.method(Finding, "find", ({ scanId }) => ({ select: () => ({ lean: async () => (scanId === ID2 ? [{ packageName: "x", installedVersion: "1", cveId: "CVE-9", severity: "high" }] : []) }) }));
  const { base, close } = await startServer();
  t.after(close);
  const get = (a, b) => fetch(`${base}/api/scans/${a}/compare/${b}`, { headers: auth() });

  const ok = await get(ID2, OID(1));
  assert.equal(ok.status, 200);
  assert.deepEqual((await ok.json()).summary, { added: 1, resolved: 0, unchanged: 0 });
  assert.equal((await get(ID2, OID(2))).status, 400); // different projects
  assert.equal((await get(ID2, OID(9))).status, 404);
  assert.equal((await get(ID2, "not-an-id")).status, 404);
  owner = "someone-else";
  assert.equal((await get(ID2, OID(1))).status, 404); // outsider
});

// ---------- bulk triage ----------

test("bulk update: validates input, keeps Critical/High risk-acceptance for security leads", async (t) => {
  const calls = [];
  let owner = ID;
  t.mock.method(User, "findById", userLookup(alice));
  t.mock.method(Scan, "findById", async () => ({ _id: ID2, projectId: "p1" }));
  t.mock.method(Project, "findById", async () => ({ ownerId: owner, members: [] }));
  t.mock.method(Activity, "create", async () => ({}));
  t.mock.method(Finding, "countDocuments", async () => 3);
  t.mock.method(Finding, "updateMany", async (filter, update) => { calls.push({ filter, update }); return { matchedCount: filter.severity ? 1 : 3 }; });
  const { base, close } = await startServer();
  t.after(close);
  const patch = (body) => fetch(`${base}/api/scans/${ID2}/findings`, { method: "PATCH", headers: auth(), body: JSON.stringify(body) });
  const ids = [OID(1), OID(2), OID(3)];

  // owner = security lead of the project: everything may be accepted
  let r = await patch({ ids, status: "accepted_risk" });
  assert.deepEqual(await r.json(), { updated: 3, skippedForRole: 0, notFound: 0 });
  assert.equal(calls[0].filter.severity, undefined);

  // a plain developer in someone else's project: Critical/High are excluded in the database filter
  owner = "someone-else";
  Project.findById.mock.restore();
  t.mock.method(Project, "findById", async () => ({ ownerId: "someone-else", members: [{ userId: ID, role: "developer" }] }));
  r = await patch({ ids, status: "accepted_risk" });
  assert.deepEqual(await r.json(), { updated: 1, skippedForRole: 2, notFound: 0 });
  assert.deepEqual(calls[1].filter.severity, { $nin: ["critical", "high"] });
  assert.equal(calls[1].filter.scanId, ID2); // can never touch another scan's findings

  assert.equal((await patch({ ids, status: "bogus" })).status, 400);
  assert.equal((await patch({ ids: [], status: "open" })).status, 400);
  assert.equal((await patch({ ids: ["x"], status: "open" })).status, 400);
  assert.equal((await patch({ ids: Array.from({ length: 201 }, (_, i) => OID(i)), status: "open" })).status, 400);
  assert.equal((await patch({ ids: [{ $ne: 1 }], status: "open" })).status, 400);
});

// ---------- sessions, ops ----------

test("logout-all raises tokenVersion and clears the cookie", async (t) => {
  const updates = [];
  t.mock.method(User, "findById", userLookup(alice));
  t.mock.method(User, "updateOne", async (...a) => { updates.push(a); });
  const { base, close } = await startServer();
  t.after(close);
  const r = await fetch(`${base}/api/auth/logout-all`, { method: "POST", headers: auth() });
  assert.equal(r.status, 200);
  assert.deepEqual(updates[0][1], { $inc: { tokenVersion: 1 } });
  assert.match(r.headers.get("set-cookie"), /sbom_session=;/);
  assert.equal((await fetch(`${base}/api/auth/logout-all`, { method: "POST" })).status, 401);
});

test("every response has a request id; /api/ready is 503 without a database", async (t) => {
  const { base, close } = await startServer();
  t.after(close);
  const a = await fetch(`${base}/api/health`);
  const b = await fetch(`${base}/api/health`);
  assert.match(a.headers.get("x-request-id"), /^[0-9a-f-]{36}$/);
  assert.notEqual(a.headers.get("x-request-id"), b.headers.get("x-request-id"));
  assert.equal((await a.json()).version, "2.6.3");
  const ready = await fetch(`${base}/api/ready`);
  assert.equal(ready.status, 503);
  assert.deepEqual(await ready.json(), { ready: false });
});

test("access log never contains query strings or secrets", async (t) => {
  const lines = [];
  process.env.LOG_REQUESTS = "on";
  t.after(() => { process.env.LOG_REQUESTS = "off"; });
  t.mock.method(console, "log", (l) => lines.push(l));
  const { base, close } = await startServer();
  t.after(close);
  await fetch(`${base}/api/health?token=SECRET123`, { headers: { "x-api-key": "sbom_SECRETKEY" } });
  await new Promise((r) => setTimeout(r, 50));
  const logged = lines.join("\n");
  assert.match(logged, /"path":"\/api\/health"/);
  assert.equal(logged.includes("SECRET"), false);
});
