const test = require("node:test");
const assert = require("node:assert/strict");
const { makeRes, chain, ID, fakeProject, OWNER, DEV } = require("./helpers");

const Project = require("../models/Project");
const Scan = require("../models/Scan");
const Finding = require("../models/Finding");
const Activity = require("../models/Activity");
const projectCtrl = require("../controllers/projectController");
const scanCtrl = require("../controllers/scanController");
const { getHistory } = require("../controllers/historyController");
const { diffInventory } = require("../utils/runScan");

// ---------- deletion is recorded: who, what, and which packages ----------

test("deleting a scan writes WHO deleted WHAT (with the package list) before anything is removed", async (t) => {
  const order = [];
  const scan = { _id: ID(50), projectId: ID(100), fileName: "package-lock.json", totalPackages: 3, scannedAt: new Date("2026-02-01"),
    inventory: [{ name: "lodash", version: "4.17.15" }, { name: "left-pad", version: "1.0.0" }, { name: "clean", version: "1.0.0" }] };
  t.mock.method(Scan, "findById", () => chain(scan));
  t.mock.method(Project, "findById", async () => fakeProject());
  t.mock.method(Finding, "countDocuments", async () => 4);
  let logged;
  t.mock.method(Activity, "create", async (doc) => { order.push("log"); logged = doc; });
  t.mock.method(Finding, "deleteMany", async () => order.push("findings"));
  t.mock.method(Scan, "deleteOne", async () => order.push("scan"));
  const res = makeRes();
  await scanCtrl.deleteScan({ user: OWNER, params: { scanId: ID(50) } }, res);
  assert.deepEqual(order, ["log", "findings", "scan"]);
  assert.equal(res.body.deleted, true);
  assert.equal(logged.userName, OWNER.name);
  assert.equal(logged.type, "deletion");
  assert.equal(logged.action, "deleted a scan");
  assert.equal(logged.projectName, "Demo");
  assert.equal(String(logged.projectOwnerId), ID(1));
  assert.deepEqual(logged.meta.removed, ["lodash@4.17.15", "left-pad@1.0.0", "clean@1.0.0"]);
  assert.equal(logged.meta.findingCount, 4);
  assert.match(logged.detail, /3 package\(s\) and 4 finding\(s\) removed/);
});

test("a developer cannot delete a scan, and nothing is logged or removed", async (t) => {
  t.mock.method(Scan, "findById", () => chain({ _id: ID(50), projectId: ID(100), fileName: "x", inventory: [] }));
  t.mock.method(Project, "findById", async () => fakeProject());
  const create = t.mock.method(Activity, "create", async () => ({}));
  const del = t.mock.method(Scan, "deleteOne", async () => ({}));
  const res = makeRes();
  await scanCtrl.deleteScan({ user: DEV, params: { scanId: ID(50) } }, res);
  assert.equal(res.statusCode, 403);
  assert.equal(create.mock.callCount(), 0);
  assert.equal(del.mock.callCount(), 0);
});

test("deleting a project KEEPS its history and adds a final 'deleted the project' line", async (t) => {
  const order = [];
  t.mock.method(Project, "findById", async () => fakeProject());
  t.mock.method(Scan, "countDocuments", async () => 2);
  t.mock.method(Finding, "countDocuments", async () => 9);
  let logged;
  t.mock.method(Activity, "create", async (d) => { order.push("log"); logged = d; });
  const actDelete = t.mock.method(Activity, "deleteMany", async () => order.push("activity-deleted"));
  t.mock.method(Finding, "deleteMany", async () => order.push("findings"));
  t.mock.method(Scan, "deleteMany", async () => order.push("scans"));
  t.mock.method(Project, "deleteOne", async () => order.push("project"));
  const res = makeRes();
  await projectCtrl.deleteProject({ user: OWNER, params: { projectId: ID(100) } }, res);
  assert.deepEqual(order, ["log", "findings", "scans", "project"]);
  assert.equal(actDelete.mock.callCount(), 0, "the audit trail must not be deleted");
  assert.equal(logged.type, "deletion");
  assert.equal(logged.userName, OWNER.name);
  assert.match(logged.detail, /2 scan\(s\) and 9 finding\(s\) removed/);
});

test("if deleting a project fails part-way, the project stays and the attempt is on record", async (t) => {
  t.mock.method(Project, "findById", async () => fakeProject());
  t.mock.method(Scan, "countDocuments", async () => 0);
  t.mock.method(Finding, "countDocuments", async () => 0);
  const log = t.mock.method(Activity, "create", async () => ({}));
  t.mock.method(Finding, "deleteMany", async () => ({}));
  t.mock.method(Scan, "deleteMany", async () => { throw new Error("db hiccup"); });
  const del = t.mock.method(Project, "deleteOne", async () => ({}));
  await assert.rejects(projectCtrl.deleteProject({ user: OWNER, params: { projectId: ID(100) } }, makeRes()), /db hiccup/);
  assert.equal(del.mock.callCount(), 0);
  assert.equal(log.mock.callCount(), 1);
});

// ---------- package changes ----------

test("diffInventory lists removed and added name@version", () => {
  const d = diffInventory(
    [{ name: "lodash", version: "4.17.15" }, { name: "left-pad", version: "1.0.0" }],
    [{ name: "lodash", version: "4.17.21" }, { name: "left-pad", version: "1.0.0" }, { name: "new", version: "1.0.0" }]
  );
  assert.deepEqual(d.removed, ["lodash@4.17.15"]);
  assert.deepEqual(d.added, ["lodash@4.17.21", "new@1.0.0"]);
});

// ---------- the history endpoint ----------

function historySetup(t, { live = [{ _id: ID(100), name: "Payments" }, { _id: ID(101), name: "Billing" }], deleted = [], lines = [] } = {}) {
  t.mock.method(Project, "find", () => chain(live));
  t.mock.method(Activity, "aggregate", async () => deleted);
  const seen = {};
  t.mock.method(Activity, "countDocuments", async (f) => { seen.count = f; return lines.length; });
  t.mock.method(Activity, "find", (f) => { seen.find = f; return chain(lines); });
  t.mock.method(Activity, "distinct", async (_f, q) => { seen.distinct = q; return ["Zed", "Asha"]; });
  return seen;
}

test("history: all projects by default, lists live and deleted projects for the selector", async (t) => {
  const lines = [
    { _id: ID(1), projectId: ID(100), projectName: "Payments", userName: "Asha", action: "deleted a scan", type: "deletion", meta: { removed: ["a@1"] }, createdAt: new Date() },
    { _id: ID(2), projectId: ID(777), projectName: "Old project", userName: "Asha", action: "deleted the project", type: "deletion", createdAt: new Date() },
  ];
  const seen = historySetup(t, { deleted: [{ _id: ID(777), name: "Old project" }], lines });
  const res = makeRes();
  await getHistory({ user: OWNER, query: {} }, res);
  assert.equal(res.statusCode, 200);
  assert.deepEqual(res.body.projects.map((p) => [p.name, p.deleted]), [["Billing", false], ["Old project", true], ["Payments", false]]);
  assert.equal(res.body.items[0].projectDeleted, false);
  assert.equal(res.body.items[1].projectDeleted, true);
  assert.deepEqual(res.body.people, ["Asha", "Zed"]);
  assert.ok(res.body.types.includes("deletion") && res.body.types.includes("package"));
  assert.equal(seen.find.projectId.$in.length, 3, "two live projects + one deleted");
  assert.equal(String(seen.find.$or[1].projectOwnerId), ID(1), "deleted projects only for their owner");
});

test("history: one project can be selected; one the person cannot open is a 404", async (t) => {
  const seen = historySetup(t);
  const ok = makeRes();
  await getHistory({ user: OWNER, query: { projectId: ID(101), type: "deletion", user: "Asha", q: "lodash(" } }, ok);
  assert.equal(ok.statusCode, 200);
  assert.equal(seen.find.projectId.$in.length, 1);
  assert.equal(String(seen.find.projectId.$in[0]), ID(101));
  assert.equal(seen.find.type, "deletion");
  assert.equal(seen.find.userName, "Asha");
  assert.ok(seen.find.$and[0].$or[1].detail.$regex.includes("\\("), "search text is escaped, not run as a pattern");

  for (const bad of [ID(555), "not-an-id", { $ne: 1 }]) {
    const res = makeRes();
    await getHistory({ user: OWNER, query: { projectId: bad } }, res);
    assert.equal(res.statusCode, 404);
  }
  const type = makeRes();
  await getHistory({ user: OWNER, query: { type: "nope" } }, type);
  assert.equal(type.statusCode, 400);
});

test("history: paging is done by the database", async (t) => {
  historySetup(t);
  const res = makeRes();
  await getHistory({ user: OWNER, query: { page: "2", limit: "500" } }, res);
  assert.equal(res.body.pagination.limit, 100, "limit is capped");
  assert.equal(res.body.pagination.page, 2);
});
