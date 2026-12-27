// Runs against a REAL MongoDB. Skipped unless MONGO_TEST_URI is set, for example:
//   MONGO_TEST_URI=mongodb://127.0.0.1:27017/sbomshield_test npm run test:integration
// GitHub Actions starts a MongoDB service container and sets this variable (see .github/workflows/ci.yml).
process.env.JWT_SECRET = process.env.JWT_SECRET || "integration-secret-integration-secret-12345";
const test = require("node:test");
const assert = require("node:assert/strict");

const URI = process.env.MONGO_TEST_URI;
const skip = URI ? false : "set MONGO_TEST_URI to run the real-database tests";

const mongoose = require("mongoose");
const User = require("../../models/User");
const Project = require("../../models/Project");
const Scan = require("../../models/Scan");
const Finding = require("../../models/Finding");
const LoginAttempt = require("../../models/LoginAttempt");
const { runInventory } = require("../../controllers/inventoryController");
const { createLockout } = require("../../middleware/lockout");

test.before(async () => {
  if (skip) return;
  await mongoose.connect(URI);
  await mongoose.connection.dropDatabase();
  await Promise.all([User, Project, Scan, Finding, LoginAttempt].map((m) => m.init()));
});
test.after(async () => {
  if (skip) return;
  await mongoose.connection.dropDatabase();
  await mongoose.disconnect();
});

const inv = (name, version, o = {}) => ({ name, version, ecosystem: "npm", dependencyType: "transitive", license: "MIT", licenseRisk: "low", ...o });

test("all-packages aggregation on real MongoDB", { skip }, async () => {
  const owner = await User.create({ name: "Owner", email: "o@x.io", passwordHash: "x" });
  const p1 = await Project.create({ name: "One", ownerId: owner._id });
  const p2 = await Project.create({ name: "Two", ownerId: owner._id });
  const oldScan = await Scan.create({ projectId: p1._id, fileName: "package-lock.json", scannedAt: new Date("2026-01-01"), inventory: [inv("old-only", "1")] });
  const s1 = await Scan.create({ projectId: p1._id, fileName: "package-lock.json", scannedAt: new Date("2026-02-01"), inventory: [inv("lodash", "4.17.15", { dependencyType: "direct" }), inv("clean", "1.0.0")] });
  const s2 = await Scan.create({ projectId: p2._id, fileName: "requirements.txt", scannedAt: new Date("2026-02-02"), inventory: [inv("lodash", "4.17.15"), inv("django", "3.0", { ecosystem: "PyPI", license: "BSD" })] });
  await Finding.create({ scanId: s1._id, projectId: p1._id, packageName: "lodash", installedVersion: "4.17.15", cveId: "CVE-1", severity: "critical", isKev: true, epssScore: 90, fixedVersion: "4.17.21", dependencyType: "direct" });
  await Finding.create({ scanId: oldScan._id, projectId: p1._id, packageName: "old-only", installedVersion: "1", cveId: "CVE-OLD", severity: "high" });

  const all = await runInventory(owner._id, {});
  const names = all.packages.map((p) => p.packageName);
  assert.deepEqual([...names].sort(), ["clean", "django", "lodash"], "old scans are ignored");
  assert.equal(all.packages[0].packageName, "lodash", "KEV first");
  assert.equal(all.packages[0].projects.length, 2);
  assert.equal(all.summary.totalProjects, 2);
  assert.equal(all.total, 3);

  assert.equal((await runInventory(owner._id, { kevOnly: "true" })).total, 1);
  assert.equal((await runInventory(owner._id, { ecosystem: "pypi" })).packages[0].packageName, "django");
  assert.equal((await runInventory(owner._id, { projectId: String(p2._id) })).total, 2);
  assert.equal((await runInventory(owner._id, { q: "two" })).total, 2, "search by project name");
  const page2 = await runInventory(owner._id, {}, { page: 2, limit: 2 });
  assert.equal(page2.packages.length, 1);
  assert.equal(page2.total, 3);
});

test("unique indexes: duplicate email and duplicate project name per owner", { skip }, async () => {
  await User.create({ name: "A", email: "dup@x.io", passwordHash: "x" });
  await assert.rejects(User.create({ name: "B", email: "dup@x.io", passwordHash: "x" }), (e) => e.code === 11000);
  const owner = await User.findOne({ email: "dup@x.io" });
  await Project.create({ name: "Same", ownerId: owner._id });
  await assert.rejects(Project.create({ name: "Same", ownerId: owner._id }), (e) => e.code === 11000);
});

test("login lockout in MongoDB: counts atomically across instances and expires", { skip }, async () => {
  const a = createLockout({ max: 3, windowMs: 60000 });
  const b = createLockout({ max: 3, windowMs: 60000 });
  a.useMongo(LoginAttempt);
  b.useMongo(LoginAttempt);
  await Promise.all([a.fail("pair"), b.fail("pair"), a.fail("pair")]);
  assert.ok((await b.blockedFor("pair")) > 0, "three concurrent failures from two instances all counted");
  await a.reset("pair");
  assert.equal(await b.blockedFor("pair"), 0);
  const ttl = (await LoginAttempt.collection.indexes()).find((i) => i.key.expireAt === 1);
  assert.equal(ttl.expireAfterSeconds, 0);
});
