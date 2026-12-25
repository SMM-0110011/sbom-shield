// Runs in its own process (node --test starts one per file), so the scanner can be replaced before the app loads
const test = require("node:test");
const assert = require("node:assert/strict");

let scanResult = { severityCounts: { critical: 0, high: 2, medium: 0, low: 0 }, kevCount: 0, licenseRiskCount: 0 };
const runScanPath = require.resolve("../utils/runScan");
require("../utils/runScan"); // load once so the cache entry exists
require.cache[runScanPath].exports = async () => ({
  scan: { ...scanResult, toObject() { return { ...scanResult, rawSnapshot: "must-not-leak" }; } },
  findingsCount: 2,
  alertKeys: [],
});

const { startServer } = require("./helpers");
const Project = require("../models/Project");

test("CI endpoint applies the project's gate policy (422 blocked / 200 passed) and never leaks the raw file", async (t) => {
  let gatePolicy = { failOnHigh: true };
  t.mock.method(Project, "findOne", async () => ({ _id: "p1", name: "P", webhookUrl: "", allowedLicenses: [], gatePolicy }));
  const { base, close } = await startServer();
  t.after(close);
  const send = () => {
    const form = new FormData();
    form.append("lockfile", new Blob(["{}"]), "package-lock.json");
    return fetch(`${base}/api/ci/scan`, { method: "POST", headers: { "x-api-key": "sbom_k" }, body: form });
  };

  const blocked = await send();
  assert.equal(blocked.status, 422);
  const body = await blocked.json();
  assert.equal(body.gate, "failed");
  assert.match(body.reason, /2 high CVEs/);
  assert.equal(body.policy.failOnHigh, true);
  assert.equal(body.scan.rawSnapshot, undefined);

  gatePolicy = { failOnHigh: false };
  const passed = await send();
  assert.equal(passed.status, 200);
  assert.equal((await passed.json()).gate, "passed");

  scanResult = { severityCounts: { critical: 1, high: 0 }, kevCount: 0, licenseRiskCount: 0 };
  assert.equal((await send()).status, 422); // default policy still blocks Critical
});
