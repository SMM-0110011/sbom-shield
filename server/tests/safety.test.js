const test = require("node:test");
const assert = require("node:assert/strict");
const evaluateLicense = require("../utils/licenseEvaluator");
const queryOsvBatch = require("../utils/osvClient");

test("license edge cases", () => {
  assert.equal(evaluateLicense("UNKNOWN", ["MIT"]), "medium");
  assert.equal(evaluateLicense("LGPL-3.0", ["MIT"]), "medium");
  assert.equal(evaluateLicense("(MIT OR GPL-3.0)", ["MIT"]), "low");
  assert.equal(evaluateLicense("MIT AND GPL-3.0", ["MIT"]), "high");
});

test("OSV outage aborts the scan instead of reporting clean", async (t) => {
  t.mock.method(global, "fetch", async () => ({ ok: false, status: 503 }));
  await assert.rejects(queryOsvBatch([{ name: "a", version: "1.0.0" }]), /scan aborted/);
});
