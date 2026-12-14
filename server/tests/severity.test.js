const test = require("node:test");
const assert = require("node:assert/strict");
const rateSeverity = require("../utils/severity");

const v3 = (metrics) => ({ severity: [{ type: "CVSS_V3", score: `CVSS:3.1/${metrics}` }] });

test("rates advisories from their CVSS vector", () => {
  assert.equal(rateSeverity(v3("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")), "critical");
  assert.equal(rateSeverity(v3("AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H")), "high");
  assert.equal(rateSeverity(v3("AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N")), "low");
});

test("prefers the published label and reports missing ratings", () => {
  assert.equal(rateSeverity({ database_specific: { severity: "MODERATE" } }), "medium");
  assert.equal(rateSeverity({}), null);
});
