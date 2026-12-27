require("./helpers");
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("fs");
const path = require("path");
const { buildSpec, listRoutes, SUMMARIES } = require("../scripts/gen-openapi");

test("every route has a written summary in the API description", () => {
  const missing = listRoutes().filter((r) => !SUMMARIES[`${r.method} ${r.path}`]).map((r) => `${r.method} ${r.path}`);
  assert.deepEqual(missing, [], "add a line to SUMMARIES in scripts/gen-openapi.js");
});

test("docs/openapi.json is up to date (run: npm run openapi)", () => {
  const onDisk = JSON.parse(fs.readFileSync(path.join(__dirname, "..", "..", "docs", "openapi.json"), "utf8"));
  assert.deepEqual(onDisk, buildSpec());
});

test("protected operations declare security; public ones declare none", () => {
  const spec = buildSpec();
  assert.deepEqual(spec.paths["/api/auth/login"].post.security, []);
  assert.deepEqual(spec.paths["/api/ci/scan"].post.security, []);
  assert.ok(spec.paths["/api/packages"].get.security.length === 2);
  assert.ok(Object.keys(spec.paths).length >= 20);
});
