const test = require("node:test");
const assert = require("node:assert/strict");
const parseDependencyInput = require("../utils/parseLockfile");
const evaluateLicense = require("../utils/licenseEvaluator");

test("parses npm lockfile v3 direct and transitive lineage", () => {
  const sample = JSON.stringify({
    lockfileVersion: 3,
    packages: {
      "": { dependencies: { express: "^4.17.1" } },
      "node_modules/express": { version: "4.17.1", license: "MIT", dependencies: { qs: "6.7.0" } },
      "node_modules/qs": { version: "6.7.0", license: "BSD-3-Clause" },
    },
  });
  const parsed = parseDependencyInput(sample, "package-lock.json");
  assert.equal(parsed.ecosystem, "npm");
  assert.equal(parsed.packages.length, 2);
  const qs = parsed.packages.find((p) => p.name === "qs");
  assert.equal(qs.dependencyType, "transitive");
  assert.equal(qs.parentPackage, "express");
});

test("parses Python requirements.txt", () => {
  const reqTxt = "Flask==1.0.2\nrequests==2.19.1\n# comment";
  const parsed = parseDependencyInput(reqTxt, "requirements.txt");
  assert.equal(parsed.ecosystem, "PyPI");
  assert.equal(parsed.packages.length, 2);
});

test("parses Go go.mod", () => {
  const goMod = "module example.com/app\ngo 1.21\nrequire (\n  github.com/gin-gonic/gin v1.9.1\n)";
  const parsed = parseDependencyInput(goMod, "go.mod");
  assert.equal(parsed.ecosystem, "Go");
  assert.equal(parsed.packages[0].version, "1.9.1");
});

test("evaluates GPL-3.0 as high license risk", () => {
  assert.equal(evaluateLicense("MIT", ["MIT", "Apache-2.0"]), "low");
  assert.equal(evaluateLicense("GPL-3.0", ["MIT", "Apache-2.0"]), "high");
});
