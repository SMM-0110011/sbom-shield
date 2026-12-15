const test = require("node:test");
const assert = require("node:assert/strict");
const parse = require("../utils/parseLockfile");
const { extractFixedVersion } = require("../utils/fixedVersion");
const createFailureLimiter = require("../middleware/failureLimiter");

const bun = `{
  "lockfileVersion": 1,
  "workspaces": { "": { "name": "app", "dependencies": { "express": "^4.18.0", }, }, },
  "packages": {
    "express": ["express@4.18.2", "", { "dependencies": { "accepts": "~1.3.8" } }, "sha512-x"],
    "accepts": ["accepts@1.3.8", "", {}, "sha512-y"],
    "app": ["app@workspace:."],
  },
}`;

test("reads bun.lock with direct and transitive packages", () => {
  const { packages, format } = parse(bun, "bun.lock");
  assert.equal(format, "bun.lock");
  assert.deepEqual(packages.map((p) => [p.name, p.version, p.dependencyType, p.parentPackage]), [
    ["express", "4.18.2", "direct", ""],
    ["accepts", "1.3.8", "transitive", "express"],
  ]);
});

test("CycloneDX names match what OSV expects", () => {
  const bom = { bomFormat: "CycloneDX", components: [
    { name: "log4j-core", group: "org.apache.logging.log4j", version: "2.14.1", purl: "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1" },
    { name: "text", version: "v0.3.7", purl: "pkg:golang/golang.org/x/text@v0.3.7" },
    { name: "core", version: "1.0.0", purl: "pkg:npm/%40babel/core@1.0.0" },
  ] };
  const names = parse(JSON.stringify(bom), "bom.json").packages.map((p) => `${p.name}@${p.version}`);
  assert.deepEqual(names, ["org.apache.logging.log4j:log4j-core@2.14.1", "golang.org/x/text@0.3.7", "@babel/core@1.0.0"]);
});

test("fixed version is newer than installed and stays on the same major", () => {
  const vuln = { affected: [{ package: { name: "x" }, ranges: [{ events: [{ fixed: "1.2.5" }, { fixed: "2.0.1" }, { fixed: "0.9.9" }] }] }] };
  assert.equal(extractFixedVersion(vuln, "x", "2.0.0"), "2.0.1");
  assert.equal(extractFixedVersion(vuln, "x", "1.0.0"), "1.2.5");
  assert.equal(extractFixedVersion(vuln, "x", "3.0.0"), "");
});

test("login limiter blocks after 5 failures and recovers", () => {
  let t = 0;
  const l = createFailureLimiter({ max: 5, windowMs: 1000, now: () => t });
  for (let i = 0; i < 5; i++) l.fail("a");
  assert.ok(l.blockedFor("a") > 0);
  assert.equal(l.blockedFor("b"), 0);
  t = 1500;
  assert.equal(l.blockedFor("a"), 0);
});
