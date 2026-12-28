const test = require("node:test");
const assert = require("node:assert/strict");
const crypto = require("crypto");
const { makeRes, chain, ID, fakeProject, OWNER } = require("./helpers");
const Project = require("../models/Project");
const Scan = require("../models/Scan");
const Finding = require("../models/Finding");
const scanCtrl = require("../controllers/scanController");
const signing = require("../utils/signing");
const { toVex } = require("../utils/exporters");

const scan = { _id: ID(50), projectId: ID(100), scannedAt: new Date("2026-02-01"),
  inventory: [{ name: "lodash", version: "4.17.15", ecosystem: "npm", dependencyType: "direct", license: "MIT" },
              { name: "ejs", version: "2.5.5", ecosystem: "npm", dependencyType: "direct", license: "" }] };
const mk = (o) => ({ ecosystem: "npm", severity: "high", status: "open", advisorySummary: "x", ...o });
const findings = [
  mk({ cveId: "CVE-1", packageName: "lodash", installedVersion: "4.17.15" }),
  mk({ cveId: "CVE-2", packageName: "ejs", installedVersion: "2.5.5", status: "patched" }),
  mk({ cveId: "CVE-3", packageName: "ejs", installedVersion: "2.5.5", status: "accepted_risk", remediationNote: "not reachable" }),
  mk({ cveId: "CVE-4", packageName: "ejs", installedVersion: "2.5.5", status: "in_progress" }),
];

test("VEX maps finding status to CycloneDX analysis states", () => {
  const doc = toVex(scan, { _id: ID(100), name: "Demo" }, findings);
  const by = Object.fromEntries(doc.vulnerabilities.map((v) => [v.id, v.analysis]));
  assert.equal(by["CVE-1"].state, "exploitable");
  assert.deepEqual(by["CVE-1"].response, ["update"]);
  assert.equal(by["CVE-2"].state, "resolved");
  assert.equal(by["CVE-3"].state, "not_affected");
  assert.equal(by["CVE-3"].detail, "not reachable");
  assert.equal(by["CVE-4"].state, "in_triage");
  assert.equal(doc.specVersion, "1.5");
});

test("signature verifies, and fails if one byte of the body changes", () => {
  const body = JSON.stringify({ a: 1 });
  const sig = signing.sign(body);
  assert.equal(signing.verify(body, sig), true);
  assert.equal(signing.verify(body + " ", sig), false);
  assert.equal(signing.verify(body, sig, crypto.generateKeyPairSync("ed25519").publicKey.export({ type: "spki", format: "pem" })), false);
});

test("SBOM_SIGNING_KEY is used when set", () => {
  const prev = process.env.SBOM_SIGNING_KEY;
  process.env.SBOM_SIGNING_KEY = signing.generateKeyBase64();
  signing.reset();
  assert.equal(signing.isDerivedKey(), false);
  const id = signing.keyId();
  delete process.env.SBOM_SIGNING_KEY; signing.reset();
  assert.notEqual(signing.keyId(), id);
  assert.equal(signing.isDerivedKey(), true);
  if (prev) process.env.SBOM_SIGNING_KEY = prev;
  signing.reset();
});

test("export route: ?sign=true adds headers that verify against the sent body; no flag adds none", async (t) => {
  t.mock.method(Scan, "findById", () => chain(scan));
  t.mock.method(Project, "findById", async () => fakeProject());
  t.mock.method(Finding, "find", () => chain(findings));
  const signed = makeRes();
  await scanCtrl.exportScan({ user: OWNER, params: { scanId: ID(50) }, query: { format: "vex", sign: "true" } }, signed);
  const sig = signed.headers?.["X-SBOM-Signature"] ?? signed.headers?.["x-sbom-signature"];
  assert.ok(sig, "signature header present");
  assert.equal(signing.verify(signed.body, sig), true);
  const plain = makeRes();
  await scanCtrl.exportScan({ user: OWNER, params: { scanId: ID(50) }, query: { format: "vex" } }, plain);
  assert.equal(plain.headers?.["X-SBOM-Signature"], undefined);
});

test("signing-key endpoint returns only the public key", () => {
  const res = makeRes();
  scanCtrl.signingKey({}, res);
  assert.match(res.body.publicKeyPem, /BEGIN PUBLIC KEY/);
  assert.ok(!JSON.stringify(res.body).includes("PRIVATE"));
});
