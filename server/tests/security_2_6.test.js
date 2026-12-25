const test = require("node:test");
const assert = require("node:assert/strict");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const { startServer, tokenFor, userLookup, ID, ID2 } = require("./helpers");
const User = require("../models/User");
const Project = require("../models/Project");
const Scan = require("../models/Scan");
const Finding = require("../models/Finding");
const Activity = require("../models/Activity");
const { checkEnv } = require("../config/env");
const parseGithubUrl = require("../utils/githubUrl");
const { passwordProblem } = require("../middleware/validate");
const { hashCiKey } = require("../utils/apiKey");
const { diffAlertKeys, monitorProject } = require("../utils/monitorJob");
const executeScan = require("../utils/runScan");

const aliceDoc = { _id: ID, name: "Alice", email: "alice@example.com", role: "developer", tokenVersion: 0 };
const json = (body) => ({ headers: { "Content-Type": "application/json", "X-Requested-With": "SBOMShield" }, body: JSON.stringify(body) });

// ---------- sessions and tokens ----------

test("login sets an HttpOnly, SameSite=Strict cookie and a wrong password is rejected with 401", async (t) => {
  const hash = bcrypt.hashSync("Correct123", 4);
  t.mock.method(User, "findOne", async ({ email }) => (email === "alice@example.com" ? { ...aliceDoc, passwordHash: hash } : null));
  const { base, close } = await startServer();
  t.after(close);

  const ok = await fetch(`${base}/api/auth/login`, { method: "POST", ...json({ email: "alice@example.com", password: "Correct123" }) });
  assert.equal(ok.status, 200);
  const cookie = ok.headers.get("set-cookie");
  assert.match(cookie, /sbom_session=/);
  assert.match(cookie, /HttpOnly/i);
  assert.match(cookie, /SameSite=Strict/i);
  assert.match(cookie, /Path=\/api/);

  const bad = await fetch(`${base}/api/auth/login`, { method: "POST", ...json({ email: "alice@example.com", password: "Wrong1234" }) });
  assert.equal(bad.status, 401);
  const unknown = await fetch(`${base}/api/auth/login`, { method: "POST", ...json({ email: "nobody@example.com", password: "Wrong1234" }) });
  assert.equal(unknown.status, 401);
  assert.equal((await unknown.json()).error, (await bad.json()).error); // same message: no account enumeration
});

test("cookie sessions need the CSRF header on writes; Authorization-header calls do not", async (t) => {
  t.mock.method(User, "findById", userLookup(aliceDoc));
  t.mock.method(Project, "create", async (d) => ({ ...d, _id: ID2, toObject() { return { ...d, _id: ID2 }; }, $locals: { plainCiKey: "sbom_x" }, members: [], ownerId: ID }));
  t.mock.method(Activity, "create", async () => ({}));
  const { base, close } = await startServer();
  t.after(close);
  const token = tokenFor(ID);

  const noHeader = await fetch(`${base}/api/projects`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Cookie: `sbom_session=${token}` },
    body: JSON.stringify({ name: "My project" }),
  });
  assert.equal(noHeader.status, 403);

  const withHeader = await fetch(`${base}/api/projects`, {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-Requested-With": "SBOMShield", Cookie: `sbom_session=${token}` },
    body: JSON.stringify({ name: "My project" }),
  });
  assert.equal(withHeader.status, 201);

  const bearer = await fetch(`${base}/api/projects`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Authorization: `Bearer ${token}` },
    body: JSON.stringify({ name: "My project" }),
  });
  assert.equal(bearer.status, 201);
});

test("tokens from the wrong secret, with alg=none, for deleted users or after a password change are rejected", async (t) => {
  let user = aliceDoc;
  t.mock.method(User, "findById", () => ({ select: () => ({ lean: async () => user }) }));
  const { base, close } = await startServer();
  t.after(close);
  const call = (token) => fetch(`${base}/api/auth/me`, { headers: { Authorization: `Bearer ${token}` } });

  assert.equal((await call(tokenFor(ID))).status, 200);
  assert.equal((await call(tokenFor(ID, {}, "another-secret-another-secret-123456"))).status, 401);
  const none = Buffer.from('{"alg":"none","typ":"JWT"}').toString("base64url") + "." + Buffer.from(JSON.stringify({ id: ID, tv: 0 })).toString("base64url") + ".";
  assert.equal((await call(none)).status, 401);
  const expired = jwt.sign({ id: ID, tv: 0 }, process.env.JWT_SECRET, { algorithm: "HS256", expiresIn: -10 });
  assert.equal((await call(expired)).status, 401);
  user = { ...aliceDoc, tokenVersion: 1 }; // password changed after the token was issued
  assert.equal((await call(tokenFor(ID))).status, 401);
  user = null; // account deleted
  assert.equal((await call(tokenFor(ID))).status, 401);
  assert.equal((await fetch(`${base}/api/auth/me`)).status, 401);
});

test("responses carry hardening headers and do not reveal Express", async (t) => {
  const { base, close } = await startServer();
  t.after(close);
  const res = await fetch(`${base}/api/health`);
  assert.equal(res.headers.get("x-powered-by"), null);
  assert.match(res.headers.get("content-security-policy"), /default-src 'none'/);
  assert.equal(res.headers.get("cache-control"), "no-store");
  assert.equal(res.headers.get("x-frame-options"), "DENY");
  assert.equal(JSON.stringify(await res.json()).includes("localhost"), false);
});

test("start-up refuses a missing, short or placeholder JWT_SECRET", () => {
  assert.match(checkEnv({}), /required/);
  assert.match(checkEnv({ JWT_SECRET: "short" }), /32 characters/);
  assert.match(checkEnv({ JWT_SECRET: "change_this_to_a_strong_random_secret_key" }), /32 characters/);
  assert.equal(checkEnv({ JWT_SECRET: "a".repeat(48) }), "");
});

test("password rules: 8+ characters with a letter and a number", () => {
  assert.ok(passwordProblem("short1"));
  assert.ok(passwordProblem("onlyletters"));
  assert.ok(passwordProblem("12345678"));
  assert.equal(passwordProblem("Better2026"), "");
});

// ---------- CI key ----------

test("a new project stores only a hash of its CI key and exposes the plain key once", async () => {
  const p = new Project({ name: "Demo project", ownerId: ID });
  await p.validate();
  const plain = p.$locals.plainCiKey;
  assert.match(plain, /^sbom_[a-f0-9]{48}$/);
  assert.equal(p.ciKeyHash, hashCiKey(plain));
  assert.notEqual(p.ciKeyHash, plain);
  assert.equal(p.toObject().ciApiKey, undefined);
  const rotated = p.rotateCiKey();
  assert.notEqual(rotated, plain);
  assert.equal(p.ciKeyHash, hashCiKey(rotated));
});

test("CI gate looks the key up by hash and upgrades a legacy plain-text key", async (t) => {
  const seen = [];
  const proj = { _id: ID2, name: "P", webhookUrl: "", allowedLicenses: [] };
  t.mock.method(Project, "findOne", async (q) => { seen.push(q); return q.ciKeyHash === hashCiKey("sbom_good") ? proj : null; });
  const updates = [];
  t.mock.method(Project.collection, "findOne", async (q) => (q.ciApiKey === "sbom_legacy_key_value" ? { _id: ID2 } : null));
  t.mock.method(Project.collection, "updateOne", async (...a) => { updates.push(a); });
  t.mock.method(Project, "findById", async () => proj);
  const { base, close } = await startServer();
  t.after(close);
  const r = await fetch(`${base}/api/ci/scan`, { method: "POST", headers: { "x-api-key": "sbom_wrong" } });
  assert.equal(r.status, 403);
  assert.deepEqual(Object.keys(seen[0]), ["ciKeyHash"]); // never queried by the plain key
  assert.equal(JSON.stringify(seen).includes("sbom_wrong"), false);

  const r2 = await fetch(`${base}/api/ci/scan`, { method: "POST", headers: { "x-api-key": "sbom_legacy_key_value" } });
  assert.equal(r2.status, 400); // key accepted (past the 403), now fails only because no file was sent
  assert.equal(updates.length, 1);
  assert.ok(updates[0][1].$unset.ciApiKey === "");
  assert.equal(updates[0][1].$set.ciKeyHash, hashCiKey("sbom_legacy_key_value"));
});

// ---------- uploads and parse errors ----------

test("an unreadable or empty dependency file is a 4xx error, never a 500", async () => {
  const project = { _id: ID2, allowedLicenses: [] };
  await assert.rejects(executeScan({ project, rawText: "{not json", fileName: "package-lock.json" }), (e) => e.status === 400);
  await assert.rejects(executeScan({ project, rawText: "{}", fileName: "package-lock.json" }), (e) => e.status === 422 || e.status === 400);
  await assert.rejects(executeScan({ project, rawText: "", fileName: "requirements.txt" }), (e) => e.status === 422);
});

test("upload endpoint rejects unsupported file types (400) and oversize files (413)", async (t) => {
  t.mock.method(User, "findById", userLookup(aliceDoc));
  const { base, close } = await startServer();
  t.after(close);
  const send = (name, size) => {
    const form = new FormData();
    form.append("lockfile", new Blob([Buffer.alloc(size, "a")]), name);
    return fetch(`${base}/api/scans/${ID2}`, { method: "POST", headers: { Authorization: `Bearer ${tokenFor(ID)}` }, body: form });
  };
  const exe = await send("evil.exe", 10);
  assert.equal(exe.status, 400);
  assert.match((await exe.json()).error, /Unsupported file type/);
  const big = await send("package-lock.json", 11 * 1024 * 1024);
  assert.equal(big.status, 413);
});

// ---------- scan lists and sorting ----------

test("scan history never loads the raw file snapshot", () => {
  assert.equal(Scan.schema.path("rawSnapshot").options.select, false);
});

test("findings are sorted by the database before paging (severity rank, not alphabet)", async (t) => {
  const calls = [];
  const chain = {
    sort(s) { calls.push(["sort", s]); return chain; },
    skip(n) { calls.push(["skip", n]); return chain; },
    limit(n) { calls.push(["limit", n]); return chain; },
    lean: async () => [],
  };
  t.mock.method(User, "findById", userLookup(aliceDoc));
  t.mock.method(Scan, "findById", async () => ({ _id: ID2, projectId: ID2 }));
  t.mock.method(Project, "findById", async () => ({ ownerId: ID, members: [] }));
  t.mock.method(Finding, "countDocuments", async () => 120);
  t.mock.method(Finding, "find", () => chain);
  const { base, close } = await startServer();
  t.after(close);

  const res = await fetch(`${base}/api/scans/${ID2}?page=3&limit=25`, { headers: { Authorization: `Bearer ${tokenFor(ID)}` } });
  assert.equal(res.status, 200);
  assert.deepEqual(calls.map((c) => c[0]), ["sort", "skip", "limit"]);
  assert.deepEqual(Object.keys(calls[0][1]), ["isKev", "severityRank", "epssScore", "packageName", "_id"]);
  assert.equal(calls[1][1], 50);
  assert.equal((await res.json()).pagination.totalPages, 5);
  assert.deepEqual(["critical", "high", "medium", "low", "none"].map((s) => Finding.rankOf(s)), [0, 1, 2, 3, 4]);

  const bad = await fetch(`${base}/api/scans/${ID2}?severity[$ne]=x`, { headers: { Authorization: `Bearer ${tokenFor(ID)}` } });
  assert.equal(bad.status, 400); // operator injection is refused
});

test("someone outside the project gets 404 (not 403) for scans and findings", async (t) => {
  t.mock.method(User, "findById", userLookup(aliceDoc));
  t.mock.method(Scan, "findById", async () => ({ _id: ID2, projectId: ID2 }));
  t.mock.method(Finding, "findById", async () => ({ _id: ID2, projectId: ID2 }));
  t.mock.method(Project, "findById", async () => ({ ownerId: "someone-else", members: [] }));
  const { base, close } = await startServer();
  t.after(close);
  const h = { Authorization: `Bearer ${tokenFor(ID)}`, "Content-Type": "application/json" };
  assert.equal((await fetch(`${base}/api/scans/${ID2}`, { headers: h })).status, 404);
  assert.equal((await fetch(`${base}/api/findings/${ID2}`, { method: "PATCH", headers: h, body: "{}" })).status, 404);
});

// ---------- monitor ----------

test("the monitor alerts once per finding, then only for new ones", async (t) => {
  const sent = [];
  t.mock.method(global, "fetch", async (url, opts) => { sent.push(JSON.parse(opts.body).text); return { ok: true }; });
  let stored = [];
  t.mock.method(Scan, "find", () => ({ select: () => ({ sort: async () => [{ fileName: "pkg-lock.json", rawSnapshot: "{}" }] }) }));
  t.mock.method(Project, "findById", () => ({ select: async () => ({ alertedKeys: stored }) }));
  t.mock.method(Project, "updateOne", async (_f, u) => { stored = u.$set.alertedKeys; });
  const project = { _id: ID2, name: "Pay", webhookUrl: "https://hooks.slack.com/services/T/B/x" };
  const scan = { severityCounts: { critical: 2 }, kevCount: 1, licenseRiskCount: 0 };
  const run = (keys) => monitorProject(project, async () => ({ scan, alertKeys: keys }));

  await run(["a@1::CVE-1", "b@1::CVE-2"]);
  assert.equal(sent.length, 1);
  await run(["a@1::CVE-1", "b@1::CVE-2"]);
  assert.equal(sent.length, 1); // same findings: silent
  await run(["a@1::CVE-1", "b@1::CVE-2", "c@1::CVE-3"]);
  assert.equal(sent.length, 2);
  assert.match(sent[1], /1 new/);
  assert.deepEqual(diffAlertKeys(["x"], ["x", "y"]).fresh, ["y"]);
});

test("webhooks outside Slack/Discord are never called", async (t) => {
  const { sendWebhookAlert } = require("../utils/monitorJob");
  let called = false;
  t.mock.method(global, "fetch", async () => { called = true; return { ok: true }; });
  await sendWebhookAlert("https://hooks.slack.com@evil.example/x", "P", { severityCounts: {}, kevCount: 0, licenseRiskCount: 0 });
  await sendWebhookAlert("http://internal:8080/", "P", { severityCounts: {}, kevCount: 0, licenseRiskCount: 0 });
  assert.equal(called, false);
});

// ---------- GitHub ----------

test("GitHub addresses are validated strictly", () => {
  assert.deepEqual(parseGithubUrl("https://github.com/expressjs/express"), { owner: "expressjs", repo: "express" });
  assert.deepEqual(parseGithubUrl("https://github.com/a/b.git"), { owner: "a", repo: "b" });
  for (const bad of ["http://github.com/a/b", "https://evil.com/github.com/a/b", "https://github.com/../b", "https://github.com/a/..", "https://github.com/a", "", "https://github.com/a%2F/b"]) {
    assert.throws(() => parseGithubUrl(bad), (e) => e.status === 400, bad);
  }
});

test("auto-PR stops and reports when a GitHub step fails (no half-made PR)", async (t) => {
  t.mock.method(User, "findById", userLookup(aliceDoc));
  t.mock.method(Finding, "findById", async () => ({ _id: ID2, projectId: ID2, fixedVersion: "4.17.21", dependencyType: "direct", packageName: "lodash", severity: "high", save: async () => {} }));
  t.mock.method(Project, "findById", async () => ({ ownerId: ID, members: [] }));
  const realFetch = global.fetch;
  const githubCalls = [];
  t.mock.method(global, "fetch", async (url, opts = {}) => {
    if (String(url).startsWith("http://127.0.0.1")) return realFetch(url, opts);
    githubCalls.push(`${opts.method || "GET"} ${url}`);
    if (String(url).endsWith("/repos/o/r")) return { ok: true, json: async () => ({ default_branch: "main" }) };
    if (String(url).includes("/git/ref/")) return { ok: true, json: async () => ({ object: { sha: "abc" } }) };
    return { ok: false, status: 422, json: async () => ({ message: "Reference already exists" }) };
  });
  const { base, close } = await startServer();
  t.after(close);

  const res = await realFetch(`${base}/api/findings/${ID2}/create-pr`, {
    method: "POST",
    headers: { Authorization: `Bearer ${tokenFor(ID)}`, "Content-Type": "application/json" },
    body: JSON.stringify({ repoUrl: "https://github.com/o/r", githubToken: "ghp_x" }),
  });
  assert.equal(res.status, 400);
  assert.match((await res.json()).error, /Could not create the fix branch/);
  assert.equal(githubCalls.some((c) => c.includes("/pulls")), false);

  const bad = await realFetch(`${base}/api/findings/${ID2}/create-pr`, {
    method: "POST",
    headers: { Authorization: `Bearer ${tokenFor(ID)}`, "Content-Type": "application/json" },
    body: JSON.stringify({ repoUrl: "https://github.com/../r", githubToken: "ghp_x" }),
  });
  assert.equal(bad.status, 400);
});

test("/api/auth/session answers 200 with user:null when signed out and with the user when signed in", async (t) => {
  t.mock.method(User, "findById", userLookup(aliceDoc));
  const { base, close } = await startServer();
  t.after(close);
  const out = await fetch(`${base}/api/auth/session`);
  assert.equal(out.status, 200);
  assert.deepEqual(await out.json(), { user: null });
  const inn = await fetch(`${base}/api/auth/session`, { headers: { Cookie: `sbom_session=${tokenFor(ID)}` } });
  assert.equal((await inn.json()).user.email, "alice@example.com");
  const junk = await fetch(`${base}/api/auth/session`, { headers: { Cookie: "sbom_session=garbage" } });
  assert.deepEqual(await junk.json(), { user: null });
});
