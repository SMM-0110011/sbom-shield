const test = require("node:test");
const assert = require("node:assert/strict");
const bcrypt = require("bcryptjs");
const http = require("node:http");
const { makeRes, chain, ID, fakeProject, OWNER, DEV, OUTSIDER } = require("./helpers");

const User = require("../models/User");
const Project = require("../models/Project");
const Scan = require("../models/Scan");
const Finding = require("../models/Finding");
const Activity = require("../models/Activity");
const authCtrl = require("../controllers/authController");
const projectCtrl = require("../controllers/projectController");
const findingCtrl = require("../controllers/findingController");
const passwords = require("../utils/passwords");
const { createLockout, mongoStore } = require("../middleware/lockout");
const { isSupportedUpload } = require("../utils/uploadTypes");
const { createFixPullRequest } = require("../utils/githubPr");
const { loadConfig } = require("../config/env");
const v = require("../middleware/validate");
const { createApp } = require("../app");

// ---------- login timing: dummy hash and real hashes cost the same ----------

test("the dummy hash uses the same bcrypt cost as real password hashes", async () => {
  assert.equal(bcrypt.getRounds(passwords.getDummyHash()), passwords.BCRYPT_COST);
  const real = await passwords.hashPassword("Shield2026");
  assert.equal(bcrypt.getRounds(real), passwords.BCRYPT_COST);
});

test("verifyPassword: unknown user is always false but still does the hashing work", async () => {
  let compared = 0;
  const original = bcrypt.compare;
  bcrypt.compare = async (...a) => { compared++; return original(...a); };
  try {
    assert.equal(await passwords.verifyPassword("anything1", null), false);
    assert.equal(compared, 1, "the dummy hash must be compared even though there is no user");
    const hash = await passwords.hashPassword("Shield2026");
    assert.equal(await passwords.verifyPassword("Shield2026", { passwordHash: hash }), true);
    assert.equal(await passwords.verifyPassword("wrong-pass1", { passwordHash: hash }), false);
  } finally {
    bcrypt.compare = original;
  }
});

test("a hash made with a lower cost is upgraded when the person signs in", async (t) => {
  const old = bcrypt.hashSync("Shield2026", 8);
  assert.equal(passwords.needsRehash(old), true);
  const user = { _id: ID(5), name: "Old", email: "old@x.io", role: "developer", tokenVersion: 0, passwordHash: old, async save() { saved = true; } };
  let saved = false;
  t.mock.method(User, "findOne", async () => user);
  const res = makeRes();
  await authCtrl.login({ body: { email: "old@x.io", password: "Shield2026" }, ip: "21.0.0.1", headers: {} }, res);
  assert.equal(res.statusCode, 200);
  assert.equal(saved, true);
  assert.equal(bcrypt.getRounds(user.passwordHash), passwords.BCRYPT_COST);
  assert.equal(await bcrypt.compare("Shield2026", user.passwordHash), true);
});

// ---------- enumeration ----------

test("register says the same thing however the email clash happens, and always hashes first", async (t) => {
  let hashed = 0;
  const hashCalls = t.mock.method(bcrypt, "hash", async () => { hashed++; return "h"; });
  t.mock.method(User, "findOne", async () => ({ _id: ID(5) }));
  const res = makeRes();
  await authCtrl.register({ body: { name: "Eve", email: "taken@x.io", password: "Shield2026" }, headers: {} }, res);
  assert.equal(res.statusCode, 409);
  assert.doesNotMatch(res.body.error, /email/i, "the message must not point at the email");
  assert.equal(hashed, 1, "hashing happens before the lookup is acted on");
  hashCalls.mock.restore();

  // two signups racing: the unique index rejects the second, with the same wording
  t.mock.method(User, "findOne", async () => null);
  t.mock.method(User, "create", async () => { throw Object.assign(new Error("dup"), { code: 11000 }); });
  const raced = makeRes();
  await authCtrl.register({ body: { name: "Eve", email: "race@x.io", password: "Shield2026" }, headers: {} }, raced);
  assert.equal(raced.statusCode, 409);
  assert.equal(raced.body.error, res.body.error);
});

test("invite answers identically for registered, unknown and owner emails", async (t) => {
  const project = fakeProject({ async save() {}, members: [] });
  t.mock.method(Project, "findById", async () => project);
  t.mock.method(Activity, "create", async () => ({}));
  const known = { _id: ID(7), name: "Kim", email: "kim@x.io" };
  const lookup = { "kim@x.io": known, "owner@x.io": { _id: ID(1), name: "Owner", email: "owner@x.io" } };
  t.mock.method(User, "findOne", async ({ email }) => lookup[email] || null);

  const call = async (email) => {
    const res = makeRes();
    await projectCtrl.inviteMember({ user: OWNER, params: { projectId: ID(100) }, body: { email, role: "developer" } }, res);
    return res;
  };
  const unknown = await call("nobody@x.io");
  const asOwner = await call("owner@x.io");
  const real = await call("kim@x.io");
  for (const r of [unknown, asOwner, real]) {
    assert.equal(r.statusCode, 200);
    assert.match(r.body.inviteMessage, /Invitation processed/);
  }
  assert.equal(unknown.body.inviteMessage, real.body.inviteMessage);
  assert.equal(project.members.length, 1, "only the registered user was added");
  assert.equal(project.members[0].email, "kim@x.io");
});

// ---------- me does not query twice ----------

test("me answers from the already-loaded user without another database query", async (t) => {
  const find = t.mock.method(User, "findById", async () => { throw new Error("must not be called"); });
  const res = makeRes();
  await authCtrl.me({ user: OWNER }, res);
  assert.deepEqual(res.body.user, { id: OWNER.id, name: OWNER.name, email: OWNER.email, role: OWNER.role });
  assert.equal(find.mock.callCount(), 0);
});

// ---------- lockout store ----------

function fakeLoginAttemptModel() {
  const rows = new Map();
  return {
    rows,
    findOne: (q) => ({ lean: async () => rows.get(q.key) || null }),
    async deleteOne(q) {
      const r = rows.get(q.key);
      if (!r) return;
      if (q.expireAt && !(r.expireAt <= q.expireAt.$lte)) return;
      rows.delete(q.key);
    },
    async updateOne(q, update) {
      let r = rows.get(q.key);
      if (!r) { r = { key: q.key, count: 0, ...update.$setOnInsert }; rows.set(q.key, r); }
      r.count += update.$inc.count;
    },
  };
}

test("MongoDB lockout store: blocks after max failures, survives a new limiter object, resets", async () => {
  const model = fakeLoginAttemptModel();
  const a = createLockout({ max: 3, windowMs: 60000 });
  a.useMongo(model);
  for (let i = 0; i < 3; i++) await a.fail("k");
  assert.ok((await a.blockedFor("k")) > 0);
  // a second server process (or a restart) sees the same row
  const b = createLockout({ max: 3, windowMs: 60000 });
  b.useMongo(model);
  assert.ok((await b.blockedFor("k")) > 0);
  await b.reset("k");
  assert.equal(await a.blockedFor("k"), 0);
});

test("MongoDB lockout store: an expired row is replaced, not extended", async () => {
  const model = fakeLoginAttemptModel();
  model.rows.set("k", { key: "k", count: 9, first: new Date(0), expireAt: new Date(Date.now() - 1000) });
  const s = mongoStore({ max: 3, windowMs: 60000, model });
  assert.equal(await s.blockedFor("k"), 0, "an expired row never blocks");
  await s.fail("k");
  assert.equal(model.rows.get("k").count, 1);
});

test("the lockout model has a TTL index so MongoDB cleans up by itself", () => {
  const LoginAttempt = require("../models/LoginAttempt");
  const ttl = LoginAttempt.schema.indexes().find(([f]) => f.expireAt === 1);
  assert.ok(ttl, "expireAt index is declared");
  assert.equal(ttl[1].expireAfterSeconds, 0);
});

// ---------- project delete ----------

test("project delete removes children first and the project last", async (t) => {
  const order = [];
  t.mock.method(Project, "findById", async () => fakeProject());
  t.mock.method(Finding, "deleteMany", async () => order.push("findings"));
  t.mock.method(Scan, "deleteMany", async () => order.push("scans"));
  t.mock.method(Activity, "deleteMany", async () => order.push("activity"));
  t.mock.method(Project, "deleteOne", async () => order.push("project"));
  const res = makeRes();
  await projectCtrl.deleteProject({ user: OWNER, params: { projectId: ID(100) } }, res);
  assert.deepEqual(order, ["findings", "scans", "activity", "project"]);
  assert.equal(res.body.deleted, true);
});

test("if a step fails the project is NOT deleted, so no orphans and the owner can retry", async (t) => {
  const order = [];
  t.mock.method(Project, "findById", async () => fakeProject());
  t.mock.method(Finding, "deleteMany", async () => order.push("findings"));
  t.mock.method(Scan, "deleteMany", async () => { throw new Error("db hiccup"); });
  t.mock.method(Activity, "deleteMany", async () => order.push("activity"));
  const del = t.mock.method(Project, "deleteOne", async () => order.push("project"));
  await assert.rejects(projectCtrl.deleteProject({ user: OWNER, params: { projectId: ID(100) } }, makeRes()), /db hiccup/);
  assert.equal(del.mock.callCount(), 0);
  assert.deepEqual(order, ["findings"]);
});

// ---------- upload filter ----------

test("upload file-name allowlist", () => {
  for (const ok of ["package-lock.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock", "requirements-dev.txt", "Pipfile.lock", "Pipfile", "go.mod", "pom.xml", "bom.cdx.json", "C:\\x\\poetry.lock"]) {
    assert.equal(isSupportedUpload(ok), true, ok);
  }
  for (const bad of ["setup.exe", "photo.png", "run.sh", "archive.zip", "notes.pdf", "script.js", "", "x".repeat(300) + ".json"]) {
    assert.equal(isSupportedUpload(bad), false, bad);
  }
});

function listen(app) {
  return new Promise((resolve) => {
    const server = http.createServer(app).listen(0, "127.0.0.1", () => resolve(server));
  });
}

async function multipart(url, { filename, headers = {} }) {
  const form = new FormData();
  form.append("lockfile", new Blob(["hello"]), filename);
  return fetch(url, { method: "POST", body: form, headers });
}

test("over real HTTP: a disallowed file type is refused with 400 before anything is read", async () => {
  const server = await listen(createApp({ config: {}, corsOrigin: "" }));
  try {
    const base = `http://127.0.0.1:${server.address().port}/api`;
    const res = await multipart(`${base}/ci/scan`, { filename: "malware.exe", headers: { "x-api-key": "sbom_x" } });
    assert.equal(res.status, 400);
    assert.match((await res.json()).error, /Unsupported file type/);

    // an allowed type passes the filter and is then stopped by the missing/invalid key, not by the filter
    const ok = await multipart(`${base}/ci/scan`, { filename: "package-lock.json" });
    assert.equal(ok.status, 401);
  } finally {
    server.close();
  }
});

test("over real HTTP: security headers, request id, health without a database, unknown routes", async () => {
  const server = await listen(createApp({ config: {}, corsOrigin: "" }));
  try {
    const base = `http://127.0.0.1:${server.address().port}/api`;
    const health = await fetch(`${base}/health`);
    assert.equal(health.status, 503, "no database connected in tests, so not healthy");
    assert.ok(health.headers.get("x-request-id"));
    assert.match(health.headers.get("content-security-policy"), /default-src 'none'/);
    assert.equal((await fetch(`${base}/nope`)).status, 401, "unknown API paths need a login before anything else is said");
    assert.equal((await fetch(`${base}/../nope`)).status, 404);
    assert.equal((await fetch(`${base}/projects`)).status, 401);
    assert.equal((await fetch(`${base}/auth/session`)).status, 200);
  } finally {
    server.close();
  }
});

// ---------- CI rate limit keys ----------

test("CI limiter counts per API key, so one noisy pipeline cannot block another behind the same proxy", async (t) => {
  // keys are looked up with Project.findOne; none match, so every call ends in 403 (no database in tests)
  t.mock.method(Project, "findOne", () => chain(null));
  const server = await listen(createApp({ config: {}, corsOrigin: "" }));
  try {
    const url = `http://127.0.0.1:${server.address().port}/api/ci/scan`;
    const hit = (key) => multipart(url, { filename: "package-lock.json", headers: { "x-api-key": key } });
    let last;
    for (let i = 0; i < 61; i++) last = await hit("sbom_noisy_key");
    assert.equal(last.status, 429);
    assert.equal((await hit("sbom_quiet_key")).status, 403);
    // a different key from the same address is still served (it reaches the key check)
  } finally {
    server.close();
  }
});

// ---------- the auto fix PR: failure paths ----------

function fakeGithub(t, handler) {
  const calls = [];
  t.mock.method(global, "fetch", async (url, opts = {}) => {
    const path = String(url).replace("https://api.github.com", "");
    const method = opts.method || "GET";
    calls.push({ method, path, headers: opts.headers, body: opts.body });
    const out = handler(method, path) || { status: 200, json: {} };
    return { ok: out.status < 400, status: out.status, json: async () => out.json };
  });
  return calls;
}
const FINDING = { packageName: "lodash", fixedVersion: "4.17.21", cveId: "CVE-1", severity: "high" };
const PKG = Buffer.from(JSON.stringify({ dependencies: { lodash: "^4.17.0" } })).toString("base64");
const happy = (method, path) => {
  if (method === "GET" && path === "/repos/o/r") return { status: 200, json: { default_branch: "main" } };
  if (method === "GET" && path.startsWith("/repos/o/r/contents/package.json")) return { status: 200, json: { content: PKG, sha: "s1" } };
  if (method === "GET" && path.startsWith("/repos/o/r/git/ref/heads/main")) return { status: 200, json: { object: { sha: "abc" } } };
  if (method === "POST" && path === "/repos/o/r/git/refs") return { status: 201, json: {} };
  if (method === "PUT") return { status: 200, json: {} };
  if (method === "POST" && path === "/repos/o/r/pulls") return { status: 201, json: { html_url: "https://github.com/o/r/pull/1" } };
  if (method === "DELETE") return { status: 204, json: {} };
};
const run = (token = "ghp_secret_token") => createFixPullRequest({ owner: "o", repo: "r", token, finding: FINDING });

test("PR: success opens a pull request and sends the token only to api.github.com", async (t) => {
  const calls = fakeGithub(t, happy);
  assert.equal(await run(), "https://github.com/o/r/pull/1");
  assert.ok(calls.every((c) => c.headers.Authorization === "Bearer ghp_secret_token"));
});

test("PR: a bad token or missing repo is a 400 and nothing is created", async (t) => {
  const calls = fakeGithub(t, (m, p) => (p === "/repos/o/r" ? { status: 401, json: { message: "Bad credentials" } } : happy(m, p)));
  await assert.rejects(run(), (e) => e.status === 400 && /Unable to access/.test(e.message));
  assert.equal(calls.filter((c) => c.method !== "GET").length, 0);
});

test("PR: package not in package.json means 422 and no branch is created", async (t) => {
  const calls = fakeGithub(t, happy);
  await assert.rejects(createFixPullRequest({ owner: "o", repo: "r", token: "t", finding: { ...FINDING, packageName: "not-there" } }), (e) => e.status === 422);
  assert.equal(calls.filter((c) => c.method === "POST").length, 0);
});

test("PR: branch creation failure is a 502 with GitHub's reason", async (t) => {
  fakeGithub(t, (m, p) => (m === "POST" && p.endsWith("/git/refs") ? { status: 422, json: { message: "Reference already exists" } } : happy(m, p)));
  await assert.rejects(run(), (e) => e.status === 502 && /Reference already exists/.test(e.message));
});

test("PR: a failed commit deletes the branch it created", async (t) => {
  const calls = fakeGithub(t, (m, p) => (m === "PUT" ? { status: 409, json: { message: "sha mismatch" } } : happy(m, p)));
  await assert.rejects(run(), (e) => e.status === 502 && /Could not commit/.test(e.message));
  assert.ok(calls.some((c) => c.method === "DELETE" && c.path.includes("/git/refs/heads/sbomshield/fix-lodash-")), "orphan branch removed");
});

test("PR: a failed pull request deletes the branch too", async (t) => {
  const calls = fakeGithub(t, (m, p) => (m === "POST" && p.endsWith("/pulls") ? { status: 422, json: { message: "No commits between" } } : happy(m, p)));
  await assert.rejects(run(), /Could not open the pull request/);
  assert.ok(calls.some((c) => c.method === "DELETE"));
});

test("PR: GitHub unreachable is a 502, and the token never appears in the error", async (t) => {
  t.mock.method(global, "fetch", async () => { throw new Error("getaddrinfo ENOTFOUND ghp_secret_token"); });
  await assert.rejects(run(), (e) => e.status === 502 && !e.message.includes("ghp_secret_token"));
});

test("PR controller: validation, access and the token is never stored on the finding", async (t) => {
  const finding = (over = {}) => ({
    _id: ID(300), projectId: ID(100), ecosystem: "npm", packageName: "lodash", fixedVersion: "4.17.21",
    dependencyType: "direct", severity: "high", status: "open",
    saved: null, async save() { this.saved = JSON.stringify(this); }, ...over,
  });
  const call = async (f, user, body) => {
    t.mock.method(Finding, "findById", async () => f);
    t.mock.method(Project, "findById", async () => fakeProject());
    t.mock.method(Activity, "create", async () => ({}));
    const res = makeRes();
    await findingCtrl.createRemediationPr({ user, params: { findingId: ID(300) }, body }, res);
    t.mock.restoreAll();
    return res;
  };
  assert.equal((await call(finding(), OUTSIDER, { repoUrl: "https://github.com/o/r", githubToken: "t" })).statusCode, 404);
  assert.equal((await call(finding({ ecosystem: "PyPI" }), DEV, { repoUrl: "https://github.com/o/r", githubToken: "t" })).statusCode, 400);
  assert.equal((await call(finding({ fixedVersion: "" }), DEV, { repoUrl: "https://github.com/o/r", githubToken: "t" })).statusCode, 400);
  assert.equal((await call(finding({ dependencyType: "transitive" }), DEV, { repoUrl: "https://github.com/o/r", githubToken: "t" })).statusCode, 400);
  assert.equal((await call(finding(), DEV, { repoUrl: "https://evil.example/o/r", githubToken: "t" })).statusCode, 400);
  assert.equal((await call(finding(), DEV, { repoUrl: "https://github.com/o/r", githubToken: "" })).statusCode, 400);
  assert.equal((await call(finding(), DEV, { repoUrl: "https://github.com/o/r", githubToken: "x".repeat(300) })).statusCode, 400);

  const f = finding();
  t.mock.method(global, "fetch", async (url, opts = {}) => {
    const out = happy(opts.method || "GET", String(url).replace("https://api.github.com", "")) || { status: 200, json: {} };
    return { ok: out.status < 400, status: out.status, json: async () => out.json };
  });
  const ok = await call(f, DEV, { repoUrl: "https://github.com/o/r", githubToken: "ghp_secret_token" });
  assert.equal(ok.statusCode, 200);
  assert.equal(ok.body.prUrl, "https://github.com/o/r/pull/1");
  assert.ok(!f.saved.includes("ghp_secret_token"), "the token must never be saved");
});

// ---------- config ----------

test("the placeholder from the docker .env.example is rejected too (it is 33 characters long)", () => {
  assert.throws(() => loadConfig({ JWT_SECRET: "change-me-run-openssl-rand-hex-32" }), /too weak/);
  assert.throws(() => loadConfig({ JWT_SECRET: "please-change-this-secret-value-now-123" }), /too weak/);
});

test("config warns when production has no TRUST_PROXY", () => {
  const cfg = loadConfig({ NODE_ENV: "production", JWT_SECRET: "z".repeat(40) });
  assert.match(cfg.warnings[0], /TRUST_PROXY/);
});

test("validators still reject bad invite roles", () => {
  const res = makeRes();
  v.validateInvite({ body: { email: "a@b.io", role: "admin" } }, res, () => {});
  assert.equal(res.statusCode, 400);
});
