const test = require("node:test");
const assert = require("node:assert/strict");
const jwt = require("jsonwebtoken");
const { makeRes, chain, ID, fakeProject, OWNER, DEV, OUTSIDER } = require("./helpers");

const User = require("../models/User");
const Project = require("../models/Project");
const Finding = require("../models/Finding");
const authMiddleware = require("../middleware/auth");
const { setSessionCookies, clearSessionCookies, parseCookies } = require("../middleware/cookies");
const { signSessionToken } = require("../utils/tokens");
const { errorHandler } = require("../middleware/errorHandler");
const securityHeaders = require("../middleware/securityHeaders");
const v = require("../middleware/validate");
const { parseGithubRepo, isAllowedWebhook } = require("../utils/urls");
const { loadConfig } = require("../config/env");
const projectCtrl = require("../controllers/projectController");
const findingCtrl = require("../controllers/findingController");
const authCtrl = require("../controllers/authController");
const scanCtrl = require("../controllers/scanController");
const { ParseError } = require("../utils/parseLockfile");

const userDoc = (u) => ({ _id: u.id, name: u.name, email: u.email, role: u.role });
const mockUser = (t, u) => t.mock.method(User, "findById", () => chain(u ? userDoc(u) : null));

async function runAuth(req) {
  const res = makeRes();
  let nextArg = "not-called";
  await authMiddleware({ method: "GET", headers: {}, ...req }, res, (e) => { nextArg = e; });
  return { res, nextArg };
}

// ---------- sessions and CSRF ----------

test("session cookie is HttpOnly + SameSite=Strict; CSRF cookie is readable by the app", () => {
  const res = makeRes();
  const csrf = setSessionCookies(res, "tok");
  const [session, csrfCookie] = res.headers["Set-Cookie"];
  assert.match(session, /^sbom_session=tok;/);
  assert.match(session, /HttpOnly/);
  assert.match(session, /SameSite=Strict/);
  assert.doesNotMatch(csrfCookie, /HttpOnly/);
  assert.ok(csrfCookie.includes(csrf));
  clearSessionCookies(res);
  assert.match(res.headers["Set-Cookie"][0], /Max-Age=0/);
});

function withEnv(name, value, fn) {
  const before = process.env[name];
  process.env[name] = value;
  try { return fn(); } finally { if (before === undefined) delete process.env[name]; else process.env[name] = before; }
}

test("Secure flag is added in production", () => {
  withEnv("NODE_ENV", "production", () => {
    const res = makeRes();
    setSessionCookies(res, "tok");
    assert.match(res.headers["Set-Cookie"][0], /Secure/);
  });
});

test("auth: no credentials -> 401", async () => {
  const { res } = await runAuth({});
  assert.equal(res.statusCode, 401);
});

test("auth: valid cookie on GET passes and loads the user from the database", async (t) => {
  mockUser(t, OWNER);
  const token = signSessionToken(OWNER.id);
  const { nextArg, res } = await runAuth({ headers: { cookie: `sbom_session=${token}` } });
  assert.equal(nextArg, undefined);
  assert.equal(res.statusCode, 200);
});

test("auth: cookie session without CSRF header is rejected on POST", async (t) => {
  mockUser(t, OWNER);
  const token = signSessionToken(OWNER.id);
  const { res } = await runAuth({ method: "POST", headers: { cookie: `sbom_session=${token}; sbom_csrf=abc` } });
  assert.equal(res.statusCode, 403);
  assert.match(res.body.error, /CSRF/);
});

test("auth: wrong CSRF header is rejected, matching header is accepted", async (t) => {
  mockUser(t, OWNER);
  const token = signSessionToken(OWNER.id);
  const cookie = `sbom_session=${token}; sbom_csrf=abc123`;
  const bad = await runAuth({ method: "DELETE", headers: { cookie, "x-csrf-token": "zzz999" } });
  assert.equal(bad.res.statusCode, 403);
  const good = await runAuth({ method: "DELETE", headers: { cookie, "x-csrf-token": "abc123" } });
  assert.equal(good.nextArg, undefined);
});

test("auth: Bearer tokens (Postman, scripts) need no CSRF header", async (t) => {
  mockUser(t, OWNER);
  const token = signSessionToken(OWNER.id);
  const { nextArg } = await runAuth({ method: "POST", headers: { authorization: `Bearer ${token}` } });
  assert.equal(nextArg, undefined);
});

test("auth: unsigned (alg=none) and wrong-algorithm tokens are rejected", async (t) => {
  mockUser(t, OWNER);
  const none = Buffer.from(JSON.stringify({ alg: "none", typ: "JWT" })).toString("base64url") + "." +
    Buffer.from(JSON.stringify({ sub: OWNER.id })).toString("base64url") + ".";
  assert.equal((await runAuth({ headers: { authorization: `Bearer ${none}` } })).res.statusCode, 401);
  const hs512 = jwt.sign({}, process.env.JWT_SECRET, { subject: OWNER.id, algorithm: "HS512" });
  assert.equal((await runAuth({ headers: { authorization: `Bearer ${hs512}` } })).res.statusCode, 401);
});

test("auth: expired token and deleted account are rejected", async (t) => {
  const expired = jwt.sign({}, process.env.JWT_SECRET, { subject: OWNER.id, expiresIn: -10 });
  assert.equal((await runAuth({ headers: { authorization: `Bearer ${expired}` } })).res.statusCode, 401);
  mockUser(t, null);
  const live = signSessionToken(OWNER.id);
  const r = await runAuth({ headers: { authorization: `Bearer ${live}` } });
  assert.equal(r.res.statusCode, 401);
  assert.match(r.res.body.error, /no longer exists/);
});

test("parseCookies handles malformed values", () => {
  assert.deepEqual(parseCookies("a=1; b=%E0%A4%A; c=x%20y"), { a: "1", b: "%E0%A4%A", c: "x y" });
});

// ---------- registration, login ----------

test("register always creates a developer, whatever the client sends", async (t) => {
  let created;
  t.mock.method(User, "findOne", async () => null);
  t.mock.method(User, "create", async (doc) => { created = doc; return { _id: ID(5), ...doc }; });
  const req = { body: { name: "Mallory", email: "m@x.io", password: "password1", role: "security_lead" }, headers: {} };
  const res = makeRes();
  v.validateRegister(req, res, () => {});
  await authCtrl.register(req, res);
  assert.equal(created.role, "developer");
  assert.equal(res.statusCode, 201);
  assert.equal(res.body.token, undefined, "token must not be in the body for browsers");
  assert.ok(res.headers["Set-Cookie"][0].includes("HttpOnly"));
});

test("login failure message is identical for unknown email and wrong password, then locks out", async (t) => {
  t.mock.method(User, "findOne", async () => null);
  const attempt = async () => {
    const res = makeRes();
    await authCtrl.login({ body: { email: "ghost@x.io", password: "whatever1" }, ip: "7.7.7.7", headers: {} }, res);
    return res;
  };
  const first = await attempt();
  assert.equal(first.statusCode, 401);
  assert.equal(first.body.error, "Invalid email or password");
  for (let i = 0; i < 4; i++) await attempt();
  assert.equal((await attempt()).statusCode, 429);
});

test("password policy: 8+ chars with a letter and a number, max 72 bytes", () => {
  assert.match(v.passwordProblem("short1"), /8 characters/);
  assert.match(v.passwordProblem("onlyletters"), /letter and one number/);
  assert.match(v.passwordProblem("12345678"), /letter and one number/);
  assert.match(v.passwordProblem("a1" + "x".repeat(80)), /72 bytes/);
  assert.equal(v.passwordProblem("Shield2026"), "");
});

test("a weak or missing JWT_SECRET is refused in every environment", () => {
  assert.throws(() => loadConfig({}), /JWT_SECRET is required/);
  assert.throws(() => loadConfig({ NODE_ENV: "production", JWT_SECRET: "change_this_to_a_strong_random_secret_key" }), /too weak/);
  assert.throws(() => loadConfig({ NODE_ENV: "production", JWT_SECRET: "short" }), /too weak/);
  assert.equal(loadConfig({ NODE_ENV: "production", JWT_SECRET: "a".repeat(40) }).cookieSecure, true);
  // no NODE_ENV at all (a forgotten variable) must not let a weak or placeholder secret through
  assert.throws(() => loadConfig({ JWT_SECRET: "short" }), /too weak/);
  assert.throws(() => loadConfig({ NODE_ENV: "development", JWT_SECRET: "change_this_to_a_strong_random_secret_key" }), /too weak/);
  assert.equal(loadConfig({ JWT_SECRET: "b".repeat(40) }).warnings.length, 0);
  assert.equal(loadConfig({ NODE_ENV: "production", JWT_SECRET: "a".repeat(40) }).warnings.length, 1, "production without TRUST_PROXY warns");
  assert.equal(loadConfig({ NODE_ENV: "production", JWT_SECRET: "a".repeat(40), TRUST_PROXY: "1" }).warnings.length, 0);
});

// ---------- authorization ----------

test("project view hides the CI key hash always, and webhook secret + key prefix from developers", () => {
  const p = fakeProject();
  const asOwner = projectCtrl.sanitizeProjectForUser(p, OWNER);
  assert.equal(asOwner.ciApiKeyHash, undefined);
  assert.ok(asOwner.webhookUrl);
  assert.equal(asOwner.ciApiKeyPrefix, "sbom_abcdef");
  const asDev = projectCtrl.sanitizeProjectForUser(p, DEV);
  assert.equal(asDev.webhookUrl, undefined);
  assert.equal(asDev.webhookConfigured, true);
  assert.equal(asDev.ciApiKeyPrefix, undefined);
});

test("access checks work with a populated owner and refuse strangers", () => {
  const populated = fakeProject({ ownerId: { _id: ID(1), name: "Owner" } });
  assert.equal(projectCtrl.hasAccess(populated, ID(1)), true);
  assert.equal(projectCtrl.isOwner(populated, OWNER), true);
  assert.equal(projectCtrl.hasAccess(populated, ID(9)), false);
  assert.equal(projectCtrl.getWorkspaceRole(populated, OWNER), "security_lead");
  assert.equal(projectCtrl.getWorkspaceRole(populated, DEV), "developer");
});

test("a developer cannot change settings, invite or rotate the key", async (t) => {
  t.mock.method(Project, "findById", () => chain(fakeProject()));
  const calls = [
    [projectCtrl.updateProject, { body: { name: "x" } }],
    [projectCtrl.inviteMember, { body: { email: "a@b.co", role: "security_lead" } }],
    [projectCtrl.rotateCiKey, { body: {} }],
    [projectCtrl.removeMember, { body: {}, params: { memberId: ID(2) } }],
  ];
  for (const [fn, extra] of calls) {
    const res = makeRes();
    await fn({ user: DEV, params: { projectId: ID(100), ...extra.params }, ...extra }, res);
    assert.equal(res.statusCode, 403, fn.name);
  }
});

test("outsiders get 404 for a project, so project ids cannot be probed", async (t) => {
  t.mock.method(Project, "findById", () => chain(fakeProject()));
  const res = makeRes();
  await projectCtrl.getProject({ user: OUTSIDER, params: { projectId: ID(100) } }, res);
  assert.equal(res.statusCode, 404);
});

test("only the owner can delete a project", async (t) => {
  t.mock.method(Project, "findById", () => chain(fakeProject({ members: [{ userId: ID(2), name: "L", email: "l@x.io", role: "security_lead" }] })));
  const res = makeRes();
  await projectCtrl.deleteProject({ user: DEV, params: { projectId: ID(100) } }, res);
  assert.equal(res.statusCode, 403);
});

test("creating a project stores only the key hash and returns the plain key once", async (t) => {
  let saved;
  t.mock.method(Project.prototype, "save", async function save() { saved = this; return this; });
  const Activity = require("../models/Activity");
  t.mock.method(Activity, "create", async () => ({}));
  const res = makeRes();
  await projectCtrl.createProject({ user: OWNER, body: { name: "New one", description: "" } }, res);
  assert.equal(res.statusCode, 201);
  assert.match(res.body.ciApiKeyPlain, /^sbom_[a-f0-9]{48}$/);
  assert.equal(saved.ciApiKeyHash, Project.hashCiKey(res.body.ciApiKeyPlain));
  assert.equal(res.body.ciApiKeyHash, undefined);
  assert.notEqual(saved.ciApiKeyHash, res.body.ciApiKeyPlain);
});

test("mass assignment: project update keeps only whitelisted fields", () => {
  const req = { body: { name: "Ok", ownerId: ID(9), ciApiKeyHash: "x", members: [], webhookUrl: "" } };
  const res = makeRes();
  let ok = false;
  v.validateProjectUpdate(req, res, () => { ok = true; });
  assert.ok(ok);
  assert.deepEqual(Object.keys(req.body).sort(), ["name", "webhookUrl"]);
});

test("project update rejects non-Slack/Discord webhooks and bad license ids", () => {
  for (const body of [
    { webhookUrl: "http://hooks.slack.com/services/a" },
    { webhookUrl: "https://169.254.169.254/latest/meta-data" },
    { webhookUrl: "https://hooks.slack.com@evil.example/services/a" },
    { allowedLicenses: ["MIT; drop"] },
    { gateSeverity: "extreme" },
  ]) {
    const res = makeRes();
    v.validateProjectUpdate({ body }, res, () => assert.fail("should not pass"));
    assert.equal(res.statusCode, 400, JSON.stringify(body));
  }
});

test("webhook allowlist and GitHub URL parsing", () => {
  assert.equal(isAllowedWebhook("https://hooks.slack.com/services/T0/B0/xyz"), true);
  assert.equal(isAllowedWebhook("https://discord.com/api/webhooks/1/abc"), true);
  assert.equal(isAllowedWebhook("https://hooks.slack.com:8443/services/x"), false);
  assert.equal(isAllowedWebhook("https://localhost/services/x"), false);
  assert.deepEqual(parseGithubRepo("https://github.com/owner/repo.git"), { owner: "owner", repo: "repo" });
  assert.deepEqual(parseGithubRepo("github.com/o/r/tree/main"), { owner: "o", repo: "r" });
  assert.equal(parseGithubRepo("https://github.com/../etc"), null);
  assert.equal(parseGithubRepo("https://github.com/owner/.."), null);
  assert.equal(parseGithubRepo("https://evil.com/github.com/o/r"), null);
});

// ---------- findings ----------

function findingFixture(over = {}) {
  return {
    _id: ID(300), projectId: ID(100), severity: "critical", status: "open", packageName: "x",
    cveId: "CVE-1", remediationNote: "", async save() { return this; }, ...over,
  };
}

test("developer cannot accept risk on a Critical finding; security lead can, with a justification", async (t) => {
  const Activity = require("../models/Activity");
  t.mock.method(Activity, "create", async () => ({}));
  t.mock.method(Project, "findById", () => chain(fakeProject()));
  t.mock.method(Finding, "findById", async () => findingFixture());

  const res = makeRes();
  await findingCtrl.updateFinding({ user: DEV, params: { findingId: ID(300) }, body: { status: "accepted_risk", remediationNote: "long enough note" } }, res);
  assert.equal(res.statusCode, 403);

  const noNote = makeRes();
  await findingCtrl.updateFinding({ user: OWNER, params: { findingId: ID(300) }, body: { status: "accepted_risk" } }, noNote);
  assert.equal(noNote.statusCode, 400);
  assert.match(noNote.body.error, /justification/);

  const ok = makeRes();
  await findingCtrl.updateFinding({ user: OWNER, params: { findingId: ID(300) }, body: { status: "accepted_risk", remediationNote: "Not reachable in our deployment" } }, ok);
  assert.equal(ok.statusCode, 200);
  assert.equal(ok.body.status, "accepted_risk");
  assert.equal(ok.body.updatedByRole, "security_lead");
});

test("findings of other teams look like they do not exist", async (t) => {
  t.mock.method(Project, "findById", () => chain(fakeProject()));
  t.mock.method(Finding, "findById", async () => findingFixture());
  const res = makeRes();
  await findingCtrl.updateFinding({ user: OUTSIDER, params: { findingId: ID(300) }, body: { status: "open" } }, res);
  assert.equal(res.statusCode, 404);
});

test("finding update validation: bad status and empty body are rejected", () => {
  for (const body of [{ status: "nope" }, {}, { remediationNote: 5 }]) {
    const res = makeRes();
    v.validateFindingUpdate({ body }, res, () => assert.fail("should not pass"));
    assert.equal(res.statusCode, 400);
  }
});

test("automatic PR refuses non-npm, transitive and fix-less findings", async (t) => {
  t.mock.method(Project, "findById", () => chain(fakeProject()));
  const cases = [
    [{ ecosystem: "PyPI", fixedVersion: "1.0.0", dependencyType: "direct" }, /npm projects only/],
    [{ ecosystem: "npm", fixedVersion: "", dependencyType: "direct" }, /No fixed version/],
    [{ ecosystem: "npm", fixedVersion: "1.0.0", dependencyType: "transitive" }, /direct dependencies only/],
  ];
  for (const [over, msg] of cases) {
    t.mock.method(Finding, "findById", async () => findingFixture(over));
    const res = makeRes();
    await findingCtrl.createRemediationPr({ user: OWNER, params: { findingId: ID(300) }, body: {} }, res);
    assert.equal(res.statusCode, 400);
    assert.match(res.body.error, msg);
  }
});

// ---------- CI key ----------

test("CI scan finds the project by key hash and rejects unknown keys", async (t) => {
  const plain = "sbom_" + "a".repeat(48);
  let looked;
  t.mock.method(Project, "findOne", (q) => {
    looked = q;
    return chain(null);
  });
  const res = makeRes();
  await scanCtrl.ciScan({ headers: { "x-api-key": plain }, file: { buffer: Buffer.from("{}"), originalname: "package-lock.json" } }, res);
  assert.equal(res.statusCode, 403);
  assert.ok(looked.ciApiKey === plain, "second lookup is the legacy plain-text key");
  const missing = makeRes();
  await scanCtrl.ciScan({ headers: {} }, missing);
  assert.equal(missing.statusCode, 401);
});

test("legacy plain-text CI keys are converted to a hash on first use", async (t) => {
  const plain = "sbom_legacykey1234567890";
  const legacy = fakeProject({ ciApiKeyHash: undefined, ciApiKey: plain, async save() { return this; } });
  t.mock.method(Project, "findOne", (q) => chain(q.ciApiKeyHash ? null : legacy));
  const res = makeRes();
  await scanCtrl.ciScan({ headers: { "x-api-key": plain } }, res); // no file -> 400 after migration
  assert.equal(res.statusCode, 400);
  assert.equal(legacy.ciApiKeyHash, Project.hashCiKey(plain));
  assert.equal(legacy.ciApiKey, undefined);
});

// ---------- errors and headers ----------

test("errorHandler: upload too large, parse errors, 502 stay visible, 500 is hidden in production", (t) => {
  const big = makeRes();
  errorHandler({ name: "MulterError", code: "LIMIT_FILE_SIZE" }, {}, big, () => {});
  assert.equal(big.statusCode, 413);

  const parse = makeRes();
  errorHandler(new ParseError("Could not read file"), {}, parse, () => {});
  assert.equal(parse.statusCode, 400);

  t.mock.method(console, "error", () => {});
  withEnv("NODE_ENV", "production", () => {
    const outage = makeRes();
    errorHandler(Object.assign(new Error("OSV unreachable; scan aborted"), { status: 502, expose: true }), {}, outage, () => {});
    assert.equal(outage.statusCode, 502);
    assert.match(outage.body.error, /scan aborted/);

    const crash = makeRes();
    errorHandler(new Error("secret stack detail"), {}, crash, () => {});
    assert.equal(crash.statusCode, 500);
    assert.equal(crash.body.error, "Internal server error");
  });

  const dup = makeRes();
  errorHandler({ code: 11000, keyPattern: { ownerId: 1, name: 1 } }, {}, dup, () => {});
  assert.equal(dup.statusCode, 409);
  assert.match(dup.body.error, /project with that name/);
});

test("API responses carry a deny-all CSP and are not cached", () => {
  const res = makeRes();
  securityHeaders({}, res, () => {});
  assert.match(res.headers["Content-Security-Policy"], /default-src 'none'/);
  assert.equal(res.headers["Cache-Control"], "no-store");
});

test("GET /auth/session answers {user:null} without a cookie or token, and defers to auth otherwise", () => {
  const { session } = require("../controllers/authController");
  let called = 0;
  const mw = session((_req, _res, _next) => { called++; });
  const res = makeRes();
  mw({ headers: {} }, res, () => {});
  assert.deepEqual(res.body, { user: null, canRefresh: false });
  assert.equal(called, 0);
  mw({ headers: { authorization: "Bearer x" } }, makeRes(), () => {});
  const { signSessionToken } = require("../utils/tokens");
  mw({ headers: { cookie: `sbom_session=${signSessionToken(ID(1), 0)}` } }, makeRes(), () => {});
  assert.equal(called, 2);
  // an expired or garbled access cookie is also "signed out", and says whether a refresh cookie exists
  const expired = makeRes();
  mw({ headers: { cookie: "sbom_session=abc; sbom_refresh=r" } }, expired, () => {});
  assert.deepEqual(expired.body, { user: null, canRefresh: true });
  assert.equal(called, 2);
});
