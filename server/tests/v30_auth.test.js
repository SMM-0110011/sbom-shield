const test = require("node:test");
const assert = require("node:assert/strict");
const crypto = require("crypto");
const http = require("node:http");
const { makeRes, chain, ID } = require("./helpers");

const User = require("../models/User");
const RefreshToken = require("../models/RefreshToken");
const AuthToken = require("../models/AuthToken");
const totp = require("../utils/totp");
const box = require("../utils/secretBox");
const mailer = require("../utils/mailer");
const metrics = require("../utils/metrics");
const tokens = require("../utils/tokens");
const passwords = require("../utils/passwords");
const authCtrl = require("../controllers/authController");
const sec = require("../controllers/accountSecurityController");
const { refresh } = require("../controllers/sessionService");
const { pairLimiter } = require("../middleware/lockouts");
const { createApp } = require("../app");

const sha = (v) => crypto.createHash("sha256").update(String(v)).digest("hex");

// ---------- helpers: in-memory stores and a fake user ----------

function memoryRefreshStore(t) {
  const docs = [];
  t.mock.method(RefreshToken, "create", async (d) => { const doc = { _id: String(docs.length + 1), usedAt: null, ...d }; docs.push(doc); return doc; });
  t.mock.method(RefreshToken, "findOne", async (q) => docs.find((d) => d.tokenHash === q.tokenHash) || null);
  t.mock.method(RefreshToken, "findOneAndUpdate", async (q, u) => {
    const d = docs.find((x) => x._id === q._id && x.usedAt === null);
    if (!d) return null;
    Object.assign(d, u.$set);
    return d;
  });
  t.mock.method(RefreshToken, "deleteMany", async (q) => {
    for (let i = docs.length - 1; i >= 0; i--) if ((q.familyId && docs[i].familyId === q.familyId) || (q.userId && String(docs[i].userId) === String(q.userId))) docs.splice(i, 1);
  });
  return docs;
}

function memoryAuthTokenStore(t) {
  const docs = [];
  t.mock.method(AuthToken, "deleteMany", async (q) => { for (let i = docs.length - 1; i >= 0; i--) if (String(docs[i].userId) === String(q.userId) && docs[i].type === q.type) docs.splice(i, 1); });
  t.mock.method(AuthToken, "create", async (d) => { const doc = { usedAt: null, ...d }; docs.push(doc); return doc; });
  t.mock.method(AuthToken, "findOneAndUpdate", async (q, u) => {
    const d = docs.find((x) => x.tokenHash === q.tokenHash && x.type === q.type && x.usedAt === null && x.expiresAt > q.expiresAt.$gt);
    if (!d) return null;
    Object.assign(d, u.$set);
    return d;
  });
  return docs;
}

async function fakeUser(over = {}) {
  const u = {
    _id: ID(7), name: "Asha", email: "asha@x.io", role: "developer", tokenVersion: 0, emailVerified: false,
    passwordHash: await passwords.hashPassword("Shield2026"),
    twoFactor: { enabled: false, secretEnc: "", pendingSecretEnc: "", recoveryHashes: [], lastStep: 0 },
    saves: 0, async save() { this.saves++; },
    ...over,
  };
  return u;
}
const stubUser = (t, user) => {
  t.mock.method(User, "findOne", async () => user);
  t.mock.method(User, "findById", () => chain(user));
  t.mock.method(User, "updateOne", async (q, u) => { Object.assign(user, u.$set); });
};
const cookieOf = (res, name) => {
  const all = [].concat(res.headers["Set-Cookie"] || []);
  const c = all.find((x) => x.startsWith(name + "="));
  return c ? decodeURIComponent(c.split(";")[0].slice(name.length + 1)) : null;
};
const clearLockouts = () => pairLimiter.useMemory();

// ---------- TOTP ----------

test("TOTP matches the RFC 6238 test vectors", () => {
  const secret = totp.base32Encode(Buffer.from("12345678901234567890"));
  assert.equal(totp.hotp(secret, Math.floor(59 / 30), 8), "94287082");
  assert.equal(totp.hotp(secret, Math.floor(1111111109 / 30), 8), "07081804");
  assert.equal(totp.hotp(secret, Math.floor(2000000000 / 30), 8), "69279037");
});

test("TOTP verify: right code passes, neighbour step passes, far step and junk fail", () => {
  const secret = totp.generateSecret();
  const now = 1_700_000_000_000;
  const code = totp.totp(secret, now);
  assert.equal(totp.verifyTotp(secret, code, { ms: now }), totp.stepOf(now));
  assert.equal(totp.verifyTotp(secret, code, { ms: now + 30000 }), totp.stepOf(now), "one step of clock drift is allowed");
  assert.equal(totp.verifyTotp(secret, code, { ms: now + 120000 }), null);
  for (const bad of ["", "12345", "abcdef", "1234567", null, undefined]) assert.equal(totp.verifyTotp(secret, bad, { ms: now }), null);
  assert.equal(totp.base32Decode(totp.base32Encode(Buffer.from("hello"))).toString(), "hello");
  assert.match(totp.otpauthUrl("ABC", "a@b.io"), /^otpauth:\/\/totp\/SBOMShield:a%40b\.io\?secret=ABC&issuer=SBOMShield/);
  assert.equal(totp.newRecoveryCodes().length, 8);
});

test("secret box: round trip, tampering and a different key are refused", () => {
  const sealed = box.seal("JBSWY3DPEHPK3PXP");
  assert.equal(box.open(sealed), "JBSWY3DPEHPK3PXP");
  assert.notEqual(box.seal("JBSWY3DPEHPK3PXP"), sealed, "a fresh nonce every time");
  const parts = sealed.split(".");
  parts[2] = Buffer.from("tampered").toString("base64");
  assert.throws(() => box.open(parts.join(".")));
  const old = process.env.TOTP_ENCRYPTION_KEY;
  process.env.TOTP_ENCRYPTION_KEY = "another-key-another-key-another-key";
  try { assert.throws(() => box.open(sealed)); } finally { if (old === undefined) delete process.env.TOTP_ENCRYPTION_KEY; else process.env.TOTP_ENCRYPTION_KEY = old; }
});

// ---------- refresh-token rotation ----------

test("login hands out short access token + rotating refresh cookie limited to /api/auth", async (t) => {
  clearLockouts();
  const docs = memoryRefreshStore(t);
  const user = await fakeUser();
  stubUser(t, user);
  const res = makeRes();
  await authCtrl.login({ body: { email: user.email, password: "Shield2026" }, ip: "31.0.0.1", headers: {} }, res);
  assert.equal(res.statusCode, 200);
  const set = [].concat(res.headers["Set-Cookie"]);
  const refreshCookie = set.find((c) => c.startsWith("sbom_refresh="));
  assert.match(refreshCookie, /HttpOnly/);
  assert.match(refreshCookie, /Path=\/api\/auth/);
  assert.match(refreshCookie, /SameSite=Strict/);
  assert.equal(docs.length, 1);
  assert.equal(docs[0].tokenHash, sha(cookieOf(res, "sbom_refresh")), "only the hash is stored");
  const decoded = tokens.verifySessionToken(cookieOf(res, "sbom_session"));
  assert.ok(decoded.exp - decoded.iat <= 15 * 60, "access token lives 15 minutes at most");
  assert.equal(res.body.token, undefined, "no token in the body for browsers");
});

test("refresh: rotates the token, the old one stops working, and the new one works", async (t) => {
  const docs = memoryRefreshStore(t);
  const user = await fakeUser();
  stubUser(t, user);
  const first = makeRes();
  await authCtrl.login({ body: { email: user.email, password: "Shield2026" }, ip: "31.0.0.2", headers: { "x-return-token": "true" } }, first);
  const r1 = first.body.refreshToken;
  assert.ok(r1 && first.body.token);

  const second = makeRes();
  await refresh({ headers: { "x-return-token": "true" }, body: { refreshToken: r1 } }, second);
  assert.equal(second.statusCode, 200);
  assert.ok(second.body.refreshToken);
  assert.notEqual(second.body.refreshToken, r1, "a brand-new refresh token every time");
  assert.equal(docs.length, 2);
  assert.equal(docs[0].familyId, docs[1].familyId, "same family");
  assert.ok(docs[0].usedAt, "the old token is marked used");
});

test("refresh: a copied (already used) token ends the whole family, not just itself", async (t) => {
  const docs = memoryRefreshStore(t);
  const user = await fakeUser();
  stubUser(t, user);
  const login = makeRes();
  await authCtrl.login({ body: { email: user.email, password: "Shield2026" }, ip: "31.0.0.3", headers: { "x-return-token": "true" } }, login);
  const stolen = login.body.refreshToken;
  const legit = makeRes();
  await refresh({ headers: {}, body: { refreshToken: stolen } }, legit);          // the real owner refreshes first
  docs.find((d) => d.tokenHash === sha(stolen)).usedAt = new Date(Date.now() - 60000); // ...a minute passes...
  const thief = makeRes();
  await refresh({ headers: {}, body: { refreshToken: stolen } }, thief);            // ...the copied token is replayed
  assert.equal(thief.statusCode, 401);
  assert.match(thief.body.error, /used twice/);
  assert.equal(docs.length, 0, "the legitimate new token was revoked too");
  const after = makeRes();
  await refresh({ headers: {}, body: { refreshToken: legit.body.refreshToken } }, after);
  assert.equal(after.statusCode, 401);
});

test("refresh: two tabs refreshing at the same instant is a retry, not a revocation", async (t) => {
  const docs = memoryRefreshStore(t);
  const user = await fakeUser();
  stubUser(t, user);
  const login = makeRes();
  await authCtrl.login({ body: { email: user.email, password: "Shield2026" }, ip: "31.0.0.4", headers: { "x-return-token": "true" } }, login);
  await refresh({ headers: {}, body: { refreshToken: login.body.refreshToken } }, makeRes());
  const race = makeRes();
  await refresh({ headers: {}, body: { refreshToken: login.body.refreshToken } }, race);
  assert.equal(race.statusCode, 409);
  assert.equal(race.body.retry, true);
  assert.equal(docs.length, 2, "nothing was revoked");
});

test("refresh: cookie requests need the CSRF header; unknown, expired and stale-version tokens are refused", async (t) => {
  const docs = memoryRefreshStore(t);
  const user = await fakeUser();
  stubUser(t, user);
  const login = makeRes();
  await authCtrl.login({ body: { email: user.email, password: "Shield2026" }, ip: "31.0.0.5", headers: {} }, login);
  const rt = cookieOf(login, "sbom_refresh");
  const csrf = cookieOf(login, "sbom_csrf");

  const noCsrf = makeRes();
  await refresh({ headers: { cookie: `sbom_refresh=${rt}; sbom_csrf=${csrf}` }, body: {} }, noCsrf);
  assert.equal(noCsrf.statusCode, 403);
  assert.equal(docs[0].usedAt, null, "a forged cross-site request must not use up the token");

  const nothing = makeRes();
  await refresh({ headers: {}, body: {} }, nothing);
  assert.equal(nothing.statusCode, 401);
  const unknown = makeRes();
  await refresh({ headers: {}, body: { refreshToken: "nope" } }, unknown);
  assert.equal(unknown.statusCode, 401);

  docs[0].expiresAt = new Date(Date.now() - 1000);
  const expired = makeRes();
  await refresh({ headers: {}, body: { refreshToken: rt } }, expired);
  assert.equal(expired.statusCode, 401);
  docs[0].expiresAt = new Date(Date.now() + 100000);

  user.tokenVersion = 5; // password changed / signed out everywhere in the meantime
  const stale = makeRes();
  await refresh({ headers: { cookie: `sbom_refresh=${rt}; sbom_csrf=${csrf}`, "x-csrf-token": csrf }, body: {} }, stale);
  assert.equal(stale.statusCode, 401);
  assert.match(cookieOf(stale, "sbom_refresh") ?? "", /^$/, "the dead cookie is cleared");
});

test("logout ends the whole refresh family; logout-all and password change end every session", async (t) => {
  const docs = memoryRefreshStore(t);
  const user = await fakeUser();
  stubUser(t, user);
  const login = makeRes();
  await authCtrl.login({ body: { email: user.email, password: "Shield2026" }, ip: "31.0.0.6", headers: {} }, login);
  await authCtrl.logout({ headers: { cookie: `sbom_refresh=${cookieOf(login, "sbom_refresh")}` } }, makeRes());
  assert.equal(docs.length, 0);

  for (let i = 0; i < 2; i++) await authCtrl.login({ body: { email: user.email, password: "Shield2026" }, ip: "31.0.0.7", headers: {} }, makeRes());
  assert.equal(docs.length, 2);
  await authCtrl.logoutAll({ user: { id: user._id } }, makeRes());
  assert.equal(docs.length, 0);
  assert.equal(user.tokenVersion, 1);
});

// ---------- two-factor login ----------

async function enableTwoFactor(t, user) {
  const setupRes = makeRes();
  await sec.twoFactorSetup({ user: { id: user._id } }, setupRes);
  const secret = setupRes.body.secret;
  const enableRes = makeRes();
  await sec.twoFactorEnable({ user: { id: user._id }, body: { code: totp.totp(secret) } }, enableRes);
  return { secret, recoveryCodes: enableRes.body.recoveryCodes, enableRes };
}

test("2FA setup + enable: the seed is stored encrypted, recovery codes only as hashes, wrong code refused", async (t) => {
  clearLockouts();
  memoryRefreshStore(t);
  const user = await fakeUser();
  stubUser(t, user);
  const setupRes = makeRes();
  await sec.twoFactorSetup({ user: { id: user._id } }, setupRes);
  assert.match(setupRes.body.otpauthUrl, /^otpauth:\/\/totp\//);
  assert.notEqual(user.twoFactor.pendingSecretEnc, setupRes.body.secret, "not stored in clear");
  assert.equal(box.open(user.twoFactor.pendingSecretEnc), setupRes.body.secret);

  const bad = makeRes();
  await sec.twoFactorEnable({ user: { id: user._id }, body: { code: "000000" } }, bad);
  assert.equal(bad.statusCode, 400);
  assert.equal(user.twoFactor.enabled, false);

  const ok = makeRes();
  await sec.twoFactorEnable({ user: { id: user._id }, body: { code: totp.totp(setupRes.body.secret) } }, ok);
  assert.equal(ok.body.enabled, true);
  assert.equal(ok.body.recoveryCodes.length, 8);
  assert.ok(user.twoFactor.recoveryHashes.every((h) => /^[a-f0-9]{64}$/.test(h)));
  assert.ok(!JSON.stringify(user.twoFactor).includes(ok.body.recoveryCodes[0]), "no recovery code in clear");

  const again = makeRes();
  await sec.twoFactorSetup({ user: { id: user._id } }, again);
  assert.equal(again.statusCode, 409);
});

test("login with 2FA: password alone gives a challenge and no session; the code completes it", async (t) => {
  clearLockouts();
  const docs = memoryRefreshStore(t);
  const user = await fakeUser();
  stubUser(t, user);
  const { secret } = await enableTwoFactor(t, user);
  user.twoFactor.lastStep = 0;

  const step1 = makeRes();
  await authCtrl.login({ body: { email: user.email, password: "Shield2026" }, ip: "32.0.0.1", headers: {} }, step1);
  assert.equal(step1.body.twoFactorRequired, true);
  assert.ok(step1.body.challenge);
  assert.equal(step1.headers["Set-Cookie"], undefined, "no cookies yet");
  assert.equal(docs.length, 0);
  assert.throws(() => tokens.verifySessionToken(step1.body.challenge), "a challenge must not work as a session");

  const wrong = makeRes();
  await sec.twoFactorLogin({ body: { challenge: step1.body.challenge, code: "000000" }, ip: "32.0.0.1", headers: {} }, wrong);
  assert.equal(wrong.statusCode, 401);

  const good = makeRes();
  await sec.twoFactorLogin({ body: { challenge: step1.body.challenge, code: totp.totp(secret) }, headers: {} }, good);
  assert.equal(good.statusCode, 200);
  assert.ok(cookieOf(good, "sbom_session"));
  assert.equal(good.body.user.twoFactorEnabled, true);

  // the same code a second time is a replay
  const replay = makeRes();
  await sec.twoFactorLogin({ body: { challenge: step1.body.challenge, code: totp.totp(secret) }, headers: {} }, replay);
  assert.equal(replay.statusCode, 401);
});

test("2FA: five wrong codes lock the account for a while", async (t) => {
  clearLockouts();
  memoryRefreshStore(t);
  const user = await fakeUser();
  stubUser(t, user);
  await enableTwoFactor(t, user);
  const challenge = tokens.signChallengeToken(user._id, user.tokenVersion);
  for (let i = 0; i < 5; i++) {
    const r = makeRes();
    await sec.twoFactorLogin({ body: { challenge, code: "111111" }, headers: {} }, r);
    assert.equal(r.statusCode, 401);
  }
  const locked = makeRes();
  await sec.twoFactorLogin({ body: { challenge, code: "111111" }, headers: {} }, locked);
  assert.equal(locked.statusCode, 429);
});

test("2FA recovery codes work once each", async (t) => {
  clearLockouts();
  memoryRefreshStore(t);
  const user = await fakeUser();
  stubUser(t, user);
  const { recoveryCodes } = await enableTwoFactor(t, user);
  const challenge = tokens.signChallengeToken(user._id, user.tokenVersion);
  const first = makeRes();
  await sec.twoFactorLogin({ body: { challenge, recoveryCode: recoveryCodes[0] }, headers: {} }, first);
  assert.equal(first.statusCode, 200);
  assert.equal(user.twoFactor.recoveryHashes.length, 7);
  const second = makeRes();
  await sec.twoFactorLogin({ body: { challenge, recoveryCode: recoveryCodes[0] }, headers: {} }, second);
  assert.equal(second.statusCode, 401);
});

test("2FA challenge is refused after the password changed in the meantime or when 2FA is off", async (t) => {
  clearLockouts();
  memoryRefreshStore(t);
  const user = await fakeUser();
  stubUser(t, user);
  await enableTwoFactor(t, user);
  const challenge = tokens.signChallengeToken(user._id, user.tokenVersion);
  user.tokenVersion += 1;
  const r = makeRes();
  await sec.twoFactorLogin({ body: { challenge, code: "123456" }, headers: {} }, r);
  assert.equal(r.statusCode, 401);
  const junk = makeRes();
  await sec.twoFactorLogin({ body: { challenge: "not-a-token", code: "123456" }, headers: {} }, junk);
  assert.equal(junk.statusCode, 401);
});

test("2FA disable needs the password AND a fresh code, then ends other sessions", async (t) => {
  clearLockouts();
  const docs = memoryRefreshStore(t);
  const user = await fakeUser();
  stubUser(t, user);
  const { secret } = await enableTwoFactor(t, user);
  const wrongPw = makeRes();
  await sec.twoFactorDisable({ user: { id: user._id }, body: { password: "nope-nope1", code: totp.totp(secret, Date.now() + 30000) }, headers: {} }, wrongPw);
  assert.equal(wrongPw.statusCode, 400);
  assert.equal(user.twoFactor.enabled, true);
  const ok = makeRes();
  await sec.twoFactorDisable({ user: { id: user._id }, body: { password: "Shield2026", code: totp.totp(secret, Date.now() + 30000) }, headers: {} }, ok);
  assert.equal(ok.statusCode, 200);
  assert.equal(user.twoFactor.enabled, false);
  assert.equal(user.twoFactor.secretEnc, "");
  assert.equal(user.tokenVersion, 1);
  assert.equal(docs.length, 1, "only the new session remains");
});

// ---------- email verification ----------

test("verification required: unconfirmed account cannot sign in, and only a correct password reveals why", async (t) => {
  clearLockouts();
  process.env.REQUIRE_EMAIL_VERIFICATION = "true";
  t.after(() => { delete process.env.REQUIRE_EMAIL_VERIFICATION; });
  memoryRefreshStore(t);
  const user = await fakeUser({ emailVerified: false });
  stubUser(t, user);
  const wrongPw = makeRes();
  await authCtrl.login({ body: { email: user.email, password: "WrongPass1" }, ip: "33.0.0.1", headers: {} }, wrongPw);
  assert.equal(wrongPw.statusCode, 401, "wrong password is still just 401");
  const right = makeRes();
  await authCtrl.login({ body: { email: user.email, password: "Shield2026" }, ip: "33.0.0.1", headers: {} }, right);
  assert.equal(right.statusCode, 403);
  assert.equal(right.body.code, "EMAIL_NOT_VERIFIED");
  assert.equal(right.headers["Set-Cookie"], undefined);
  user.emailVerified = true;
  const ok = makeRes();
  await authCtrl.login({ body: { email: user.email, password: "Shield2026" }, ip: "33.0.0.1", headers: {} }, ok);
  assert.equal(ok.statusCode, 200);
});

test("register: sends a verification email; with verification required there is no session until the link is used", async (t) => {
  mailer.outbox.length = 0;
  const authDocs = memoryAuthTokenStore(t);
  memoryRefreshStore(t);
  let created;
  t.mock.method(User, "findOne", async () => null);
  t.mock.method(User, "create", async (doc) => { created = { _id: ID(8), emailVerified: false, tokenVersion: 0, ...doc }; return created; });
  t.mock.method(User, "updateOne", async (q, u) => { Object.assign(created, u.$set); });
  process.env.REQUIRE_EMAIL_VERIFICATION = "true";
  t.after(() => { delete process.env.REQUIRE_EMAIL_VERIFICATION; });
  const res = makeRes();
  await authCtrl.register({ body: { name: "New Person", email: "new@x.io", password: "Shield2026" }, headers: {} }, res);
  assert.equal(res.statusCode, 201);
  assert.equal(res.body.verificationRequired, true);
  assert.equal(res.headers["Set-Cookie"], undefined);
  assert.equal(mailer.outbox.length, 1);
  const link = mailer.outbox[0].text.match(/verify-email\?token=([\w-]+)/)[1];
  assert.equal(authDocs[0].tokenHash, sha(link), "only a hash of the link token is stored");

  const bad = makeRes();
  await sec.verifyEmail({ body: { token: "x".repeat(30) } }, bad);
  assert.equal(bad.statusCode, 400);
  const ok = makeRes();
  await sec.verifyEmail({ body: { token: link } }, ok);
  assert.equal(ok.body.verified, true);
  assert.equal(created.emailVerified, true);
  const twice = makeRes();
  await sec.verifyEmail({ body: { token: link } }, twice);
  assert.equal(twice.statusCode, 400, "a link works once");
});

// ---------- password reset ----------

test("forgot password: identical answer for known and unknown emails, mail only for the known one", async (t) => {
  mailer.outbox.length = 0;
  memoryAuthTokenStore(t);
  const user = await fakeUser();
  t.mock.method(User, "findOne", async ({ email }) => (email === user.email ? user : null));
  const known = makeRes(), unknown = makeRes();
  await sec.forgotPassword({ body: { email: user.email } }, known);
  await sec.forgotPassword({ body: { email: "ghost@x.io" } }, unknown);
  assert.equal(known.statusCode, 200);
  assert.deepEqual(known.body, unknown.body);
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(mailer.outbox.length, 1);
  assert.equal(mailer.outbox[0].to, user.email);
  assert.match(mailer.outbox[0].text, /\/reset-password\?token=/);
});

test("reset password: single use, strong password required, ends every session, expired link refused", async (t) => {
  mailer.outbox.length = 0;
  const authDocs = memoryAuthTokenStore(t);
  const refreshDocs = memoryRefreshStore(t);
  const user = await fakeUser();
  stubUser(t, user);
  await authCtrl.login({ body: { email: user.email, password: "Shield2026" }, ip: "34.0.0.1", headers: {} }, makeRes());
  assert.equal(refreshDocs.length, 1);

  await sec.forgotPassword({ body: { email: user.email } }, makeRes());
  await new Promise((r) => setTimeout(r, 20));
  const token = mailer.outbox[0].text.match(/reset-password\?token=([\w-]+)/)[1];

  const weak = makeRes();
  await sec.resetPassword({ body: { token, password: "short" } }, weak);
  assert.equal(weak.statusCode, 400);
  assert.equal(authDocs[0].usedAt, null, "a rejected password must not burn the link");

  const ok = makeRes();
  await sec.resetPassword({ body: { token, password: "BrandNew2027" } }, ok);
  assert.equal(ok.statusCode, 200);
  assert.equal(await passwords.verifyPassword("BrandNew2027", user), true);
  assert.equal(user.tokenVersion, 1);
  assert.equal(user.emailVerified, true);
  assert.equal(refreshDocs.length, 0, "every old session ended");

  const reuse = makeRes();
  await sec.resetPassword({ body: { token, password: "AnotherOne2027" } }, reuse);
  assert.equal(reuse.statusCode, 400);

  await sec.forgotPassword({ body: { email: user.email } }, makeRes());
  await new Promise((r) => setTimeout(r, 20));
  const t2 = mailer.outbox.at(-1).text.match(/reset-password\?token=([\w-]+)/)[1];
  authDocs.at(-1).expiresAt = new Date(Date.now() - 1000);
  const expired = makeRes();
  await sec.resetPassword({ body: { token: t2, password: "AnotherOne2027" } }, expired);
  assert.equal(expired.statusCode, 400);
});

// ---------- metrics ----------

test("metrics: counters and histograms render in Prometheus text format", () => {
  metrics.reset();
  metrics.inc("demo_total", { a: "x", b: 'q"uote' }, "A demo counter", 2);
  metrics.observe("demo_seconds", { route: "/r" }, 0.03, "A demo histogram");
  const out = metrics.render();
  assert.match(out, /# TYPE demo_total counter/);
  assert.match(out, /demo_total\{a="x",b="q\\"uote"\} 2/);
  assert.match(out, /demo_seconds_bucket\{route="\/r",le="0.05"\} 1/);
  assert.match(out, /demo_seconds_bucket\{route="\/r",le="\+Inf"\} 1/);
  assert.match(out, /demo_seconds_count\{route="\/r"\} 1/);
  assert.match(out, /sbomshield_db_up 0/);
});

function listen(app) {
  return new Promise((resolve) => { const s = http.createServer(app).listen(0, "127.0.0.1", () => resolve(s)); });
}

test("over real HTTP: /metrics counts requests by matched route; token rules; 404 in production without a token", async () => {
  metrics.reset();
  const server = await listen(createApp({ config: {}, corsOrigin: "" }));
  const base = `http://127.0.0.1:${server.address().port}`;
  try {
    await fetch(`${base}/api/health`);
    await fetch(`${base}/api/auth/login`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ email: "bad", password: "x" }) });
    const open = await (await fetch(`${base}/metrics`)).text();
    assert.match(open, /sbomshield_http_requests_total\{method="GET",route="\/api\/health",status="503"\} 1/);
    assert.match(open, /sbomshield_http_requests_total\{method="POST",route="\/api\/auth\/login",status="400"\} 1/);
    assert.ok(!/password/i.test(open), "no secrets or request bodies in metrics");

    process.env.METRICS_TOKEN = "scrape-token-123";
    assert.equal((await fetch(`${base}/metrics`)).status, 401);
    assert.equal((await fetch(`${base}/metrics`, { headers: { authorization: "Bearer wrong-token-xyz" } })).status, 401);
    assert.equal((await fetch(`${base}/metrics`, { headers: { authorization: "Bearer scrape-token-123" } })).status, 200);
    delete process.env.METRICS_TOKEN;

    process.env.NODE_ENV = "production";
    assert.equal((await fetch(`${base}/metrics`)).status, 404);
    process.env.NODE_ENV = "test";
  } finally {
    delete process.env.METRICS_TOKEN;
    process.env.NODE_ENV = "test";
    server.close();
  }
});

test("new auth routes exist and validate input before touching the database", async () => {
  const server = await listen(createApp({ config: {}, corsOrigin: "" }));
  const base = `http://127.0.0.1:${server.address().port}/api/auth`;
  const post = (p, body) => fetch(base + p, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });
  try {
    assert.equal((await post("/forgot-password", { email: "not-an-email" })).status, 400);
    assert.equal((await post("/resend-verification", { email: "" })).status, 400);
    assert.equal((await post("/reset-password", { token: "x", password: "BrandNew2027" })).status, 400);
    assert.equal((await post("/verify-email", { token: "x" })).status, 400);
    assert.equal((await post("/refresh", {})).status, 401);
    assert.equal((await post("/2fa/verify", { challenge: "junk", code: "123456" })).status, 401);
    assert.equal((await post("/2fa/setup", {})).status, 401, "needs a session");
  } finally {
    server.close();
  }
});

test("register: with verification required, a taken email gets exactly the same answer as a new one; otherwise 409", async (t) => {
  t.mock.method(User, "findOne", async () => ({ _id: ID(9), email: "taken@x.io" }));
  const off = makeRes();
  await authCtrl.register({ body: { name: "Dup Person", email: "taken@x.io", password: "Shield2026" }, headers: {} }, off);
  assert.equal(off.statusCode, 409);
  process.env.REQUIRE_EMAIL_VERIFICATION = "true";
  t.after(() => { delete process.env.REQUIRE_EMAIL_VERIFICATION; });
  const on = makeRes();
  await authCtrl.register({ body: { name: "Dup Person", email: "taken@x.io", password: "Shield2026" }, headers: {} }, on);
  assert.equal(on.statusCode, 201);
  assert.deepEqual(Object.keys(on.body).sort(), ["message", "verificationRequired"]);
  assert.equal(on.headers["Set-Cookie"], undefined);
});
