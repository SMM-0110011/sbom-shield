const test = require("node:test");
const assert = require("node:assert/strict");
const securityHeaders = require("../middleware/securityHeaders");
const createRateLimiter = require("../middleware/rateLimiter");
const { errorHandler, notFoundHandler } = require("../middleware/errorHandler");
const {
  validateRegister,
  validateLogin,
  validateProjectCreate,
  parseAllowedOrigins,
  createCorsOriginValidator,
} = require("../middleware/validate");

function makeRes() {
  const headers = {};
  return {
    statusCode: 200,
    headers,
    body: null,
    headersSent: false,
    setHeader(k, v) { headers[k] = v; },
    set(k, v) { headers[k] = v; },
    status(code) { this.statusCode = code; return this; },
    json(payload) { this.body = payload; this.headersSent = true; return this; },
  };
}

test("securityHeaders sets nosniff, DENY, Referrer-Policy, and Permissions-Policy", () => {
  const res = makeRes();
  let called = false;
  securityHeaders({}, res, () => { called = true; });
  assert.equal(called, true);
  assert.equal(res.headers["X-Content-Type-Options"], "nosniff");
  assert.equal(res.headers["X-Frame-Options"], "DENY");
  assert.equal(res.headers["Referrer-Policy"], "strict-origin-when-cross-origin");
  assert.ok(res.headers["Permissions-Policy"]);
});

test("CORS origin validator allows configured frontend and blocks unknown origins", () => {
  const origins = parseAllowedOrigins("http://localhost:5173, https://sbom.example.com/");
  assert.deepEqual(origins, ["http://localhost:5173", "https://sbom.example.com"]);

  const validateOrigin = createCorsOriginValidator("http://localhost:5173");
  validateOrigin("http://localhost:5173", (err, ok) => {
    assert.equal(err, null);
    assert.equal(ok, true);
  });
  validateOrigin("https://evil.example.net", (err, ok) => {
    assert.ok(err);
    assert.equal(err.status, 403);
    assert.equal(ok, false);
  });
  validateOrigin(undefined, (err, ok) => {
    assert.equal(err, null);
    assert.equal(ok, true);
  });
});

test("rateLimiter returns 429 after max requests in window", () => {
  const limiter = createRateLimiter({ max: 2, windowMs: 60_000 });
  const req = { ip: "10.0.0.5" };
  let nextCount = 0;

  limiter(req, makeRes(), () => { nextCount += 1; });
  limiter(req, makeRes(), () => { nextCount += 1; });
  const blockedRes = makeRes();
  limiter(req, blockedRes, () => { nextCount += 1; });

  assert.equal(nextCount, 2);
  assert.equal(blockedRes.statusCode, 429);
  assert.ok(blockedRes.headers["Retry-After"]);
});

test("validateRegister rejects empty name, invalid email, and short password", () => {
  const r1 = makeRes();
  validateRegister({ body: { name: "", email: "a@b.com", password: "secret" } }, r1, () => {});
  assert.equal(r1.statusCode, 400);

  const r2 = makeRes();
  validateRegister({ body: { name: "Priya", email: "not-an-email", password: "secret" } }, r2, () => {});
  assert.equal(r2.statusCode, 400);

  const r3 = makeRes();
  validateRegister({ body: { name: "Priya", email: "priya@example.com", password: "123" } }, r3, () => {});
  assert.equal(r3.statusCode, 400);

  let passed = false;
  validateRegister({ body: { name: "Priya Sharma", email: "PRIYA@Example.com", password: "password123" } }, makeRes(), () => { passed = true; });
  assert.equal(passed, true);
});

test("validateLogin and validateProjectCreate enforce server-side rules", () => {
  const badLogin = makeRes();
  validateLogin({ body: { email: "bad", password: "pw" } }, badLogin, () => {});
  assert.equal(badLogin.statusCode, 400);

  const badProj = makeRes();
  validateProjectCreate({ body: { name: "A" } }, badProj, () => {});
  assert.equal(badProj.statusCode, 400);
});

test("errorHandler maps ValidationError, CastError, 11000 duplicate, and generic errors", () => {
  const rVal = makeRes();
  errorHandler({ name: "ValidationError", errors: { name: { message: "Name required" } } }, {}, rVal, () => {});
  assert.equal(rVal.statusCode, 400);

  const rCast = makeRes();
  errorHandler({ name: "CastError", path: "projectId" }, {}, rCast, () => {});
  assert.equal(rCast.statusCode, 400);

  const rDup = makeRes();
  errorHandler({ code: 11000, keyPattern: { email: 1 } }, {}, rDup, () => {});
  assert.equal(rDup.statusCode, 409);

  const r404 = makeRes();
  notFoundHandler({ method: "GET", originalUrl: "/api/missing" }, r404);
  assert.equal(r404.statusCode, 404);
});
