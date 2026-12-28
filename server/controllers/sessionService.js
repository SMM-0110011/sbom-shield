const crypto = require("crypto");
const RefreshToken = require("../models/RefreshToken");
const User = require("../models/User");
const { signSessionToken, refreshDays, familyDays } = require("../utils/tokens");
const { setSessionCookies, clearSessionCookies, parseCookies, REFRESH_COOKIE, CSRF_COOKIE, safeEqual } = require("../middleware/cookies");
const metrics = require("../utils/metrics");

const sha256 = (v) => crypto.createHash("sha256").update(String(v)).digest("hex");
const publicUser = (u) => ({ id: u._id, name: u.name, email: u.email, role: u.role, emailVerified: Boolean(u.emailVerified), twoFactorEnabled: Boolean(u.twoFactor?.enabled) });

async function createRefreshToken(req, user, familyId, familyExpiresAt) {
  const plain = crypto.randomBytes(32).toString("base64url");
  const now = Date.now();
  await RefreshToken.create({
    userId: user._id,
    familyId: familyId || crypto.randomUUID(),
    tokenHash: sha256(plain),
    tv: user.tokenVersion || 0,
    expiresAt: new Date(now + refreshDays() * 86400000),
    familyExpiresAt: familyExpiresAt || new Date(now + familyDays() * 86400000),
    userAgent: String(req.headers["user-agent"] || "").slice(0, 200),
  });
  return plain;
}

// Starts (or continues) a session: new access token, new refresh token, cookies, JSON answer
async function issueSession(req, res, user, { status = 200, family } = {}) {
  const access = signSessionToken(user._id, user.tokenVersion);
  const refresh = await createRefreshToken(req, user, family?.familyId, family?.familyExpiresAt);
  const csrfToken = setSessionCookies(res, access, refresh);
  const body = { user: publicUser(user), csrfToken };
  // API clients (Postman, scripts) may ask for the tokens. The browser app never does.
  if (req.headers["x-return-token"] === "true") { body.token = access; body.refreshToken = refresh; }
  return res.status(status).json(body);
}

const revokeAllSessions = (userId) => RefreshToken.deleteMany({ userId });

// Trades a refresh token for a new access token AND a new refresh token. The old one stops working at once.
async function refresh(req, res) {
  const cookies = parseCookies(req.headers.cookie);
  const fromBody = typeof req.body?.refreshToken === "string" ? req.body.refreshToken : "";
  const plain = fromBody || cookies[REFRESH_COOKIE];
  const fail = (status, error, extra = {}) => {
    if (!fromBody) clearSessionCookies(res);
    return res.status(status).json({ error, ...extra });
  };
  if (!plain) return fail(401, "No refresh token. Please log in.");

  // the cookie path needs the CSRF header; a token sent in the JSON body is not a cookie, so it cannot be forged by a web page
  if (!fromBody) {
    const sent = req.headers["x-csrf-token"];
    if (!sent || !cookies[CSRF_COOKIE] || !safeEqual(sent, cookies[CSRF_COOKIE])) {
      return res.status(403).json({ error: "CSRF token missing or invalid. Refresh the page and try again." });
    }
  }

  const doc = await RefreshToken.findOne({ tokenHash: sha256(plain) });
  const now = new Date();
  if (!doc || doc.expiresAt <= now || doc.familyExpiresAt <= now) return fail(401, "Session expired. Please log in again.");

  if (doc.usedAt) {
    // Two browser tabs can refresh at the same instant: a repeat within 5 seconds is a harmless race, not theft
    if (now - doc.usedAt < 5000) return res.status(409).json({ error: "Session was just refreshed. Retry once.", retry: true });
    await RefreshToken.deleteMany({ familyId: doc.familyId });
    metrics.inc("sbomshield_auth_events_total", { event: "refresh_reuse_detected" }, "Authentication events");
    return fail(401, "This session was ended because its token was used twice. Please log in again.");
  }
  const claimed = await RefreshToken.findOneAndUpdate({ _id: doc._id, usedAt: null }, { $set: { usedAt: now } });
  if (!claimed) return res.status(409).json({ error: "Session was just refreshed. Retry once.", retry: true });

  const user = await User.findById(doc.userId);
  if (!user || (doc.tv || 0) !== (user.tokenVersion || 0)) return fail(401, "This session was ended. Please log in again.");
  metrics.inc("sbomshield_auth_events_total", { event: "refresh" }, "Authentication events");
  return issueSession(req, res, user, { family: { familyId: doc.familyId, familyExpiresAt: doc.familyExpiresAt } });
}

module.exports = { issueSession, refresh, revokeAllSessions, publicUser, sha256 };
