const User = require("../models/User");
const { verifySessionToken } = require("../utils/tokens");
const { SESSION_COOKIE, CSRF_COOKIE, parseCookies, safeEqual } = require("./cookies");

const SAFE_METHODS = new Set(["GET", "HEAD", "OPTIONS"]);

// Accepts the HttpOnly session cookie (browser) or an Authorization: Bearer token (Postman, scripts).
// Cookie sessions must also send a matching x-csrf-token header on state-changing requests.
async function authMiddleware(req, res, next) {
  try {
    const cookies = parseCookies(req.headers.cookie);
    const header = req.headers.authorization || "";
    const bearer = header.startsWith("Bearer ") ? header.slice(7) : null;
    const token = bearer || cookies[SESSION_COOKIE];
    if (!token) {
      return res.status(401).json({ error: "Authentication required. Please log in." });
    }

    const viaCookie = !bearer;
    if (viaCookie && !SAFE_METHODS.has(req.method)) {
      const sent = req.headers["x-csrf-token"];
      if (!sent || !cookies[CSRF_COOKIE] || !safeEqual(sent, cookies[CSRF_COOKIE])) {
        return res.status(403).json({ error: "CSRF token missing or invalid. Refresh the page and try again." });
      }
    }

    let decoded;
    try {
      decoded = verifySessionToken(token);
    } catch {
      return res.status(401).json({ error: "Session expired or invalid. Please log in again." });
    }

    const user = await User.findById(decoded.sub).select("name email role tokenVersion emailVerified twoFactor.enabled");
    if (!user) {
      return res.status(401).json({ error: "This account no longer exists." });
    }
    if ((decoded.tv || 0) !== (user.tokenVersion || 0)) {
      return res.status(401).json({ error: "This session was ended. Please log in again." });
    }
    req.user = { id: String(user._id), name: user.name, email: user.email, role: user.role, emailVerified: Boolean(user.emailVerified), twoFactorEnabled: Boolean(user.twoFactor?.enabled) };
    next();
  } catch (err) {
    next(err);
  }
}

module.exports = authMiddleware;
