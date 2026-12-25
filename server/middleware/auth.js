const jwt = require("jsonwebtoken");
const User = require("../models/User");

const COOKIE_NAME = "sbom_session";
const SAFE_METHODS = new Set(["GET", "HEAD", "OPTIONS"]);

function readCookie(req, name) {
  const header = req.headers.cookie || "";
  for (const part of header.split(";")) {
    const i = part.indexOf("=");
    if (i > 0 && part.slice(0, i).trim() === name) {
      try {
        return decodeURIComponent(part.slice(i + 1).trim());
      } catch {
        return null;
      }
    }
  }
  return null;
}

function cookieOptions() {
  return {
    httpOnly: true, // JavaScript on the page can never read the token
    sameSite: "strict",
    secure: process.env.NODE_ENV === "production",
    path: "/api",
    maxAge: 8 * 60 * 60 * 1000,
  };
}

// Token comes from the HttpOnly cookie (browser) or an Authorization header (Postman, scripts).
// Cookie requests that change data must also carry a custom header, which other websites cannot add (CSRF defence).
// Returns { user } or { status, error }.
async function resolveSession(req) {
  const header = req.headers.authorization || "";
  const bearer = header.startsWith("Bearer ") ? header.slice(7) : null;
  const cookieToken = bearer ? null : readCookie(req, COOKIE_NAME);
  const token = bearer || cookieToken;
  if (!token) return { status: 401, error: "Authentication required" };

  if (cookieToken && !SAFE_METHODS.has(req.method) && req.headers["x-requested-with"] !== "SBOMShield") {
    return { status: 403, error: "Missing CSRF header" };
  }

  let decoded;
  try {
    decoded = jwt.verify(token, process.env.JWT_SECRET, { algorithms: ["HS256"] });
  } catch {
    return { status: 401, error: "Invalid or expired token" };
  }

  // Re-read the account so deleted users and changed roles take effect immediately
  const user = await User.findById(decoded.id).select("name email role tokenVersion").lean();
  if (!user || (user.tokenVersion || 0) !== (decoded.tv || 0)) {
    return { status: 401, error: "Session is no longer valid" };
  }
  return { user: { id: String(user._id), name: user.name, email: user.email, role: user.role } };
}

async function authMiddleware(req, res, next) {
  try {
    const session = await resolveSession(req);
    if (!session.user) return res.status(session.status).json({ error: session.error });
    req.user = session.user;
    next();
  } catch (err) {
    next(err);
  }
}

module.exports = authMiddleware;
module.exports.COOKIE_NAME = COOKIE_NAME;
module.exports.cookieOptions = cookieOptions;
module.exports.readCookie = readCookie;
module.exports.resolveSession = resolveSession;
