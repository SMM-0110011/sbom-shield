const crypto = require("crypto");
const { sessionHours } = require("../utils/tokens");

const SESSION_COOKIE = "sbom_session";
const CSRF_COOKIE = "sbom_csrf";

function parseCookies(header = "") {
  const out = {};
  for (const part of String(header).split(";")) {
    const i = part.indexOf("=");
    if (i < 0) continue;
    const key = part.slice(0, i).trim();
    if (!key) continue;
    try {
      out[key] = decodeURIComponent(part.slice(i + 1).trim());
    } catch {
      out[key] = part.slice(i + 1).trim();
    }
  }
  return out;
}

function secureFlag() {
  if (process.env.COOKIE_SECURE) return process.env.COOKIE_SECURE === "true";
  return process.env.NODE_ENV === "production";
}

function serialize(name, value, { httpOnly, maxAgeSeconds }) {
  const parts = [`${name}=${encodeURIComponent(value)}`, "Path=/", "SameSite=Strict", `Max-Age=${maxAgeSeconds}`];
  if (httpOnly) parts.push("HttpOnly");
  if (secureFlag()) parts.push("Secure");
  return parts.join("; ");
}

// Session JWT: HttpOnly (JavaScript cannot read it, so an XSS bug cannot steal it).
// CSRF token: readable by the app, which sends it back in a header (double-submit pattern).
function setSessionCookies(res, token) {
  const csrf = crypto.randomBytes(24).toString("hex");
  const maxAgeSeconds = sessionHours() * 3600;
  res.setHeader("Set-Cookie", [
    serialize(SESSION_COOKIE, token, { httpOnly: true, maxAgeSeconds }),
    serialize(CSRF_COOKIE, csrf, { httpOnly: false, maxAgeSeconds }),
  ]);
  return csrf;
}

function clearSessionCookies(res) {
  res.setHeader("Set-Cookie", [
    serialize(SESSION_COOKIE, "", { httpOnly: true, maxAgeSeconds: 0 }),
    serialize(CSRF_COOKIE, "", { httpOnly: false, maxAgeSeconds: 0 }),
  ]);
}

function safeEqual(a, b) {
  const x = Buffer.from(String(a));
  const y = Buffer.from(String(b));
  return x.length === y.length && crypto.timingSafeEqual(x, y);
}

module.exports = {
  SESSION_COOKIE,
  CSRF_COOKIE,
  parseCookies,
  setSessionCookies,
  clearSessionCookies,
  safeEqual,
};
