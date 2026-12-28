const crypto = require("crypto");
const { refreshDays } = require("../utils/tokens");

const SESSION_COOKIE = "sbom_session";
const CSRF_COOKIE = "sbom_csrf";
const REFRESH_COOKIE = "sbom_refresh";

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

function serialize(name, value, { httpOnly, maxAgeSeconds, path = "/" }) {
  const parts = [`${name}=${encodeURIComponent(value)}`, `Path=${path}`, "SameSite=Strict", `Max-Age=${maxAgeSeconds}`];
  if (httpOnly) parts.push("HttpOnly");
  if (secureFlag()) parts.push("Secure");
  return parts.join("; ");
}

// Access JWT: HttpOnly (JavaScript cannot read it, so an XSS bug cannot steal it). The cookie outlives the JWT inside it,
// so an expired access token produces a clear 401 that the app answers by calling /auth/refresh.
// Refresh token: HttpOnly and only sent to /api/auth. CSRF token: readable by the app, sent back in a header.
function setSessionCookies(res, accessToken, refreshToken) {
  const csrf = crypto.randomBytes(24).toString("hex");
  const maxAgeSeconds = refreshDays() * 86400;
  const cookies = [
    serialize(SESSION_COOKIE, accessToken, { httpOnly: true, maxAgeSeconds }),
    serialize(CSRF_COOKIE, csrf, { httpOnly: false, maxAgeSeconds }),
  ];
  if (refreshToken) cookies.push(serialize(REFRESH_COOKIE, refreshToken, { httpOnly: true, maxAgeSeconds, path: "/api/auth" }));
  res.setHeader("Set-Cookie", cookies);
  return csrf;
}

function clearSessionCookies(res) {
  res.setHeader("Set-Cookie", [
    serialize(SESSION_COOKIE, "", { httpOnly: true, maxAgeSeconds: 0 }),
    serialize(CSRF_COOKIE, "", { httpOnly: false, maxAgeSeconds: 0 }),
    serialize(REFRESH_COOKIE, "", { httpOnly: true, maxAgeSeconds: 0, path: "/api/auth" }),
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
  REFRESH_COOKIE,
  parseCookies,
  setSessionCookies,
  clearSessionCookies,
  safeEqual,
};
