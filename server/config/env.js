// Validates environment settings once at startup so a weak or missing secret fails fast.
const PLACEHOLDER = /change[-_ ]?(me|this)|your[-_ ]?secret|secret[-_ ]?key[-_ ]?here|openssl|example|password/i;

function loadConfig(env = process.env) {
  const isProd = env.NODE_ENV === "production";
  const secret = String(env.JWT_SECRET || "");
  const warnings = [];

  if (!secret) {
    throw new Error("JWT_SECRET is required. Copy server/.env.example to server/.env and set a long random value.");
  }
  // Checked in EVERY environment: a forgotten NODE_ENV must never let the placeholder secret through
  if (secret.length < 32 || PLACEHOLDER.test(secret)) {
    throw new Error("JWT_SECRET is too weak. Use at least 32 random characters: node -e \"console.log(require('crypto').randomBytes(32).toString('hex'))\"");
  }
  if (isProd && !env.TRUST_PROXY) {
    warnings.push("TRUST_PROXY is not set. Behind nginx or a load balancer every visitor will share one IP for rate limits and lockouts.");
  }

  const sessionHours = Math.min(168, Math.max(1, Number(env.SESSION_HOURS) || 8));
  return {
    isProd,
    sessionHours,
    cookieSecure: env.COOKIE_SECURE ? env.COOKIE_SECURE === "true" : isProd,
    trustProxy: env.TRUST_PROXY || "",
    warnings,
  };
}

module.exports = { loadConfig };
