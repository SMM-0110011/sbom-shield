// Validates environment settings once at startup so a weak or missing secret fails fast.
const PLACEHOLDER = /change_this|changeme|your_secret|secret_key_here/i;

function loadConfig(env = process.env) {
  const isProd = env.NODE_ENV === "production";
  const secret = String(env.JWT_SECRET || "");
  const warnings = [];

  if (!secret) {
    throw new Error("JWT_SECRET is required. Copy server/.env.example to server/.env and set a long random value.");
  }
  if (isProd && (secret.length < 32 || PLACEHOLDER.test(secret))) {
    throw new Error("JWT_SECRET is too weak for production. Use at least 32 random characters (openssl rand -hex 32).");
  }
  if (!isProd && (secret.length < 32 || PLACEHOLDER.test(secret))) {
    warnings.push("JWT_SECRET looks weak. Fine for local development, never for production.");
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
