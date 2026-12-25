const PLACEHOLDERS = ["change_this_to_a_strong_random_secret_key", "changeme", "secret"];

// Fail at start-up, not at the first login, when the configuration is unsafe
function checkEnv(env = process.env) {
  const secret = env.JWT_SECRET || "";
  if (!secret) return "JWT_SECRET is required. Copy server/.env.example to server/.env and set a strong secret.";
  if (PLACEHOLDERS.includes(secret) || secret.length < 32) {
    return "JWT_SECRET must be a random value of at least 32 characters (try: node -e \"console.log(require('crypto').randomBytes(48).toString('hex'))\").";
  }
  return "";
}

module.exports = { checkEnv };
