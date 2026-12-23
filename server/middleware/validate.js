const EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;
const WEBHOOK_REGEX = /^https:\/\/(hooks\.slack\.com|discord\.com|discordapp\.com)\//;
const VALID_FINDING_STATUSES = ["open", "in_progress", "patched", "accepted_risk"];

function isValidEmail(email) {
  return EMAIL_REGEX.test(String(email || "").trim().toLowerCase());
}

function validateRegister(req, res, next) {
  const name = String(req.body?.name || "").trim();
  const email = String(req.body?.email || "").trim().toLowerCase();
  const password = String(req.body?.password || "");

  if (!name || name.length < 2) {
    return res.status(400).json({ error: "Full name (at least 2 characters) is required" });
  }
  if (!isValidEmail(email)) {
    return res.status(400).json({ error: "Please enter a valid email address" });
  }
  if (password.length < 6) {
    return res.status(400).json({ error: "Password must be at least 6 characters long" });
  }
  req.body.name = name;
  req.body.email = email;
  next();
}

function validateLogin(req, res, next) {
  const email = String(req.body?.email || "").trim().toLowerCase();
  const password = String(req.body?.password || "");

  if (!isValidEmail(email)) {
    return res.status(400).json({ error: "Please enter a valid email address" });
  }
  if (!password) {
    return res.status(400).json({ error: "Password is required" });
  }
  req.body.email = email;
  next();
}

function validateProjectCreate(req, res, next) {
  const name = String(req.body?.name || "").trim();
  if (!name || name.length < 2) {
    return res.status(400).json({ error: "Project name (at least 2 characters) is required" });
  }
  if (name.length > 80) {
    return res.status(400).json({ error: "Project name must be 80 characters or fewer" });
  }
  req.body.name = name;
  req.body.description = String(req.body?.description || "").trim().slice(0, 400);
  next();
}

function parseAllowedOrigins(envValue) {
  const defaults = ["http://localhost:5173", "http://127.0.0.1:5173"];
  if (!envValue || !String(envValue).trim()) return defaults;
  return String(envValue)
    .split(",")
    .map((s) => s.trim().replace(/\/+$/, ""))
    .filter(Boolean);
}

function createCorsOriginValidator(envValue) {
  const allowed = new Set(parseAllowedOrigins(envValue));
  return function originValidator(origin, callback) {
    // Allow non-browser tools (curl, Postman, CI runners) with no Origin header
    if (!origin) return callback(null, true);
    const normalized = String(origin).replace(/\/+$/, "");
    if (allowed.has(normalized)) return callback(null, true);
    const err = new Error(`Origin ${origin} is not allowed by CORS policy`);
    err.status = 403;
    return callback(err, false);
  };
}

module.exports = {
  EMAIL_REGEX,
  WEBHOOK_REGEX,
  VALID_FINDING_STATUSES,
  isValidEmail,
  validateRegister,
  validateLogin,
  validateProjectCreate,
  parseAllowedOrigins,
  createCorsOriginValidator,
};
