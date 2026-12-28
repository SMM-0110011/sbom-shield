const { isAllowedWebhook, parseGithubRepo } = require("../utils/urls");

const EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;
const VALID_FINDING_STATUSES = ["open", "in_progress", "patched", "accepted_risk"];
const VALID_SEVERITIES = ["critical", "high", "medium", "low", "none"];
const VALID_GATE_SEVERITIES = ["critical", "high", "medium", "low", "none"];
const VALID_ROLES = ["developer", "security_lead"];

function isValidEmail(email) {
  return EMAIL_REGEX.test(String(email || "").trim().toLowerCase());
}

// bcrypt only reads the first 72 bytes, so longer passwords are rejected instead of silently truncated
function passwordProblem(password) {
  if (password.length < 8) return "Password must be at least 8 characters long";
  if (Buffer.byteLength(password) > 72) return "Password must be 72 bytes or fewer";
  if (!/[A-Za-z]/.test(password) || !/\d/.test(password)) {
    return "Password must contain at least one letter and one number";
  }
  return "";
}

function bad(res, message) {
  return res.status(400).json({ error: message });
}

function validateRegister(req, res, next) {
  const name = String(req.body?.name || "").trim();
  const email = String(req.body?.email || "").trim().toLowerCase();
  const password = String(req.body?.password || "");

  if (!name || name.length < 2) return bad(res, "Full name (at least 2 characters) is required");
  if (name.length > 80) return bad(res, "Name must be 80 characters or fewer");
  if (!isValidEmail(email)) return bad(res, "Please enter a valid email address");
  const problem = passwordProblem(password);
  if (problem) return bad(res, problem);

  req.body = { name, email, password };
  next();
}

function validateLogin(req, res, next) {
  const email = String(req.body?.email || "").trim().toLowerCase();
  const password = String(req.body?.password || "");
  if (!isValidEmail(email)) return bad(res, "Please enter a valid email address");
  if (!password) return bad(res, "Password is required");
  if (password.length > 200) return bad(res, "Password is too long");
  req.body = { email, password };
  next();
}

function validateEmailOnly(req, res, next) {
  const email = String(req.body?.email || "").trim().toLowerCase();
  if (!isValidEmail(email)) return bad(res, "Please enter a valid email address");
  req.body = { email };
  next();
}

function validateProjectCreate(req, res, next) {
  const name = String(req.body?.name || "").trim();
  if (!name || name.length < 2) return bad(res, "Project name (at least 2 characters) is required");
  if (name.length > 80) return bad(res, "Project name must be 80 characters or fewer");
  req.body = { name, description: String(req.body?.description || "").trim().slice(0, 400) };
  next();
}

// Builds a clean update object from only the fields the client is allowed to change
function validateProjectUpdate(req, res, next) {
  const b = req.body || {};
  const clean = {};

  if (b.name !== undefined) {
    const name = String(b.name).trim();
    if (name.length < 2 || name.length > 80) return bad(res, "Project name must be 2 to 80 characters");
    clean.name = name;
  }
  if (b.description !== undefined) clean.description = String(b.description).trim().slice(0, 400);
  if (b.allowedLicenses !== undefined) {
    if (!Array.isArray(b.allowedLicenses) || b.allowedLicenses.length > 50) {
      return bad(res, "allowedLicenses must be a list of at most 50 SPDX identifiers");
    }
    const list = b.allowedLicenses.map((s) => String(s).trim()).filter(Boolean);
    if (list.some((s) => s.length > 60 || !/^[A-Za-z0-9.+\-]+$/.test(s))) {
      return bad(res, "Licenses must be SPDX identifiers such as MIT or Apache-2.0");
    }
    clean.allowedLicenses = list;
  }
  if (b.autoMonitor !== undefined) clean.autoMonitor = Boolean(b.autoMonitor);
  if (b.webhookUrl !== undefined) {
    const url = String(b.webhookUrl).trim();
    if (url && !isAllowedWebhook(url)) {
      return bad(res, "Webhook must be a Slack (hooks.slack.com) or Discord incoming-webhook https URL");
    }
    clean.webhookUrl = url;
  }
  if (b.gateSeverity !== undefined) {
    if (!VALID_GATE_SEVERITIES.includes(b.gateSeverity)) {
      return bad(res, `gateSeverity must be one of: ${VALID_GATE_SEVERITIES.join(", ")}`);
    }
    clean.gateSeverity = b.gateSeverity;
  }
  if (b.gateIgnoreAccepted !== undefined) clean.gateIgnoreAccepted = Boolean(b.gateIgnoreAccepted);
  if (b.gateFailOnKev !== undefined) clean.gateFailOnKev = Boolean(b.gateFailOnKev);
  if (b.gateFailOnLicense !== undefined) clean.gateFailOnLicense = Boolean(b.gateFailOnLicense);

  req.body = clean;
  next();
}

function validateInvite(req, res, next) {
  const email = String(req.body?.email || "").trim().toLowerCase();
  const role = req.body?.role === undefined ? "developer" : req.body.role;
  if (!isValidEmail(email)) return bad(res, "Please enter a valid email address to invite");
  if (!VALID_ROLES.includes(role)) return bad(res, `Role must be one of: ${VALID_ROLES.join(", ")}`);
  req.body = { email, role };
  next();
}

function validateGithubScan(req, res, next) {
  const repo = parseGithubRepo(req.body?.repoUrl);
  if (!repo) return bad(res, "Enter a valid GitHub repository URL, for example https://github.com/owner/repo");
  req.githubRepo = repo;
  next();
}

function validateFindingUpdate(req, res, next) {
  const b = req.body || {};
  const clean = {};
  if (b.status !== undefined) {
    if (!VALID_FINDING_STATUSES.includes(b.status)) {
      return bad(res, `Invalid status. Allowed: ${VALID_FINDING_STATUSES.join(", ")}`);
    }
    clean.status = b.status;
  }
  if (b.remediationNote !== undefined) {
    if (typeof b.remediationNote !== "string") return bad(res, "remediationNote must be text");
    clean.remediationNote = b.remediationNote.trim().slice(0, 1000);
  }
  if (clean.status === undefined && clean.remediationNote === undefined) {
    return bad(res, "Nothing to update. Send a status or a remediationNote");
  }
  req.body = clean;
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
    // Non-browser tools (curl, Postman, CI runners) send no Origin header
    if (!origin) return callback(null, true);
    const normalized = String(origin).replace(/\/+$/, "");
    if (allowed.has(normalized)) return callback(null, true);
    const err = new Error(`Origin ${origin} is not allowed by CORS policy`);
    err.status = 403;
    return callback(err, false);
  };
}

module.exports = {
  validateEmailOnly,
  EMAIL_REGEX,
  VALID_FINDING_STATUSES,
  VALID_SEVERITIES,
  isValidEmail,
  passwordProblem,
  validateRegister,
  validateLogin,
  validateProjectCreate,
  validateProjectUpdate,
  validateInvite,
  validateGithubScan,
  validateFindingUpdate,
  parseAllowedOrigins,
  createCorsOriginValidator,
};
