const bcrypt = require("bcryptjs");
const User = require("../models/User");
const createFailureLimiter = require("../middleware/failureLimiter");
const { setSessionCookies, clearSessionCookies } = require("../middleware/cookies");
const { signSessionToken } = require("../utils/tokens");
const { passwordProblem } = require("../middleware/validate");

// Two limiters: one per email+IP pair, one per IP across all emails
const pairLimiter = createFailureLimiter({ max: 5, windowMs: 15 * 60 * 1000 });
const ipLimiter = createFailureLimiter({ max: 30, windowMs: 15 * 60 * 1000 });

// Compared against when the email is unknown, so "no such user" takes as long as "wrong password"
const DUMMY_HASH = bcrypt.hashSync("not-a-real-password-1", 10);

const publicUser = (u) => ({ id: u._id, name: u.name, email: u.email, role: u.role });

function startSession(req, res, user, status = 200) {
  const token = signSessionToken(user._id, user.tokenVersion);
  const csrfToken = setSessionCookies(res, token);
  const body = { user: publicUser(user), csrfToken };
  // API clients (Postman, scripts) may ask for the token. The browser app never does.
  if (req.headers["x-return-token"] === "true") body.token = token;
  return res.status(status).json(body);
}

// Public signup ALWAYS assigns the "developer" role; any client-supplied role is ignored
async function register(req, res) {
  const { name, email, password } = req.body;
  const existing = await User.findOne({ email });
  if (existing) {
    return res.status(409).json({ error: "An account with that email already exists" });
  }
  const passwordHash = await bcrypt.hash(password, 11);
  const user = await User.create({ name, email, passwordHash, role: "developer" });
  return startSession(req, res, user, 201);
}

async function login(req, res) {
  const { email, password } = req.body;
  const pairKey = `${req.ip}|${email}`;
  const ipKey = String(req.ip);
  const wait = Math.max(pairLimiter.blockedFor(pairKey), ipLimiter.blockedFor(ipKey));
  if (wait > 0) {
    res.set("Retry-After", String(Math.ceil(wait / 1000)));
    return res.status(429).json({
      error: `Too many failed attempts. Try again in ${Math.max(1, Math.ceil(wait / 60000))} minute(s).`,
    });
  }

  const user = await User.findOne({ email });
  const match = await bcrypt.compare(password, user ? user.passwordHash : DUMMY_HASH);
  if (!user || !match) {
    pairLimiter.fail(pairKey);
    ipLimiter.fail(ipKey);
    return res.status(401).json({ error: "Invalid email or password" });
  }
  pairLimiter.reset(pairKey);
  return startSession(req, res, user);
}

async function logout(_req, res) {
  clearSessionCookies(res);
  res.json({ loggedOut: true });
}

// The session check the React app runs on every page load
async function me(req, res) {
  const user = await User.findById(req.user.id).select("name email role");
  if (!user) {
    clearSessionCookies(res);
    return res.status(401).json({ error: "This account no longer exists." });
  }
  res.json({ user: publicUser(user) });
}

// Wraps the auth middleware: no cookie and no Bearer token is a normal "signed out" answer, not an error
const { SESSION_COOKIE, parseCookies } = require("../middleware/cookies");
function session(authMiddleware) {
  return (req, res, next) => {
    const hasBearer = (req.headers.authorization || "").startsWith("Bearer ");
    if (!hasBearer && !parseCookies(req.headers.cookie)[SESSION_COOKIE]) return res.json({ user: null });
    return authMiddleware(req, res, next);
  };
}

// Changes the password, ends every other session, and keeps this browser signed in with a fresh one
async function changePassword(req, res) {
  const { currentPassword, newPassword } = req.body || {};
  if (typeof currentPassword !== "string" || typeof newPassword !== "string") {
    return res.status(400).json({ error: "Current password and new password are required" });
  }
  const key = `pw:${req.user.id}`;
  const wait = pairLimiter.blockedFor(key);
  if (wait > 0) {
    return res.status(429).json({ error: `Too many wrong passwords. Try again in ${Math.max(1, Math.ceil(wait / 60000))} minute(s).` });
  }
  const user = await User.findById(req.user.id);
  if (!user) return res.status(401).json({ error: "This account no longer exists." });
  if (!(await bcrypt.compare(currentPassword, user.passwordHash))) {
    pairLimiter.fail(key);
    return res.status(400).json({ error: "Current password is incorrect" });
  }
  const problem = passwordProblem(newPassword);
  if (problem) return res.status(400).json({ error: problem });
  if (newPassword === currentPassword) return res.status(400).json({ error: "Choose a password different from the current one" });
  pairLimiter.reset(key);
  user.passwordHash = await bcrypt.hash(newPassword, 11);
  user.tokenVersion = (user.tokenVersion || 0) + 1;
  await user.save();
  return startSession(req, res, user);
}

// Ends this session and every other one (other browsers, stolen cookies, old Bearer tokens)
async function logoutAll(req, res) {
  const user = await User.findById(req.user.id);
  if (user) {
    user.tokenVersion = (user.tokenVersion || 0) + 1;
    await user.save();
  }
  clearSessionCookies(res);
  res.json({ loggedOut: true, everywhere: true });
}

module.exports = { register, login, logout, me, session, changePassword, logoutAll };
