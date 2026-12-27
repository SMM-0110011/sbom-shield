const User = require("../models/User");
const { createLockout } = require("../middleware/lockout");
const { hashPassword, verifyPassword, needsRehash } = require("../utils/passwords");
const { setSessionCookies, clearSessionCookies } = require("../middleware/cookies");
const { signSessionToken } = require("../utils/tokens");
const { passwordProblem } = require("../middleware/validate");

// Two limiters: one per email+IP pair, one per IP across all emails
const pairLimiter = createLockout({ max: 5, windowMs: 15 * 60 * 1000 });
const ipLimiter = createLockout({ max: 30, windowMs: 15 * 60 * 1000 });
// Both start in memory; index.js switches them to MongoDB so lockouts survive restarts and span instances
const useMongoLockouts = (model) => { pairLimiter.useMongo(model); ipLimiter.useMongo(model); };

const publicUser = (u) => ({ id: u._id, name: u.name, email: u.email, role: u.role });

function startSession(req, res, user, status = 200) {
  const token = signSessionToken(user._id, user.tokenVersion);
  const csrfToken = setSessionCookies(res, token);
  const body = { user: publicUser(user), csrfToken };
  // API clients (Postman, scripts) may ask for the token. The browser app never does.
  if (req.headers["x-return-token"] === "true") body.token = token;
  return res.status(status).json(body);
}

// Neutral wording: it does not say which part of the details was the problem
const SIGNUP_FAILED = "We could not create an account with those details. If you already registered, sign in instead.";

// Public signup ALWAYS assigns the "developer" role; any client-supplied role is ignored
async function register(req, res) {
  const { name, email, password } = req.body;
  // The hash is always computed first, so "email taken" costs the same time as a successful signup
  const passwordHash = await hashPassword(password);
  const existing = await User.findOne({ email });
  if (existing) {
    return res.status(409).json({ error: SIGNUP_FAILED });
  }
  let user;
  try {
    user = await User.create({ name, email, passwordHash, role: "developer" });
  } catch (err) {
    // two signups for the same email at once: the unique index wins, with the same neutral message
    if (err && err.code === 11000) return res.status(409).json({ error: SIGNUP_FAILED });
    throw err;
  }
  return startSession(req, res, user, 201);
}

async function login(req, res) {
  const { email, password } = req.body;
  const pairKey = `${req.ip}|${email}`;
  const ipKey = String(req.ip);
  const wait = Math.max(await pairLimiter.blockedFor(pairKey), await ipLimiter.blockedFor(ipKey));
  if (wait > 0) {
    res.set("Retry-After", String(Math.ceil(wait / 1000)));
    return res.status(429).json({
      error: `Too many failed attempts. Try again in ${Math.max(1, Math.ceil(wait / 60000))} minute(s).`,
    });
  }

  const user = await User.findOne({ email });
  const match = await verifyPassword(password, user);
  if (!match) {
    await pairLimiter.fail(pairKey);
    await ipLimiter.fail(ipKey);
    return res.status(401).json({ error: "Invalid email or password" });
  }
  await pairLimiter.reset(pairKey);
  if (needsRehash(user.passwordHash)) {
    user.passwordHash = await hashPassword(password);
    await user.save();
  }
  return startSession(req, res, user);
}

async function logout(_req, res) {
  clearSessionCookies(res);
  res.json({ loggedOut: true });
}

// The session check the React app runs on every page load
// The auth middleware has already loaded the user from the database, so no second query is needed
async function me(req, res) {
  const { id, name, email, role } = req.user;
  res.json({ user: { id, name, email, role } });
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
  const wait = await pairLimiter.blockedFor(key);
  if (wait > 0) {
    return res.status(429).json({ error: `Too many wrong passwords. Try again in ${Math.max(1, Math.ceil(wait / 60000))} minute(s).` });
  }
  const user = await User.findById(req.user.id);
  if (!user) return res.status(401).json({ error: "This account no longer exists." });
  if (!(await verifyPassword(currentPassword, user))) {
    await pairLimiter.fail(key);
    return res.status(400).json({ error: "Current password is incorrect" });
  }
  const problem = passwordProblem(newPassword);
  if (problem) return res.status(400).json({ error: problem });
  if (newPassword === currentPassword) return res.status(400).json({ error: "Choose a password different from the current one" });
  await pairLimiter.reset(key);
  user.passwordHash = await hashPassword(newPassword);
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

module.exports = { useMongoLockouts, register, login, logout, me, session, changePassword, logoutAll };
