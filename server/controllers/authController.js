const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const User = require("../models/User");
const createFailureLimiter = require("../middleware/failureLimiter");
const { COOKIE_NAME, cookieOptions, resolveSession } = require("../middleware/auth");

const loginLimiter = createFailureLimiter({ max: 5, windowMs: 15 * 60 * 1000 });
const BCRYPT_ROUNDS = 12;
// Compared against when the email is unknown, so response time does not reveal which emails exist
const DUMMY_HASH = bcrypt.hashSync("not-a-real-password", BCRYPT_ROUNDS);

function signToken(user) {
  return jwt.sign(
    { id: String(user._id), tv: user.tokenVersion || 0 },
    process.env.JWT_SECRET,
    { algorithm: "HS256", expiresIn: process.env.JWT_EXPIRES_IN || "8h" }
  );
}

function publicUser(user) {
  return { id: user._id, name: user.name, email: user.email, role: user.role };
}

function startSession(res, user) {
  const token = signToken(user);
  res.cookie(COOKIE_NAME, token, cookieOptions());
  // The token is also returned for API tools (Postman, scripts). The browser app ignores it and relies on the HttpOnly cookie.
  return token;
}

// Public signup ALWAYS assigns "developer" role (ignores any client-supplied role)
async function register(req, res) {
  const { name, email, password } = req.body;
  const existing = await User.findOne({ email });
  if (existing) {
    return res.status(409).json({ error: "Email already registered" });
  }

  const passwordHash = await bcrypt.hash(password, BCRYPT_ROUNDS);
  const user = await User.create({ name, email, passwordHash, role: "developer" });
  res.status(201).json({ token: startSession(res, user), user: publicUser(user) });
}

async function login(req, res) {
  const { email, password } = req.body;
  const key = `${req.ip}|${email}`;
  const wait = loginLimiter.blockedFor(key);
  if (wait > 0) {
    res.set("Retry-After", String(Math.ceil(wait / 1000)));
    return res.status(429).json({
      error: `Too many failed attempts. Try again in ${Math.ceil(wait / 60000)} minutes.`,
    });
  }

  const user = await User.findOne({ email });
  const match = await bcrypt.compare(String(password || ""), user ? user.passwordHash : DUMMY_HASH);
  if (!user || !match) {
    loginLimiter.fail(key);
    return res.status(401).json({ error: "Invalid email or password" });
  }
  loginLimiter.reset(key);
  res.json({ token: startSession(res, user), user: publicUser(user) });
}

async function logout(req, res) {
  res.clearCookie(COOKIE_NAME, { ...cookieOptions(), maxAge: undefined });
  res.json({ ok: true });
}

// Used by the React app on every page load. Always answers 200, so a signed-out visitor does not produce a console error.
async function session(req, res) {
  const s = await resolveSession(req);
  res.json({ user: s.user || null });
}

// Signs out every browser and device, including this one, by raising tokenVersion
async function logoutAll(req, res) {
  await User.updateOne({ _id: req.user.id }, { $inc: { tokenVersion: 1 } });
  res.clearCookie(COOKIE_NAME, { ...cookieOptions(), maxAge: undefined });
  res.json({ ok: true });
}

async function me(req, res) {
  res.json({ user: { id: req.user.id, name: req.user.name, email: req.user.email, role: req.user.role } });
}

// Changing the password signs out every other session by raising tokenVersion
async function changePassword(req, res) {
  const user = await User.findById(req.user.id);
  const ok = user && (await bcrypt.compare(String(req.body.currentPassword || ""), user.passwordHash));
  if (!ok) return res.status(400).json({ error: "Current password is incorrect" });
  user.passwordHash = await bcrypt.hash(req.body.newPassword, BCRYPT_ROUNDS);
  user.tokenVersion = (user.tokenVersion || 0) + 1;
  await user.save();
  res.json({ token: startSession(res, user), user: publicUser(user), message: "Password changed. Other sessions were signed out." });
}

module.exports = { register, login, logout, logoutAll, me, session, changePassword, signToken, loginLimiter };
