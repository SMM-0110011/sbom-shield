const User = require("../models/User");
const RefreshToken = require("../models/RefreshToken");
const { pairLimiter, ipLimiter, useMongoLockouts } = require("../middleware/lockouts");
const { hashPassword, verifyPassword, needsRehash } = require("../utils/passwords");
const { clearSessionCookies, parseCookies, REFRESH_COOKIE } = require("../middleware/cookies");
const { passwordProblem } = require("../middleware/validate");
const { issueSession, revokeAllSessions, publicUser, sha256 } = require("./sessionService");
const { signChallengeToken } = require("../utils/tokens");
const { sendVerificationEmail } = require("./accountSecurityController");
const metrics = require("../utils/metrics");

const event = (name) => metrics.inc("sbomshield_auth_events_total", { event: name }, "Authentication events");
const verificationRequired = () => process.env.REQUIRE_EMAIL_VERIFICATION === "true";

// Neutral wording: it does not say which part of the details was the problem
const SIGNUP_FAILED = "We could not create an account with those details. If you already registered, sign in instead.";

// Public signup ALWAYS assigns the "developer" role; any client-supplied role is ignored
async function register(req, res) {
  const { name, email, password } = req.body;
  // The hash is always computed first, so "email taken" costs the same time as a successful signup
  const passwordHash = await hashPassword(password);
  const existing = await User.findOne({ email });
  const sameAnswer = { verificationRequired: true, message: "Account created. Check your email and open the link to confirm your address, then sign in." };
  if (existing) {
    // With verification on, a taken email gets the very same answer as a new one, so sign-up cannot be used to find registered emails
    if (verificationRequired()) return res.status(201).json(sameAnswer);
    return res.status(409).json({ error: SIGNUP_FAILED });
  }
  let user;
  try {
    user = await User.create({ name, email, passwordHash, role: "developer" });
  } catch (err) {
    // two signups for the same email at once: the unique index wins, with the same neutral message
    if (err && err.code === 11000) return verificationRequired() ? res.status(201).json(sameAnswer) : res.status(409).json({ error: SIGNUP_FAILED });
    throw err;
  }
  event("register");
  await sendVerificationEmail(user).catch((e) => console.warn("[mail] verification email failed:", e.message));
  // when verification is required the new account gets no session until the link is opened
  if (verificationRequired()) {
    return res.status(201).json(sameAnswer);
  }
  return issueSession(req, res, user, { status: 201 });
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
    event("login_failure");
    return res.status(401).json({ error: "Invalid email or password" });
  }
  await pairLimiter.reset(pairKey);
  if (needsRehash(user.passwordHash)) {
    user.passwordHash = await hashPassword(password);
    await user.save();
  }
  // Said only AFTER the password was right, so this answer cannot be used to find registered emails
  if (verificationRequired() && !user.emailVerified) {
    return res.status(403).json({ error: "Please confirm your email address first. Check your inbox for the link.", code: "EMAIL_NOT_VERIFIED" });
  }
  if (user.twoFactor?.enabled) {
    event("login_2fa_challenge");
    return res.json({ twoFactorRequired: true, challenge: signChallengeToken(user._id, user.tokenVersion) });
  }
  event("login_success");
  return issueSession(req, res, user);
}

async function logout(req, res) {
  const plain = parseCookies(req.headers.cookie)[REFRESH_COOKIE];
  if (plain) {
    // end this browser's whole refresh family, so the copied cookie of a signed-out browser is useless
    const doc = await RefreshToken.findOne({ tokenHash: sha256(plain) });
    if (doc) await RefreshToken.deleteMany({ familyId: doc.familyId });
  }
  clearSessionCookies(res);
  res.json({ loggedOut: true });
}

// The session check the React app runs on every page load
// The auth middleware has already loaded the user from the database, so no second query is needed
async function me(req, res) {
  res.json({ user: req.user });
}

// Wraps the auth middleware: no cookie is a normal "signed out" answer, not an error.
// An expired access token with a refresh cookie answers {user:null, canRefresh:true}, so the app can refresh quietly.
const { SESSION_COOKIE } = require("../middleware/cookies");
const { verifySessionToken } = require("../utils/tokens");
function session(authMiddleware) {
  return (req, res, next) => {
    const cookies = parseCookies(req.headers.cookie);
    const hasBearer = (req.headers.authorization || "").startsWith("Bearer ");
    if (!hasBearer) {
      if (!cookies[SESSION_COOKIE]) return res.json({ user: null, canRefresh: Boolean(cookies[REFRESH_COOKIE]) });
      try { verifySessionToken(cookies[SESSION_COOKIE]); } catch { return res.json({ user: null, canRefresh: Boolean(cookies[REFRESH_COOKIE]) }); }
    }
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
  await revokeAllSessions(user._id);
  return issueSession(req, res, user);
}

// Ends this session and every other one (other browsers, stolen cookies, old Bearer tokens)
async function logoutAll(req, res) {
  const user = await User.findById(req.user.id);
  if (user) {
    user.tokenVersion = (user.tokenVersion || 0) + 1;
    await user.save();
    await revokeAllSessions(user._id);
  }
  clearSessionCookies(res);
  res.json({ loggedOut: true, everywhere: true });
}

module.exports = { useMongoLockouts, publicUser, register, login, logout, me, session, changePassword, logoutAll };
