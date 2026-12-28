const crypto = require("crypto");
const User = require("../models/User");
const AuthToken = require("../models/AuthToken");
const { pairLimiter } = require("../middleware/lockouts");
const { hashPassword, verifyPassword } = require("../utils/passwords");
const { passwordProblem } = require("../middleware/validate");
const { sendMail, verifyEmailMessage, resetPasswordMessage } = require("../utils/mailer");
const { seal, open } = require("../utils/secretBox");
const { generateSecret, verifyTotp, otpauthUrl, newRecoveryCodes, hashRecoveryCode } = require("../utils/totp");
const { verifyChallengeToken } = require("../utils/tokens");
const { issueSession, revokeAllSessions, sha256 } = require("./sessionService");
const metrics = require("../utils/metrics");

const event = (name) => metrics.inc("sbomshield_auth_events_total", { event: name }, "Authentication events");
const VERIFY_HOURS = 24;
const RESET_MINUTES = 30;
const NEUTRAL_RESET = "If that email belongs to an account, a reset link is on its way. It is valid for 30 minutes.";
const NEUTRAL_VERIFY = "If that account exists and is not yet confirmed, a new link is on its way.";

async function createToken(userId, type, ttlMs) {
  // only one live link of each kind per account: asking again cancels the earlier one
  await AuthToken.deleteMany({ userId, type });
  const plain = crypto.randomBytes(32).toString("base64url");
  await AuthToken.create({ userId, type, tokenHash: sha256(plain), expiresAt: new Date(Date.now() + ttlMs) });
  return plain;
}

// An atomic "use once": two requests with the same link cannot both succeed
const consumeToken = (plain, type) =>
  AuthToken.findOneAndUpdate({ tokenHash: sha256(plain), type, usedAt: null, expiresAt: { $gt: new Date() } }, { $set: { usedAt: new Date() } });

async function sendVerificationEmail(user) {
  if (user.emailVerified) return;
  const token = await createToken(user._id, "verify_email", VERIFY_HOURS * 3600000);
  const m = verifyEmailMessage(user.name, token);
  await sendMail({ to: user.email, ...m });
}

async function verifyEmail(req, res) {
  const { token } = req.body || {};
  if (typeof token !== "string" || token.length < 20 || token.length > 200) return res.status(400).json({ error: "This confirmation link is not valid." });
  const used = await consumeToken(token, "verify_email");
  if (!used) return res.status(400).json({ error: "This confirmation link is invalid or has expired. Request a new one from the sign-in page." });
  await User.updateOne({ _id: used.userId }, { $set: { emailVerified: true } });
  event("email_verified");
  res.json({ verified: true });
}

// Same answer for every email, and the work happens after the answer is sent, so timing tells nothing either
async function resendVerification(req, res) {
  res.json({ message: NEUTRAL_VERIFY });
  try {
    const user = await User.findOne({ email: req.body.email });
    if (user && !user.emailVerified) await sendVerificationEmail(user);
  } catch (e) { console.warn("[mail] resend failed:", e.message); }
}

async function forgotPassword(req, res) {
  res.json({ message: NEUTRAL_RESET });
  try {
    const user = await User.findOne({ email: req.body.email });
    if (!user) return;
    const token = await createToken(user._id, "reset_password", RESET_MINUTES * 60000);
    await sendMail({ to: user.email, ...resetPasswordMessage(user.name, token) });
    event("password_reset_requested");
  } catch (e) { console.warn("[mail] reset email failed:", e.message); }
}

async function resetPassword(req, res) {
  const { token, password } = req.body || {};
  if (typeof token !== "string" || token.length < 20 || token.length > 200) return res.status(400).json({ error: "This reset link is not valid." });
  if (typeof password !== "string") return res.status(400).json({ error: "A new password is required." });
  const problem = passwordProblem(password);
  if (problem) return res.status(400).json({ error: problem });
  const used = await consumeToken(token, "reset_password");
  if (!used) return res.status(400).json({ error: "This reset link is invalid or has expired. Request a new one." });
  const user = await User.findById(used.userId);
  if (!user) return res.status(400).json({ error: "This reset link is invalid or has expired. Request a new one." });
  user.passwordHash = await hashPassword(password);
  user.tokenVersion = (user.tokenVersion || 0) + 1;      // every old session ends
  user.emailVerified = true;                              // the link proved they own the inbox
  await user.save();
  await revokeAllSessions(user._id);
  await pairLimiter.reset(`2fa:${user._id}`);
  event("password_reset_done");
  res.json({ reset: true, message: "Password changed. Please sign in with the new password." });
}

// ---------- two-factor login (TOTP) ----------

const withSecrets = (id) => User.findById(id).select("+twoFactor.secretEnc +twoFactor.pendingSecretEnc +twoFactor.recoveryHashes +twoFactor.lastStep");

async function twoFactorSetup(req, res) {
  const user = await withSecrets(req.user.id);
  if (!user) return res.status(401).json({ error: "This account no longer exists." });
  if (user.twoFactor?.enabled) return res.status(409).json({ error: "Two-factor login is already on. Turn it off first to set it up again." });
  const secret = generateSecret();
  user.twoFactor.pendingSecretEnc = seal(secret);
  await user.save();
  res.json({ secret, otpauthUrl: otpauthUrl(secret, user.email), message: "Add this key to your authenticator app, then confirm with the 6-digit code it shows." });
}

async function twoFactorEnable(req, res) {
  const user = await withSecrets(req.user.id);
  if (!user?.twoFactor?.pendingSecretEnc) return res.status(400).json({ error: "Start the setup first." });
  const key = `2fa:${user._id}`;
  const wait = await pairLimiter.blockedFor(key);
  if (wait > 0) return res.status(429).json({ error: `Too many wrong codes. Try again in ${Math.max(1, Math.ceil(wait / 60000))} minute(s).` });
  const step = verifyTotp(open(user.twoFactor.pendingSecretEnc), req.body?.code);
  if (step === null) { await pairLimiter.fail(key); return res.status(400).json({ error: "That code is not correct. Check the time on your phone and try the next code." }); }
  await pairLimiter.reset(key);
  const codes = newRecoveryCodes();
  user.twoFactor.enabled = true;
  user.twoFactor.secretEnc = user.twoFactor.pendingSecretEnc;
  user.twoFactor.pendingSecretEnc = "";
  user.twoFactor.recoveryHashes = codes.map(hashRecoveryCode);
  user.twoFactor.lastStep = step;
  await user.save();
  event("2fa_enabled");
  res.json({ enabled: true, recoveryCodes: codes, message: "Two-factor login is on. Save these recovery codes now: they are shown only once." });
}

// Turning 2FA off (or making new recovery codes) needs the password AND a current code
async function checkPasswordAndCode(req, res, user) {
  const key = `2fa:${user._id}`;
  const wait = await pairLimiter.blockedFor(key);
  if (wait > 0) { res.status(429).json({ error: `Too many wrong attempts. Try again in ${Math.max(1, Math.ceil(wait / 60000))} minute(s).` }); return false; }
  const okPw = await verifyPassword(String(req.body?.password || ""), user);
  const step = user.twoFactor?.secretEnc ? verifyTotp(open(user.twoFactor.secretEnc), req.body?.code) : null;
  if (!okPw || step === null || step <= (user.twoFactor.lastStep || 0)) {
    await pairLimiter.fail(key);
    res.status(400).json({ error: "The password or the code is not correct." });
    return false;
  }
  await pairLimiter.reset(key);
  user.twoFactor.lastStep = step;
  return true;
}

async function twoFactorDisable(req, res) {
  const user = await withSecrets(req.user.id);
  if (!user?.twoFactor?.enabled) return res.status(400).json({ error: "Two-factor login is not on." });
  if (!(await checkPasswordAndCode(req, res, user))) return;
  user.twoFactor.enabled = false;
  user.twoFactor.secretEnc = "";
  user.twoFactor.pendingSecretEnc = "";
  user.twoFactor.recoveryHashes = [];
  user.tokenVersion = (user.tokenVersion || 0) + 1;       // a security change ends other sessions
  await user.save();
  await revokeAllSessions(user._id);
  event("2fa_disabled");
  return issueSession(req, res, user);
}

async function twoFactorNewRecoveryCodes(req, res) {
  const user = await withSecrets(req.user.id);
  if (!user?.twoFactor?.enabled) return res.status(400).json({ error: "Two-factor login is not on." });
  if (!(await checkPasswordAndCode(req, res, user))) return;
  const codes = newRecoveryCodes();
  user.twoFactor.recoveryHashes = codes.map(hashRecoveryCode);
  await user.save();
  res.json({ recoveryCodes: codes });
}

// Second step of login: the 5-minute challenge from the password step plus a code (or a recovery code)
async function twoFactorLogin(req, res) {
  const { challenge, code, recoveryCode } = req.body || {};
  let decoded;
  try { decoded = verifyChallengeToken(String(challenge || "")); } catch { return res.status(401).json({ error: "This sign-in step expired. Please enter your password again." }); }
  const user = await withSecrets(decoded.sub);
  if (!user || !user.twoFactor?.enabled || (decoded.tv || 0) !== (user.tokenVersion || 0)) return res.status(401).json({ error: "This sign-in step expired. Please enter your password again." });

  const key = `2fa:${user._id}`;
  const wait = await pairLimiter.blockedFor(key);
  if (wait > 0) return res.status(429).json({ error: `Too many wrong codes. Try again in ${Math.max(1, Math.ceil(wait / 60000))} minute(s).` });

  let ok = false;
  if (recoveryCode) {
    const h = hashRecoveryCode(recoveryCode);
    const left = (user.twoFactor.recoveryHashes || []).filter((x) => x !== h);
    if (left.length !== (user.twoFactor.recoveryHashes || []).length) {
      user.twoFactor.recoveryHashes = left;           // each recovery code works once
      await user.save();
      ok = true;
      event("2fa_recovery_used");
    }
  } else {
    const step = verifyTotp(open(user.twoFactor.secretEnc), code);
    // a code that was already used is refused, so a shoulder-surfed or intercepted code cannot be replayed
    if (step !== null && step > (user.twoFactor.lastStep || 0)) {
      user.twoFactor.lastStep = step;
      await user.save();
      ok = true;
    }
  }
  if (!ok) {
    await pairLimiter.fail(key);
    event("2fa_failure");
    return res.status(401).json({ error: "That code is not correct." });
  }
  await pairLimiter.reset(key);
  event("login_success");
  return issueSession(req, res, user);
}

module.exports = {
  sendVerificationEmail, verifyEmail, resendVerification, forgotPassword, resetPassword,
  twoFactorSetup, twoFactorEnable, twoFactorDisable, twoFactorNewRecoveryCodes, twoFactorLogin,
};
