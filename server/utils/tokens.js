const jwt = require("jsonwebtoken");

const ALGORITHM = "HS256";

// Short-lived access token (default 15 minutes) + long-lived rotating refresh token (default 7 days, 30 days at most
// for one family). A stolen access token is therefore useful for minutes, not hours.
const accessMinutes = () => Math.min(120, Math.max(1, Number(process.env.ACCESS_MINUTES) || 15));
const refreshDays = () => Math.min(30, Math.max(1, Number(process.env.REFRESH_DAYS) || 7));
const familyDays = () => Math.max(refreshDays(), Math.min(90, Number(process.env.REFRESH_FAMILY_DAYS) || 30));

// The token holds only the user id. Name, email and role are read from MongoDB on every request,
// so a deleted or changed account takes effect immediately.
function signSessionToken(userId, tokenVersion = 0) {
  // tv lets "sign out everywhere" and password changes end every older session at once
  return jwt.sign({ tv: Number(tokenVersion) || 0 }, process.env.JWT_SECRET, {
    subject: String(userId),
    expiresIn: `${accessMinutes()}m`,
    algorithm: ALGORITHM,
  });
}

// A five-minute pass handed out after the password was right, but before the 2FA code was checked
function signChallengeToken(userId, tokenVersion = 0) {
  return jwt.sign({ tv: Number(tokenVersion) || 0, purpose: "2fa" }, process.env.JWT_SECRET, {
    subject: String(userId),
    expiresIn: "5m",
    algorithm: ALGORITHM,
  });
}

function verifyChallengeToken(token) {
  const d = jwt.verify(token, process.env.JWT_SECRET, { algorithms: [ALGORITHM] });
  if (d.purpose !== "2fa" || !d.sub) throw new Error("Not a 2FA challenge");
  return d;
}

function verifySessionToken(token) {
  const decoded = jwt.verify(token, process.env.JWT_SECRET, { algorithms: [ALGORITHM] });
  if (!decoded.sub) throw new Error("Token has no subject");
  // a 2FA challenge must never work as a session
  if (decoded.purpose) throw new Error("Not a session token");
  return decoded;
}

module.exports = { signSessionToken, verifySessionToken, signChallengeToken, verifyChallengeToken, accessMinutes, refreshDays, familyDays };
