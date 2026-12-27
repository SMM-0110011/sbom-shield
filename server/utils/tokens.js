const jwt = require("jsonwebtoken");

const ALGORITHM = "HS256";

function sessionHours() {
  return Math.min(168, Math.max(1, Number(process.env.SESSION_HOURS) || 8));
}

// The token holds only the user id. Name, email and role are read from MongoDB on every request,
// so a deleted or changed account takes effect immediately.
function signSessionToken(userId, tokenVersion = 0) {
  // tv lets "sign out everywhere" and password changes end every older session at once
  return jwt.sign({ tv: Number(tokenVersion) || 0 }, process.env.JWT_SECRET, {
    subject: String(userId),
    expiresIn: `${sessionHours()}h`,
    algorithm: ALGORITHM,
  });
}

function verifySessionToken(token) {
  const decoded = jwt.verify(token, process.env.JWT_SECRET, { algorithms: [ALGORITHM] });
  if (!decoded.sub) throw new Error("Token has no subject");
  return decoded;
}

module.exports = { signSessionToken, verifySessionToken, sessionHours };
