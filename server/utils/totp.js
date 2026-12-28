// Time-based one-time passwords (RFC 6238) using only Node's crypto: works with Google Authenticator,
// Microsoft Authenticator, Authy, 1Password and any other standard authenticator app.
const crypto = require("crypto");

const ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

function base32Encode(buf) {
  let bits = 0, value = 0, out = "";
  for (const byte of buf) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) { out += ALPHABET[(value >>> (bits - 5)) & 31]; bits -= 5; }
  }
  if (bits > 0) out += ALPHABET[(value << (5 - bits)) & 31];
  return out;
}

function base32Decode(str) {
  let bits = 0, value = 0;
  const out = [];
  for (const ch of String(str).toUpperCase().replace(/[\s=-]/g, "")) {
    const idx = ALPHABET.indexOf(ch);
    if (idx < 0) throw new Error("Invalid base32 character");
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) { out.push((value >>> (bits - 8)) & 255); bits -= 8; }
  }
  return Buffer.from(out);
}

const generateSecret = () => base32Encode(crypto.randomBytes(20));

function hotp(secretBase32, counter, digits = 6) {
  const msg = Buffer.alloc(8);
  msg.writeBigUInt64BE(BigInt(counter));
  const h = crypto.createHmac("sha1", base32Decode(secretBase32)).update(msg).digest();
  const off = h[h.length - 1] & 15;
  const bin = ((h[off] & 0x7f) << 24) | (h[off + 1] << 16) | (h[off + 2] << 8) | h[off + 3];
  return String(bin % 10 ** digits).padStart(digits, "0");
}

const stepOf = (ms = Date.now(), period = 30) => Math.floor(ms / 1000 / period);
const totp = (secret, ms = Date.now(), digits = 6) => hotp(secret, stepOf(ms), digits);

// Returns the matching time step (so the caller can refuse a replay of the same code) or null.
// window=1 accepts the previous and next 30-second code, to allow for clock drift.
function verifyTotp(secret, code, { ms = Date.now(), window = 1 } = {}) {
  const given = String(code || "").replace(/\s/g, "");
  if (!/^\d{6}$/.test(given)) return null;
  const now = stepOf(ms);
  for (let s = now - window; s <= now + window; s++) {
    const expected = Buffer.from(hotp(secret, s));
    const actual = Buffer.from(given);
    if (crypto.timingSafeEqual(expected, actual)) return s;
  }
  return null;
}

const otpauthUrl = (secret, email, issuer = "SBOMShield") =>
  `otpauth://totp/${encodeURIComponent(issuer)}:${encodeURIComponent(email)}?secret=${secret}&issuer=${encodeURIComponent(issuer)}&algorithm=SHA1&digits=6&period=30`;

// One-time recovery codes: shown once, only their hashes are stored
function newRecoveryCodes(n = 8) {
  return Array.from({ length: n }, () => {
    const raw = crypto.randomBytes(5).toString("hex");
    return `${raw.slice(0, 5)}-${raw.slice(5)}`;
  });
}
const hashRecoveryCode = (code) => crypto.createHash("sha256").update(String(code).trim().toLowerCase()).digest("hex");

module.exports = { base32Encode, base32Decode, generateSecret, hotp, totp, verifyTotp, stepOf, otpauthUrl, newRecoveryCodes, hashRecoveryCode };
