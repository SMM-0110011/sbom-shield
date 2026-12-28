// Encrypts small secrets (the 2FA seed) before they go into MongoDB, so a database leak alone does not expose them.
// AES-256-GCM; the key is derived from TOTP_ENCRYPTION_KEY, or from JWT_SECRET when that is not set.
const crypto = require("crypto");

function key() {
  const material = process.env.TOTP_ENCRYPTION_KEY || process.env.JWT_SECRET || "";
  return Buffer.from(crypto.hkdfSync("sha256", material, "sbomshield", "totp-secret-box", 32));
}

function seal(plain) {
  const iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv("aes-256-gcm", key(), iv);
  const enc = Buffer.concat([c.update(String(plain), "utf8"), c.final()]);
  return [iv, c.getAuthTag(), enc].map((b) => b.toString("base64")).join(".");
}

function open(sealed) {
  const [iv, tag, enc] = String(sealed).split(".").map((p) => Buffer.from(p, "base64"));
  const d = crypto.createDecipheriv("aes-256-gcm", key(), iv);
  d.setAuthTag(tag);
  return Buffer.concat([d.update(enc), d.final()]).toString("utf8");
}

module.exports = { seal, open };
