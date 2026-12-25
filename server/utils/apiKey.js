const crypto = require("crypto");

// CI keys are shown once and stored only as a SHA-256 hash (they are long random values, so a fast hash is fine)
function generateCiKey() {
  const plain = "sbom_" + crypto.randomBytes(24).toString("hex");
  return { plain, hash: hashCiKey(plain), prefix: plain.slice(0, 11) };
}

function hashCiKey(plain) {
  return crypto.createHash("sha256").update(String(plain)).digest("hex");
}

module.exports = { generateCiKey, hashCiKey };
