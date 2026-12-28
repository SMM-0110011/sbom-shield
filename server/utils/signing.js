const crypto = require("crypto");

// Ed25519 signing for exported SBOM/VEX documents (detached signature in a response header).
// Key: SBOM_SIGNING_KEY = base64 of a PKCS8 DER private key. If unset, a key is derived from
// JWT_SECRET (stable across restarts, but then the signature is only as strong as that secret).
let cached;
let derived = false;

function loadKey() {
  if (cached) return cached;
  const env = process.env.SBOM_SIGNING_KEY;
  if (env) {
    cached = crypto.createPrivateKey({ key: Buffer.from(env, "base64"), format: "der", type: "pkcs8" });
  } else {
    const secret = process.env.JWT_SECRET || "dev-only-secret";
    const seed = Buffer.from(crypto.hkdfSync("sha256", secret, "sbomshield-signing", "ed25519-seed", 32));
    // PKCS8 prefix for an Ed25519 seed
    const der = Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), seed]);
    cached = crypto.createPrivateKey({ key: der, format: "der", type: "pkcs8" });
    derived = true;
  }
  return cached;
}

const publicKey = () => crypto.createPublicKey(loadKey());
const publicKeyPem = () => publicKey().export({ type: "spki", format: "pem" });
const keyId = () => crypto.createHash("sha256").update(publicKey().export({ type: "spki", format: "der" })).digest("hex").slice(0, 16);
const isDerivedKey = () => { loadKey(); return derived; };
const reset = () => { cached = undefined; derived = false; };

function generateKeyBase64() {
  const { privateKey } = crypto.generateKeyPairSync("ed25519");
  return privateKey.export({ type: "pkcs8", format: "der" }).toString("base64");
}

// Signs the exact bytes that will be sent
function sign(bytes) {
  return crypto.sign(null, Buffer.from(bytes), loadKey()).toString("base64");
}
function verify(bytes, signatureB64, pubPem = publicKeyPem()) {
  try {
    return crypto.verify(null, Buffer.from(bytes), crypto.createPublicKey(pubPem), Buffer.from(signatureB64, "base64"));
  } catch {
    return false;
  }
}

module.exports = { sign, verify, publicKeyPem, keyId, isDerivedKey, generateKeyBase64, reset };
