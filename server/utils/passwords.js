const bcrypt = require("bcryptjs");

// One cost for real hashes AND the dummy hash, so a login for an unknown email takes as long as a wrong password
const BCRYPT_COST = 11;

let dummyHash;
const getDummyHash = () => (dummyHash ||= bcrypt.hashSync("not-a-real-password-1", BCRYPT_COST));

const hashPassword = (plain) => bcrypt.hash(plain, BCRYPT_COST);

// user may be null: the dummy hash is compared instead, and the result is always false
async function verifyPassword(plain, user) {
  const ok = await bcrypt.compare(plain, user ? user.passwordHash : getDummyHash());
  return Boolean(user) && ok;
}

// Hashes made by older versions used a lower cost; they are upgraded the next time the person signs in
const needsRehash = (hash) => bcrypt.getRounds(hash) < BCRYPT_COST;

module.exports = { BCRYPT_COST, getDummyHash, hashPassword, verifyPassword, needsRehash };
