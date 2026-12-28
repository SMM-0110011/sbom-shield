const { createLockout } = require("./lockout");

// Shared by the login, 2FA, password-change and reset flows.
// Both start in memory; index.js switches them to MongoDB so lockouts survive restarts and span instances.
const pairLimiter = createLockout({ max: 5, windowMs: 15 * 60 * 1000 });
const ipLimiter = createLockout({ max: 30, windowMs: 15 * 60 * 1000 });
const useMongoLockouts = (model) => { pairLimiter.useMongo(model); ipLimiter.useMongo(model); };

module.exports = { pairLimiter, ipLimiter, useMongoLockouts };
