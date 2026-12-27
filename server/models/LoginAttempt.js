const mongoose = require("mongoose");

// One row per lockout key (email+IP pair, IP, password-change user). MongoDB removes a row by itself
// once expireAt passes, so lockouts survive a restart and are shared by every server instance.
const loginAttemptSchema = new mongoose.Schema({
  key: { type: String, required: true, unique: true },
  count: { type: Number, default: 0 },
  first: { type: Date, required: true },
  expireAt: { type: Date, required: true },
});
loginAttemptSchema.index({ expireAt: 1 }, { expireAfterSeconds: 0 });

module.exports = mongoose.model("LoginAttempt", loginAttemptSchema);
