const mongoose = require("mongoose");

// Refresh-token rotation: every refresh gives a NEW token and marks the old one used.
// If an already-used token shows up again, someone copied it, so the whole family is revoked.
const refreshTokenSchema = new mongoose.Schema({
  userId: { type: mongoose.Schema.Types.ObjectId, ref: "User", required: true, index: true },
  familyId: { type: String, required: true, index: true },
  tokenHash: { type: String, required: true, unique: true },
  tv: { type: Number, default: 0 },
  usedAt: { type: Date, default: null },
  expiresAt: { type: Date, required: true },
  familyExpiresAt: { type: Date, required: true },
  userAgent: { type: String, default: "", maxlength: 200 },
}, { timestamps: true });
refreshTokenSchema.index({ expiresAt: 1 }, { expireAfterSeconds: 0 });

module.exports = mongoose.model("RefreshToken", refreshTokenSchema);
