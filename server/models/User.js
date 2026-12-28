const mongoose = require("mongoose");

const userSchema = new mongoose.Schema(
  {
    name: { type: String, required: [true, "Name is required"], trim: true, maxlength: 80 },
    email: {
      type: String,
      required: [true, "Email is required"],
      unique: true,
      lowercase: true,
      trim: true,
      match: [/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/, "Email address is not valid"],
    },
    passwordHash: { type: String, required: true },
    tokenVersion: { type: Number, default: 0 },
    emailVerified: { type: Boolean, default: false },
    // 2FA: the seed is stored encrypted, recovery codes only as hashes
    twoFactor: {
      enabled: { type: Boolean, default: false },
      secretEnc: { type: String, default: "", select: false },
      pendingSecretEnc: { type: String, default: "", select: false },
      recoveryHashes: { type: [String], default: [], select: false },
      lastStep: { type: Number, default: 0, select: false },
    },
    role: { type: String, enum: ["developer", "security_lead"], default: "developer" },
  },
  { timestamps: true }
);

module.exports = mongoose.model("User", userSchema);
