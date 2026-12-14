const mongoose = require("mongoose");

const scanSchema = new mongoose.Schema(
  {
    projectId: { type: mongoose.Schema.Types.ObjectId, ref: "Project", required: true },
    scannedBy: { type: mongoose.Schema.Types.ObjectId, ref: "User" },
    sourceType: {
      type: String,
      enum: ["upload", "github", "ci", "cyclonedx", "monitor"],
      default: "upload",
    },
    ecosystem: { type: String, default: "npm" },
    fileName: { type: String, default: "package-lock.json" },
    scannedAt: { type: Date, default: Date.now },
    totalPackages: { type: Number, default: 0 },
    directCount: { type: Number, default: 0 },
    transitiveCount: { type: Number, default: 0 },
    kevCount: { type: Number, default: 0 },
    severityCounts: {
      critical: { type: Number, default: 0 },
      high: { type: Number, default: 0 },
      medium: { type: Number, default: 0 },
      low: { type: Number, default: 0 },
    },
    licenseRiskCount: { type: Number, default: 0 },
    rawSnapshot: { type: String, default: "" },
  },
  { timestamps: true }
);

module.exports = mongoose.model("Scan", scanSchema);
