const mongoose = require("mongoose");

const inventoryItem = new mongoose.Schema(
  {
    name: String,
    version: String,
    ecosystem: String,
    dependencyType: String,
    parentPackage: String,
    license: String,
    licenseRisk: String,
  },
  { _id: false }
);

const scanSchema = new mongoose.Schema(
  {
    projectId: { type: mongoose.Schema.Types.ObjectId, ref: "Project", required: true, index: true },
    scannedBy: { type: mongoose.Schema.Types.ObjectId, ref: "User" },
    sourceType: {
      type: String,
      enum: ["upload", "github", "ci", "cyclonedx", "monitor"],
      default: "upload",
    },
    ecosystem: { type: String, default: "npm" },
    format: { type: String, default: "" },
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
    noRiskCount: { type: Number, default: null },
    licenseRiskCount: { type: Number, default: 0 },
    warnings: { type: [String], default: [] },
    signature: { type: String, default: "" },
    diff: {
      previousScanId: { type: mongoose.Schema.Types.ObjectId, ref: "Scan" },
      newCount: { type: Number },
      resolvedCount: { type: Number },
      unchangedCount: { type: Number },
      newAlerts: {
        type: [{ _id: false, packageName: String, cveId: String, severity: String, isKev: Boolean }],
        default: undefined,
      },
    },
    gate: {
      passed: { type: Boolean },
      reasons: { type: [String], default: undefined },
    },
    // Heavy fields are hidden unless asked for with .select("+rawSnapshot +inventory")
    rawSnapshot: { type: String, default: "", select: false },
    inventory: { type: [inventoryItem], default: undefined, select: false },
  },
  { timestamps: true }
);

scanSchema.index({ projectId: 1, scannedAt: -1 });
scanSchema.index({ projectId: 1, fileName: 1, scannedAt: -1 });

module.exports = mongoose.model("Scan", scanSchema);
