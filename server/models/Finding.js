const mongoose = require("mongoose");

const findingSchema = new mongoose.Schema(
  {
    scanId: { type: mongoose.Schema.Types.ObjectId, ref: "Scan", required: true, index: true },
    projectId: { type: mongoose.Schema.Types.ObjectId, ref: "Project", required: true, index: true },
    ecosystem: { type: String, default: "npm" },
    packageName: { type: String, required: true, index: true },
    installedVersion: { type: String, required: true },
    dependencyType: { type: String, enum: ["direct", "transitive"], default: "transitive" },
    parentPackage: { type: String, default: "" },
    license: { type: String, default: "UNKNOWN" },
    licenseRisk: { type: String, enum: ["low", "medium", "high"], default: "low" },
    cveId: { type: String, default: null },
    severity: {
      type: String,
      enum: ["critical", "high", "medium", "low", "none"],
      default: "none",
      index: true,
    },
    // 0 = critical ... 4 = none; lets MongoDB sort by severity (strings would sort alphabetically)
    severityRank: { type: Number, default: 4 },
    isKev: { type: Boolean, default: false, index: true },
    epssScore: { type: Number, default: 0 },
    advisorySummary: { type: String, default: "" },
    fixedVersion: { type: String, default: "" },
    status: {
      type: String,
      enum: ["open", "in_progress", "patched", "accepted_risk"],
      default: "open",
      index: true,
    },
    remediationNote: { type: String, default: "" },
    prUrl: { type: String, default: "" },
    updatedByName: { type: String, default: "" },
    updatedByRole: { type: String, default: "" },
  },
  { timestamps: true }
);

findingSchema.index({ scanId: 1, isKev: -1, severityRank: 1, epssScore: -1, packageName: 1 });

findingSchema.statics.rankOf = (severity) => {
  const i = ["critical", "high", "medium", "low", "none"].indexOf(severity);
  return i === -1 ? 4 : i;
};

module.exports = mongoose.model("Finding", findingSchema);
