const mongoose = require("mongoose");

const SEVERITY_RANK = { critical: 4, high: 3, medium: 2, low: 1, none: 0 };

const findingSchema = new mongoose.Schema(
  {
    scanId: { type: mongoose.Schema.Types.ObjectId, ref: "Scan", required: true, index: true },
    projectId: { type: mongoose.Schema.Types.ObjectId, ref: "Project", required: true, index: true },
    ecosystem: { type: String, default: "npm" },
    packageName: { type: String, required: true },
    installedVersion: { type: String, required: true },
    dependencyType: { type: String, enum: ["direct", "transitive"], default: "transitive" },
    parentPackage: { type: String, default: "" },
    license: { type: String, default: "UNKNOWN" },
    licenseRisk: { type: String, enum: ["low", "medium", "high"], default: "low" },
    cveId: { type: String, default: null },
    severity: { type: String, enum: ["critical", "high", "medium", "low", "none"], default: "none" },
    // Numeric copy of severity so MongoDB can sort by it (critical = 4 ... none = 0)
    severityRank: { type: Number, default: 0 },
    isKev: { type: Boolean, default: false },
    epssScore: { type: Number, default: 0 },
    advisorySummary: { type: String, default: "" },
    fixedVersion: { type: String, default: "" },
    status: {
      type: String,
      enum: ["open", "in_progress", "patched", "accepted_risk"],
      default: "open",
    },
    remediationNote: { type: String, default: "", maxlength: 1000 },
    prUrl: { type: String, default: "" },
    updatedByName: { type: String, default: "" },
    updatedByRole: { type: String, default: "" },
  },
  { timestamps: true }
);

findingSchema.pre("validate", function setSeverityRank() {
  this.severityRank = SEVERITY_RANK[this.severity] ?? 0;
});

// Default findings list: known-exploited first, then severity, then exploit probability
findingSchema.index({ scanId: 1, isKev: -1, severityRank: -1, epssScore: -1 });
findingSchema.index({ scanId: 1, status: 1 });

module.exports = mongoose.model("Finding", findingSchema);
module.exports.SEVERITY_RANK = SEVERITY_RANK;
