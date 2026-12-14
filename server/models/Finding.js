const mongoose = require("mongoose");

const findingSchema = new mongoose.Schema(
  {
    scanId: { type: mongoose.Schema.Types.ObjectId, ref: "Scan", required: true },
    projectId: { type: mongoose.Schema.Types.ObjectId, ref: "Project", required: true },
    ecosystem: { type: String, default: "npm" },
    packageName: { type: String, required: true },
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
    },
    isKev: { type: Boolean, default: false },
    epssScore: { type: Number, default: 0 },
    advisorySummary: { type: String, default: "" },
    fixedVersion: { type: String, default: "" },
    status: {
      type: String,
      enum: ["open", "in_progress", "patched", "accepted_risk"],
      default: "open",
    },
    remediationNote: { type: String, default: "" },
    prUrl: { type: String, default: "" },
    updatedByName: { type: String, default: "" },
    updatedByRole: { type: String, default: "" },
  },
  { timestamps: true }
);

module.exports = mongoose.model("Finding", findingSchema);
