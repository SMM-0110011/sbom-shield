const crypto = require("crypto");
const mongoose = require("mongoose");

const memberSchema = new mongoose.Schema(
  {
    userId: { type: mongoose.Schema.Types.ObjectId, ref: "User", required: true },
    name: { type: String, required: true },
    email: { type: String, required: true },
    role: { type: String, enum: ["developer", "security_lead"], default: "developer" },
  },
  { _id: false }
);

const projectSchema = new mongoose.Schema(
  {
    name: { type: String, required: [true, "Project name is required"], trim: true, minlength: 2, maxlength: 80 },
    description: { type: String, default: "", maxlength: 400 },
    ownerId: { type: mongoose.Schema.Types.ObjectId, ref: "User", required: true, index: true },
    members: { type: [memberSchema], default: [] },
    allowedLicenses: {
      type: [String],
      default: ["MIT", "Apache-2.0", "ISC", "BSD-2-Clause", "BSD-3-Clause"],
    },
    // The CI key is stored only as a SHA-256 hash; the plain key is shown once when it is created.
    ciApiKeyHash: { type: String, index: true, sparse: true },
    ciApiKeyPrefix: { type: String, default: "" },
    // Pre-2.6 plain-text key. Read only for migration, then removed.
    ciApiKey: { type: String, select: false },
    autoMonitor: { type: Boolean, default: false },
    lastMonitoredAt: { type: Date },
    webhookUrl: { type: String, default: "" },
    // CI gate policy
    gateSeverity: { type: String, enum: ["critical", "high", "medium", "low", "none"], default: "critical" },
    gateFailOnKev: { type: Boolean, default: true },
    gateFailOnLicense: { type: Boolean, default: true },
    gateIgnoreAccepted: { type: Boolean, default: true },
  },
  { timestamps: true }
);

// One owner cannot have two projects with the same name
projectSchema.index({ ownerId: 1, name: 1 }, { unique: true });
projectSchema.index({ "members.userId": 1 });

function hashCiKey(key) {
  return crypto.createHash("sha256").update(String(key)).digest("hex");
}

// Creates a new key, stores its hash on the document and returns the plain key (show it once)
projectSchema.methods.issueCiKey = function issueCiKey() {
  const key = "sbom_" + crypto.randomBytes(24).toString("hex");
  this.ciApiKeyHash = hashCiKey(key);
  this.ciApiKeyPrefix = key.slice(0, 10);
  this.ciApiKey = undefined;
  return key;
};

projectSchema.statics.hashCiKey = hashCiKey;

module.exports = mongoose.model("Project", projectSchema);
