const mongoose = require("mongoose");
const { generateCiKey } = require("../utils/apiKey");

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
    // The CI key itself is never stored: only its hash and a short prefix for display
    ciKeyHash: { type: String, index: true },
    ciKeyPrefix: { type: String, default: "" },
    // Which findings block a CI build (see utils/gatePolicy.js)
    gatePolicy: {
      failOnCritical: { type: Boolean, default: true },
      failOnHigh: { type: Boolean, default: false },
      failOnKev: { type: Boolean, default: true },
      failOnLicense: { type: Boolean, default: true },
    },
    autoMonitor: { type: Boolean, default: false },
    webhookUrl: { type: String, default: "" },
    // CVE ids already announced by the background monitor, so the same finding is not re-sent every 6 hours
    alertedKeys: { type: [String], default: [], select: false },
  },
  { timestamps: true }
);

projectSchema.index({ "members.userId": 1 });
// One owner cannot have two projects with the same name (case-insensitive)
projectSchema.index({ ownerId: 1, name: 1 }, { unique: true, collation: { locale: "en", strength: 2 } });

// A new project gets a CI key; the plain value is available once, on doc.$locals.plainCiKey
projectSchema.pre("validate", function (next) {
  if (!this.ciKeyHash) {
    const key = generateCiKey();
    this.ciKeyHash = key.hash;
    this.ciKeyPrefix = key.prefix;
    this.$locals.plainCiKey = key.plain;
  }
  next();
});

projectSchema.methods.rotateCiKey = function () {
  const key = generateCiKey();
  this.ciKeyHash = key.hash;
  this.ciKeyPrefix = key.prefix;
  this.$locals.plainCiKey = key.plain;
  return key.plain;
};

module.exports = mongoose.model("Project", projectSchema);
