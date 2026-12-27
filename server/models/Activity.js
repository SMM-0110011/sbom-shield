const mongoose = require("mongoose");

const activitySchema = new mongoose.Schema(
  {
    projectId: { type: mongoose.Schema.Types.ObjectId, ref: "Project", required: true },
    userId: { type: mongoose.Schema.Types.ObjectId, ref: "User" },
    userName: { type: String, required: true },
    // "developer", "security_lead", or "ci" / "system" for automatic actions
    role: { type: String, default: "" },
    // group used by the filter on the history page
    type: { type: String, enum: ["project", "scan", "finding", "team", "security", "settings", "automation"], default: "project" },
    action: { type: String, required: true },
    detail: { type: String, default: "", maxlength: 300 },
  },
  { timestamps: { createdAt: true, updatedAt: false } }
);

activitySchema.index({ projectId: 1, createdAt: -1 });
activitySchema.index({ projectId: 1, userName: 1, createdAt: -1 });

module.exports = mongoose.model("Activity", activitySchema);
