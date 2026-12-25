const mongoose = require("mongoose");

const activitySchema = new mongoose.Schema(
  {
    projectId: { type: mongoose.Schema.Types.ObjectId, ref: "Project", required: true },
    userName: { type: String, required: true },
    role: { type: String, default: "" },
    action: { type: String, required: true },
    detail: { type: String, default: "", maxlength: 300 },
  },
  { timestamps: { createdAt: true, updatedAt: false } }
);

activitySchema.index({ projectId: 1, createdAt: -1 });

module.exports = mongoose.model("Activity", activitySchema);
