// One-off helper for databases created before 2.6.0: converts plain-text CI keys into hashes.
// (The API also does this automatically the first time an old key is used, so running it is optional.)
require("dotenv").config();
const mongoose = require("mongoose");
const connectDB = require("../config/db");
const Project = require("../models/Project");
const { hashCiKey } = require("../utils/apiKey");

(async () => {
  await connectDB();
  const legacy = await Project.collection.find({ ciApiKey: { $exists: true } }).toArray();
  for (const doc of legacy) {
    await Project.collection.updateOne(
      { _id: doc._id },
      { $set: { ciKeyHash: hashCiKey(doc.ciApiKey), ciKeyPrefix: String(doc.ciApiKey).slice(0, 11) }, $unset: { ciApiKey: "" } }
    );
  }
  console.log(`Converted ${legacy.length} project key(s). Existing keys keep working.`);
  await mongoose.disconnect();
})().catch((err) => {
  console.error("Migration failed:", err.message);
  process.exit(1);
});
