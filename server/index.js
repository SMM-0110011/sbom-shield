require("dotenv").config();
const { checkEnv } = require("./config/env");
const connectDB = require("./config/db");
const { parseAllowedOrigins } = require("./middleware/validate");
const { startMonitorJob } = require("./utils/monitorJob");

const envProblem = checkEnv();
if (envProblem) {
  console.error(envProblem);
  process.exit(1);
}

const createApp = require("./app");
const app = createApp();
const allowedOrigins = parseAllowedOrigins(process.env.CORS_ORIGIN);

const PORT = process.env.PORT || 5000;
connectDB()
  .then(() => {
    startMonitorJob();
    app.listen(PORT, () => {
      console.log(`SBOMShield Enterprise API v2.6.2 running on port ${PORT}`);
      console.log(`Allowed CORS origins: ${allowedOrigins.join(", ")}`);
    });
  })
  .catch((err) => {
    console.error("Failed to connect to MongoDB:", err.message);
    process.exit(1);
  });
