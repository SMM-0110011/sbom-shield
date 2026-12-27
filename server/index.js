require("dotenv").config();
const connectDB = require("./config/db");
const { loadConfig } = require("./config/env");
const { parseAllowedOrigins } = require("./middleware/validate");
const { createApp, VERSION } = require("./app");
const { startMonitorJob } = require("./utils/monitorJob");
const { useMongoLockouts } = require("./controllers/authController");
const LoginAttempt = require("./models/LoginAttempt");

let config;
try {
  config = loadConfig();
} catch (err) {
  console.error(err.message);
  process.exit(1);
}
config.warnings.forEach((w) => console.warn(`[warning] ${w}`));

const app = createApp({ config });
const PORT = process.env.PORT || 5000;

connectDB()
  .then(async () => {
    // Failed-login lockouts now live in MongoDB (shared by every instance, kept across restarts)
    useMongoLockouts(LoginAttempt);
    await LoginAttempt.init();
    startMonitorJob();
    app.listen(PORT, () => {
      console.log(`SBOMShield Enterprise API v${VERSION} running on port ${PORT}`);
      console.log(`Allowed CORS origins: ${parseAllowedOrigins(process.env.CORS_ORIGIN).join(", ")}`);
    });
  })
  .catch((err) => {
    console.error("Failed to connect to MongoDB:", err.message);
    process.exit(1);
  });
