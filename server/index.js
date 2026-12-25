require("dotenv").config();
const express = require("express");
const cors = require("cors");
const mongoose = require("mongoose");
const connectDB = require("./config/db");
const { loadConfig } = require("./config/env");
const securityHeaders = require("./middleware/securityHeaders");
const createRateLimiter = require("./middleware/rateLimiter");
const { createCorsOriginValidator, parseAllowedOrigins } = require("./middleware/validate");
const { notFoundHandler, errorHandler } = require("./middleware/errorHandler");
const authRoutes = require("./routes/authRoutes");
const scanRoutes = require("./routes/scanRoutes");
const { startMonitorJob } = require("./utils/monitorJob");

const VERSION = require("./package.json").version;

let config;
try {
  config = loadConfig();
} catch (err) {
  console.error(err.message);
  process.exit(1);
}
config.warnings.forEach((w) => console.warn(`[warning] ${w}`));

const app = express();
app.disable("x-powered-by");
// Behind nginx or a load balancer, set TRUST_PROXY=1 so rate limits see the real client address
if (config.trustProxy) app.set("trust proxy", /^\d+$/.test(config.trustProxy) ? Number(config.trustProxy) : config.trustProxy);

const allowedOrigins = parseAllowedOrigins(process.env.CORS_ORIGIN);

app.use(securityHeaders);
app.use(
  cors({
    origin: createCorsOriginValidator(process.env.CORS_ORIGIN),
    credentials: true,
    methods: ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allowedHeaders: ["Content-Type", "Authorization", "x-api-key", "x-csrf-token", "x-return-token"],
  })
);
app.use(express.json({ limit: "1mb" }));
app.use("/api", createRateLimiter({ max: 240, windowMs: 60 * 1000 }));

// Used by Docker's healthcheck: 200 only when the database is connected
app.get("/api/health", (_req, res) => {
  const dbUp = mongoose.connection.readyState === 1;
  res.status(dbUp ? 200 : 503).json({ ok: dbUp, version: VERSION, db: dbUp ? "up" : "down" });
});
app.use("/api/auth", authRoutes);
app.use("/api", scanRoutes);

app.use(notFoundHandler);
app.use(errorHandler);

const PORT = process.env.PORT || 5000;
connectDB()
  .then(() => {
    startMonitorJob();
    app.listen(PORT, () => {
      console.log(`SBOMShield Enterprise API v${VERSION} running on port ${PORT}`);
      console.log(`Allowed CORS origins: ${allowedOrigins.join(", ")}`);
    });
  })
  .catch((err) => {
    console.error("Failed to connect to MongoDB:", err.message);
    process.exit(1);
  });
