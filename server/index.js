require("dotenv").config();
const express = require("express");
const cors = require("cors");
const connectDB = require("./config/db");
const securityHeaders = require("./middleware/securityHeaders");
const createRateLimiter = require("./middleware/rateLimiter");
const { createCorsOriginValidator, parseAllowedOrigins } = require("./middleware/validate");
const { notFoundHandler, errorHandler } = require("./middleware/errorHandler");
const authRoutes = require("./routes/authRoutes");
const scanRoutes = require("./routes/scanRoutes");
const { startMonitorJob } = require("./utils/monitorJob");

if (!process.env.JWT_SECRET) {
  console.error("JWT_SECRET is required. Copy server/.env.example to server/.env and set a strong secret.");
  process.exit(1);
}

const app = express();
const allowedOrigins = parseAllowedOrigins(process.env.CORS_ORIGIN);

app.use(securityHeaders);
app.use(
  cors({
    origin: createCorsOriginValidator(process.env.CORS_ORIGIN),
    credentials: true,
    methods: ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allowedHeaders: ["Content-Type", "Authorization", "x-api-key"],
  })
);
app.use(express.json({ limit: "2mb" }));
app.use("/api", createRateLimiter({ max: 180, windowMs: 60 * 1000 }));

app.get("/api/health", (_req, res) =>
  res.json({ ok: true, version: "2.5.0", corsOrigins: allowedOrigins })
);
app.use("/api/auth", authRoutes);
app.use("/api", scanRoutes);

app.use(notFoundHandler);
app.use(errorHandler);

const PORT = process.env.PORT || 5000;
connectDB()
  .then(() => {
    startMonitorJob();
    app.listen(PORT, () => {
      console.log(`SBOMShield Enterprise API v2.5.0 running on port ${PORT}`);
      console.log(`Allowed CORS origins: ${allowedOrigins.join(", ")}`);
    });
  })
  .catch((err) => {
    console.error("Failed to connect to MongoDB:", err.message);
    process.exit(1);
  });
