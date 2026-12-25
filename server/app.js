const express = require("express");
const cors = require("cors");
const securityHeaders = require("./middleware/securityHeaders");
const createRateLimiter = require("./middleware/rateLimiter");
const { createCorsOriginValidator } = require("./middleware/validate");
const { notFoundHandler, errorHandler } = require("./middleware/errorHandler");
const authRoutes = require("./routes/authRoutes");
const scanRoutes = require("./routes/scanRoutes");

// Builds the Express app without connecting to MongoDB or opening a port, so tests can use it
function createApp() {
  const app = express();
  app.disable("x-powered-by");
  // Set TRUST_PROXY=1 when running behind nginx / a load balancer so rate limits see the real client address
  if (process.env.TRUST_PROXY) app.set("trust proxy", Number(process.env.TRUST_PROXY) || process.env.TRUST_PROXY);

  app.use(securityHeaders);
  app.use(
    cors({
      origin: createCorsOriginValidator(process.env.CORS_ORIGIN),
      credentials: true,
      methods: ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
      allowedHeaders: ["Content-Type", "Authorization", "x-api-key", "X-Requested-With"],
    })
  );
  app.use(express.json({ limit: "2mb" }));
  app.use("/api", createRateLimiter({ max: 180, windowMs: 60 * 1000 }));

  app.get("/api/health", (_req, res) =>
    res.json({ ok: true, version: "2.6.2" })
  );
  app.use("/api/auth", authRoutes);
  app.use("/api", scanRoutes);

  app.use(notFoundHandler);
  app.use(errorHandler);
  return app;
}

module.exports = createApp;
