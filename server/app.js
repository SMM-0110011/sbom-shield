// Builds the Express app without starting it, so tests can mount it and index.js stays tiny.
const express = require("express");
const cors = require("cors");
const mongoose = require("mongoose");
const securityHeaders = require("./middleware/securityHeaders");
const createRateLimiter = require("./middleware/rateLimiter");
const { createCorsOriginValidator } = require("./middleware/validate");
const { notFoundHandler, errorHandler } = require("./middleware/errorHandler");
const authRoutes = require("./routes/authRoutes");
const scanRoutes = require("./routes/scanRoutes");
const requestLog = require("./middleware/requestLog");
const { httpMetrics, metricsHandler } = require("./utils/metrics");

const VERSION = require("./package.json").version;

function createApp({ config, corsOrigin = process.env.CORS_ORIGIN } = {}) {
  const app = express();
  app.disable("x-powered-by");
  // Behind nginx or a load balancer, set TRUST_PROXY=1 so rate limits see the real client address
  if (config?.trustProxy) app.set("trust proxy", /^\d+$/.test(config.trustProxy) ? Number(config.trustProxy) : config.trustProxy);

  app.use(requestLog);
  app.use(httpMetrics);
  // Prometheus scrape endpoint (needs METRICS_TOKEN in production)
  app.get("/metrics", metricsHandler);
  app.use(securityHeaders);
  app.use(
    cors({
      origin: createCorsOriginValidator(corsOrigin),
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
  // Readiness probe for orchestrators: only says whether to send traffic here
  app.get("/api/ready", (_req, res) => {
    const ready = mongoose.connection.readyState === 1;
    res.status(ready ? 200 : 503).json({ ready });
  });
  app.use("/api/auth", authRoutes);
  app.use("/api", scanRoutes);

  app.use(notFoundHandler);
  app.use(errorHandler);
  return app;
}

module.exports = { createApp, VERSION };
