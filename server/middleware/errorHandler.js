function asyncHandler(fn) {
  return (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);
}

function notFoundHandler(req, res) {
  res.status(404).json({ error: `Route not found: ${req.method} ${req.originalUrl}` });
}

function errorHandler(err, _req, res, _next) {
  if (res.headersSent) return;

  if (err && err.name === "ValidationError") {
    const messages = Object.values(err.errors || {}).map((e) => e.message);
    return res.status(400).json({ error: messages.join("; ") || "Validation failed" });
  }
  if (err && err.name === "CastError") {
    return res.status(400).json({ error: `Invalid identifier for ${err.path || "field"}` });
  }
  if (err && err.code === 11000) {
    const field = Object.keys(err.keyPattern || {})[0] || "field";
    if (err.keyPattern && err.keyPattern.ownerId && err.keyPattern.name) {
      return res.status(409).json({ error: "You already have a project with that name" });
    }
    return res.status(409).json({ error: `A record with that ${field} already exists` });
  }
  if (err && err.name === "MulterError") {
    const tooBig = err.code === "LIMIT_FILE_SIZE";
    return res.status(tooBig ? 413 : 400).json({ error: tooBig ? "File is too large (10 MB maximum)" : `Upload rejected: ${err.message}` });
  }
  if (err && err.type === "entity.too.large") {
    return res.status(413).json({ error: "Request body is too large" });
  }
  if (err && err.type === "entity.parse.failed") {
    return res.status(400).json({ error: "Malformed JSON payload" });
  }

  const status = err && Number.isInteger(err.status) ? err.status : 500;
  const message =
    status >= 500 && process.env.NODE_ENV === "production"
      ? "Internal server error"
      : err?.message || "Internal server error";

  if (status >= 500) {
    console.error("[ERROR]", err?.stack || err?.message || err);
  }
  res.status(status).json({ error: message });
}

module.exports = { asyncHandler, notFoundHandler, errorHandler };
