function asyncHandler(fn) {
  return (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);
}

function notFoundHandler(req, res) {
  res.status(404).json({ error: `Route not found: ${req.method} ${req.originalUrl}` });
}

function friendlyDuplicate(err) {
  const fields = Object.keys(err.keyPattern || err.keyValue || {});
  if (fields.includes("email")) return "An account with that email already exists";
  if (fields.includes("name")) return "You already have a project with that name";
  return `A record with that ${fields[0] || "value"} already exists`;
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
    return res.status(409).json({ error: friendlyDuplicate(err) });
  }
  if (err && err.type === "entity.parse.failed") {
    return res.status(400).json({ error: "Malformed JSON payload" });
  }
  if (err && err.type === "entity.too.large") {
    return res.status(413).json({ error: "Request body is too large" });
  }
  if (err && err.name === "MulterError") {
    const tooBig = err.code === "LIMIT_FILE_SIZE";
    return res.status(tooBig ? 413 : 400).json({
      error: tooBig ? "File is too large (maximum 10 MB)" : "Upload failed: send one file in the 'lockfile' field",
    });
  }

  const status = err && Number.isInteger(err.status) && err.status >= 400 && err.status < 600 ? err.status : 500;
  const message =
    status >= 500 && process.env.NODE_ENV === "production" && !err?.expose
      ? "Internal server error"
      : err?.message || "Internal server error";

  if (status >= 500) {
    console.error("[ERROR]", err?.stack || err?.message || err);
  }
  res.status(status).json({ error: message });
}

module.exports = { asyncHandler, notFoundHandler, errorHandler };
