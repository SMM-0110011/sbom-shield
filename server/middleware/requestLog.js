const crypto = require("crypto");

// Gives every request an id (returned in X-Request-Id, so a user can quote it) and writes one log line per request.
// Only the method, path and timing are logged: never query strings, bodies, cookies or keys.
function requestLog(req, res, next) {
  const id = crypto.randomUUID();
  const started = process.hrtime.bigint();
  req.id = id;
  res.setHeader("X-Request-Id", id);
  if (process.env.LOG_REQUESTS !== "off") {
    res.on("finish", () => {
      const ms = Number(process.hrtime.bigint() - started) / 1e6;
      console.log(JSON.stringify({ t: new Date().toISOString(), id, method: req.method, path: req.path, status: res.statusCode, ms: Math.round(ms) }));
    });
  }
  next();
}

module.exports = requestLog;
