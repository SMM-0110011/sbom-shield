function createRateLimiter({
  max = 120,
  windowMs = 60 * 1000,
  message = "Too many requests. Please try again later.",
  keyFn = (req) => req.ip || req.socket?.remoteAddress || "unknown",
} = {}) {
  const hits = new Map();

  function cleanup(now) {
    for (const [key, entry] of hits.entries()) {
      if (now >= entry.resetAt) hits.delete(key);
    }
  }

  function middleware(req, res, next) {
    const now = Date.now();
    if (hits.size > 5000) cleanup(now);

    const key = keyFn(req);
    let entry = hits.get(key);
    if (!entry || now >= entry.resetAt) {
      entry = { count: 0, resetAt: now + windowMs };
      hits.set(key, entry);
    }
    entry.count += 1;

    res.setHeader("X-RateLimit-Limit", String(max));
    res.setHeader("X-RateLimit-Remaining", String(Math.max(0, max - entry.count)));

    if (entry.count > max) {
      const retryAfter = Math.ceil((entry.resetAt - now) / 1000);
      res.setHeader("Retry-After", String(Math.max(1, retryAfter)));
      return res.status(429).json({ error: message });
    }
    next();
  }

  middleware.resetAll = () => hits.clear();
  return middleware;
}

module.exports = createRateLimiter;
