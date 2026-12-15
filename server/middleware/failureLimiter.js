// Blocks a key after too many failures inside a time window (in memory, per server process)
function createFailureLimiter({ max = 5, windowMs = 15 * 60 * 1000, now = Date.now } = {}) {
  const hits = new Map();
  const live = (key) => {
    const e = hits.get(key);
    if (e && now() - e.first > windowMs) hits.delete(key);
    return hits.get(key);
  };
  return {
    blockedFor(key) {
      const e = live(key);
      return e && e.count >= max ? e.first + windowMs - now() : 0;
    },
    fail(key) {
      if (hits.size > 10000) for (const k of hits.keys()) live(k);
      const e = live(key);
      if (e) e.count += 1;
      else hits.set(key, { count: 1, first: now() });
    },
    reset(key) {
      hits.delete(key);
    },
  };
}

module.exports = createFailureLimiter;
