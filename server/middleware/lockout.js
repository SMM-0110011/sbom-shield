// Failed-login lockout with a swappable store: memory (default, used by tests) or MongoDB (set at startup).
const createFailureLimiter = require("./failureLimiter");

function memoryStore({ max, windowMs }) {
  const l = createFailureLimiter({ max, windowMs });
  return {
    async blockedFor(key) { return l.blockedFor(key); },
    async fail(key) { l.fail(key); },
    async reset(key) { l.reset(key); },
  };
}

// Atomic upsert, so two server instances counting at once cannot lose a failure
function mongoStore({ max, windowMs, model }) {
  return {
    async blockedFor(key) {
      const e = await model.findOne({ key }).lean();
      if (!e || e.expireAt <= new Date()) return 0;
      return e.count >= max ? e.expireAt.getTime() - Date.now() : 0;
    },
    async fail(key) {
      const now = new Date();
      // an expired row (TTL runs about once a minute) is replaced instead of extended
      await model.deleteOne({ key, expireAt: { $lte: now } });
      await model.updateOne(
        { key },
        { $inc: { count: 1 }, $setOnInsert: { first: now, expireAt: new Date(now.getTime() + windowMs) } },
        { upsert: true }
      );
    },
    async reset(key) { await model.deleteOne({ key }); },
  };
}

function createLockout(options) {
  let store = memoryStore(options);
  return {
    blockedFor: (k) => store.blockedFor(k),
    fail: (k) => store.fail(k),
    reset: (k) => store.reset(k),
    useMongo(model) { store = mongoStore({ ...options, model }); },
    useMemory() { store = memoryStore(options); },
  };
}

module.exports = { createLockout, memoryStore, mongoStore };
