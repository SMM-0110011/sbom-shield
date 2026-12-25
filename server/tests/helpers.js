// Test helpers: run the real Express app on a random port, with the database models replaced by stubs
process.env.JWT_SECRET = "test-secret-test-secret-test-secret-123456";
process.env.CORS_ORIGIN = "http://localhost:5173";
process.env.LOG_REQUESTS = "off";

const jwt = require("jsonwebtoken");
const createApp = require("../app");

async function startServer() {
  const app = createApp();
  const server = await new Promise((resolve) => {
    const s = app.listen(0, () => resolve(s));
  });
  const base = `http://127.0.0.1:${server.address().port}`;
  return { base, close: () => new Promise((r) => server.close(r)) };
}

function tokenFor(id, extra = {}, secret = process.env.JWT_SECRET) {
  return jwt.sign({ id, tv: 0, ...extra }, secret, { algorithm: "HS256", expiresIn: "1h" });
}

const ID = "64b7f0c2a1b2c3d4e5f60001";
const ID2 = "64b7f0c2a1b2c3d4e5f60002";

// findById(...).select(...).lean() chain used by the auth middleware
function userLookup(user) {
  return () => ({ select: () => ({ lean: async () => user }) });
}

module.exports = { startServer, tokenFor, userLookup, ID, ID2 };
