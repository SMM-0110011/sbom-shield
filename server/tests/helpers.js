process.env.JWT_SECRET = process.env.JWT_SECRET || "test-secret-test-secret-test-secret-123456";
process.env.OSV_RETRY_DELAY_MS = "0";

// Session storage is replaced by harmless stand-ins in every test process (tests that care override these)
const RefreshToken = require("../models/RefreshToken");
RefreshToken.create = async (d) => d;
RefreshToken.deleteMany = async () => ({});
RefreshToken.findOne = async () => null;
const AuthToken = require("../models/AuthToken");
AuthToken.create = async (d) => d;
AuthToken.deleteMany = async () => ({});
AuthToken.findOneAndUpdate = async () => null;

function makeRes() {
  const headers = {};
  return {
    statusCode: 200,
    headers,
    body: null,
    headersSent: false,
    setHeader(k, v) { headers[k] = v; },
    set(k, v) { headers[k] = v; },
    status(code) { this.statusCode = code; return this; },
    json(payload) { this.body = payload; this.headersSent = true; return this; },
    send(payload) { this.body = payload; this.headersSent = true; return this; },
  };
}

// Stand-in for a Mongoose query: every builder method returns itself, and awaiting it gives `result`
function chain(result) {
  const c = {
    sort: () => c, skip: () => c, limit: () => c, select: () => c, populate: () => c, lean: () => c,
    then: (resolve, reject) => Promise.resolve(result).then(resolve, reject),
  };
  return c;
}

const ID = (n) => String(n).padStart(24, "0");

function fakeProject(over = {}) {
  return {
    _id: ID(100),
    name: "Demo",
    ownerId: ID(1),
    members: [{ userId: ID(2), name: "Dev", email: "dev@x.io", role: "developer" }],
    allowedLicenses: ["MIT"],
    webhookUrl: "https://hooks.slack.com/services/T/B/secret",
    ciApiKeyPrefix: "sbom_abcdef",
    ciApiKeyHash: "hash",
    gateSeverity: "critical",
    gateIgnoreAccepted: true,
    toObject() { const { toObject, ...rest } = this; return JSON.parse(JSON.stringify(rest)); },
    ...over,
  };
}

const OWNER = { id: ID(1), name: "Owner", email: "o@x.io", role: "developer" };
const DEV = { id: ID(2), name: "Dev", email: "dev@x.io", role: "developer" };
const OUTSIDER = { id: ID(9), name: "Eve", email: "eve@x.io", role: "developer" };

module.exports = { makeRes, chain, ID, fakeProject, OWNER, DEV, OUTSIDER };
