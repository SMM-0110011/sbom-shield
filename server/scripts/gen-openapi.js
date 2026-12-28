// Builds docs/openapi.json from the real Express routers, so the API description cannot drift from the code.
// Run: npm run openapi      (a test fails if the checked-in file is out of date)
const fs = require("fs");
const path = require("path");
const authRoutes = require("../routes/authRoutes");
const scanRoutes = require("../routes/scanRoutes");
const { VERSION } = require("../app");

const SUMMARIES = {
  "GET /api/health": "Health check (503 when the database is down)",
  "GET /api/ready": "Readiness probe",
  "POST /api/auth/register": "Create an account (role is always developer)",
  "POST /api/auth/login": "Sign in; sets the session and CSRF cookies",
  "POST /api/auth/logout": "Sign out this browser",
  "POST /api/auth/password": "Change password and end all other sessions",
  "POST /api/auth/logout-all": "Sign out everywhere",
  "GET /api/auth/me": "Current user (requires a session)",
  "GET /api/auth/session": "Current user, or {user:null} when signed out",
  "POST /api/ci/scan": "CI/CD quality gate (x-api-key); 200 passed, 422 failed",
  "GET /api/projects": "List projects (search, sort, page)",
  "POST /api/projects": "Create a project (returns the CI key once)",
  "GET /api/projects/{projectId}": "Get one project",
  "PUT /api/projects/{projectId}": "Update project settings (owner or security_lead)",
  "PATCH /api/projects/{projectId}": "Update project settings (owner or security_lead)",
  "DELETE /api/projects/{projectId}": "Delete a project and everything in it (owner)",
  "POST /api/projects/{projectId}/members": "Invite or change a member (same answer for any email)",
  "DELETE /api/projects/{projectId}/members/{memberId}": "Remove a member",
  "POST /api/projects/{projectId}/rotate-key": "Rotate the CI API key",
  "GET /api/projects/{projectId}/activity": "Project history (filter by person and type)",
  "GET /api/projects/{projectId}/trend": "Critical/High/KEV trend over recent scans",
  "GET /api/packages": "All packages across your projects (filtered, sorted and paged in MongoDB)",
  "GET /api/packages/export": "All packages as CSV",
  "GET /api/projects/{projectId}/scans": "Scan history of a project",
  "POST /api/scans/{projectId}": "Upload a dependency file and scan it",
  "POST /api/scans/{projectId}/github": "Scan the manifests of a public GitHub repository",
  "GET /api/scans/compare": "Compare any two scans (?base=&target=)",
  "GET /api/scans/{scanId}": "Scan with paged findings",
  "PATCH /api/scans/{scanId}/findings": "Bulk triage up to 200 findings",
  "DELETE /api/scans/{scanId}": "Delete a scan (owner or security_lead)",
  "GET /api/scans/{scanId}/export": "Export a scan: csv, cyclonedx, spdx or vex (add sign=true for an Ed25519 signature header)",
  "POST /api/auth/refresh": "Rotate the refresh token and get a new access token",
  "POST /api/auth/forgot-password": "Email a password reset link (same reply for any address)",
  "POST /api/auth/reset-password": "Set a new password with a single-use reset token",
  "POST /api/auth/verify-email": "Confirm an email address with the emailed token",
  "POST /api/auth/resend-verification": "Send a new verification email",
  "POST /api/auth/2fa/verify": "Finish a two-factor login with a code or recovery code",
  "POST /api/auth/2fa/setup": "Start two-factor setup and get the secret",
  "POST /api/auth/2fa/enable": "Confirm a code, turn on two-factor, get recovery codes",
  "POST /api/auth/2fa/disable": "Turn off two-factor (password and code required)",
  "POST /api/auth/2fa/recovery-codes": "Replace the recovery codes",
  "GET /api/history": "Activity history across projects, with project, person and type filters",
  "GET /api/scans/signing-key": "Public key for checking exported signatures",
  "GET /metrics": "Prometheus metrics (token required in production)",
  "PATCH /api/findings/{findingId}": "Change status or note of a finding",
  "POST /api/findings/{findingId}/create-pr": "Open a fix pull request on GitHub",
};
const PUBLIC = new Set(["GET /metrics", "POST /api/auth/refresh", "POST /api/auth/forgot-password", "POST /api/auth/reset-password", "POST /api/auth/verify-email", "POST /api/auth/resend-verification", "POST /api/auth/2fa/verify", "GET /api/health", "GET /api/ready", "POST /api/auth/register", "POST /api/auth/login", "POST /api/auth/logout", "GET /api/auth/session", "POST /api/ci/scan"]);

function routesOf(router, prefix) {
  const found = [];
  for (const layer of router.stack) {
    if (!layer.route) continue;
    for (const method of Object.keys(layer.route.methods)) {
      found.push({ method: method.toUpperCase(), path: (prefix + layer.route.path).replace(/:(\w+)/g, "{$1}") });
    }
  }
  return found;
}

function listRoutes() {
  return [
    { method: "GET", path: "/api/health" },
    { method: "GET", path: "/api/ready" },
    { method: "GET", path: "/metrics" },
    ...routesOf(authRoutes, "/api/auth"),
    ...routesOf(scanRoutes, "/api"),
  ];
}

function buildSpec() {
  const paths = {};
  for (const { method, path: p } of listRoutes()) {
    const key = `${method} ${p}`;
    const params = [...p.matchAll(/\{(\w+)\}/g)].map((m) => ({ name: m[1], in: "path", required: true, schema: { type: "string", pattern: "^[a-f0-9]{24}$" } }));
    const op = {
      summary: SUMMARIES[key] || key,
      ...(params.length ? { parameters: params } : {}),
      security: PUBLIC.has(key) ? [] : [{ cookieAuth: [] }, { bearerAuth: [] }],
      responses: {
        200: { description: "Success" },
        400: { description: "Validation failed" },
        ...(PUBLIC.has(key) ? {} : { 401: { description: "Not signed in" }, 404: { description: "Not found (also used for other teams' data)" } }),
        429: { description: "Rate limited" },
      },
    };
    (paths[p] ||= {})[method.toLowerCase()] = op;
  }
  return {
    openapi: "3.0.3",
    info: { title: "SBOMShield Enterprise API", version: VERSION, description: "Generated from the Express routers by server/scripts/gen-openapi.js." },
    servers: [{ url: "http://localhost:5000" }],
    components: {
      securitySchemes: {
        cookieAuth: { type: "apiKey", in: "cookie", name: "sbom_session", description: "Browser session. Writes also need the x-csrf-token header (double-submit cookie)." },
        bearerAuth: { type: "http", scheme: "bearer", description: "For scripts: log in with x-return-token: true to receive a token." },
      },
    },
    paths,
  };
}

if (require.main === module) {
  const out = path.join(__dirname, "..", "..", "docs", "openapi.json");
  fs.writeFileSync(out, JSON.stringify(buildSpec(), null, 2) + "\n");
  console.log(`Wrote ${out}`);
}

module.exports = { buildSpec, listRoutes, SUMMARIES };
