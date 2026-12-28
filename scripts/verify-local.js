#!/usr/bin/env node
// One command that runs every check we could not run for you: unit tests, real-MongoDB integration tests,
// the lint and build, and the Postman collection against a live server.  Usage: npm run verify:local
const { spawnSync, spawn } = require("child_process");
const path = require("path");
const net = require("net");
const isWin = process.platform === "win32";
const root = path.join(__dirname, "..");
const steps = [];

function run(name, cmd, args, opts = {}) {
  console.log(`\n=== ${name} ===`);
  const r = spawnSync(cmd, args, { stdio: "inherit", shell: isWin, cwd: root, ...opts });
  steps.push({ name, ok: r.status === 0 });
  return r.status === 0;
}
const waitFor = (port, ms) => new Promise((ok) => {
  const t0 = Date.now();
  (function poll() {
    const s = net.connect({ host: "127.0.0.1", port });
    s.on("connect", () => { s.destroy(); ok(true); });
    s.on("error", () => { s.destroy(); Date.now() - t0 > ms ? ok(false) : setTimeout(poll, 400); });
  })();
});

(async () => {
  run("Server unit tests", "npm", ["--prefix", "server", "test"]);
  run("Client lint", "npm", ["--prefix", "client", "run", "lint"]);
  run("Client build", "npm", ["--prefix", "client", "run", "build"]);

  const uri = process.env.MONGO_TEST_URI || "mongodb://127.0.0.1:27017/sbomshield_test";
  console.log(`\nUsing MongoDB at ${uri}`);
  run("Real MongoDB integration tests", "npm", ["--prefix", "server", "run", "test:integration"], { env: { ...process.env, MONGO_TEST_URI: uri } });

  // Postman collection against a real running server
  const env = { ...process.env, PORT: "5055", MONGO_URI: uri.replace(/\/[^/?]*(\?|$)/, "/sbomshield_postman$1"), NODE_ENV: "development", CORS_ORIGIN: "http://localhost:5173", JWT_SECRET: process.env.JWT_SECRET || "verify-local-" + "x".repeat(40), METRICS_TOKEN: "verify-metrics-token" };
  const srv = spawn("node", ["server/index.js"], { cwd: root, env, stdio: "ignore", shell: isWin });
  if (await waitFor(5055, 20000)) {
    run("Postman collection (newman)", "npx", ["--yes", "newman", "run", "docs/SBOMShield_v3.0.0.postman_collection.json", "--env-var", "baseUrl=http://localhost:5055", "--env-var", "metricsToken=verify-metrics-token", "--timeout-request", "30000"]);
  } else {
    console.log("Server did not start (is MongoDB running?).");
    steps.push({ name: "Postman collection (newman)", ok: false });
  }
  try { isWin ? spawnSync("taskkill", ["/pid", String(srv.pid), "/T", "/F"]) : srv.kill(); } catch { /* already stopped */ }

  console.log("\n=== Summary ===");
  for (const s of steps) console.log(`${s.ok ? "PASS" : "FAIL"}  ${s.name}`);
  process.exit(steps.every((s) => s.ok) ? 0 : 1);
})();
