#!/usr/bin/env node
// Checks this computer for everything SBOMShield needs and says how to fix what is missing.
// Exit code 1 when a required check fails. Works on Windows, macOS and Linux.
const fs = require("fs");
const net = require("net");
const path = require("path");
const https = require("https");
const { spawnSync } = require("child_process");

const root = path.join(__dirname, "..");
const results = [];
const isWin = process.platform === "win32";
const add = (level, name, detail, fix = "") => results.push({ level, name, detail, fix });

function run(cmd, args) {
  const r = spawnSync(cmd, args, { encoding: "utf8", shell: isWin, timeout: 15000 });
  return r.error || r.status !== 0 ? null : (r.stdout || "").trim();
}
function loadEnv(file) {
  const out = {};
  if (!fs.existsSync(file)) return out;
  for (const line of fs.readFileSync(file, "utf8").split(/\r?\n/)) {
    const m = line.match(/^\s*([A-Z0-9_]+)\s*=\s*(.*)\s*$/);
    if (m) out[m[1]] = m[2].replace(/^["']|["']$/g, "");
  }
  return out;
}
const tcp = (host, port, ms = 2500) =>
  new Promise((ok) => {
    const s = net.connect({ host, port });
    const done = (v) => { s.destroy(); ok(v); };
    s.setTimeout(ms, () => done(false));
    s.on("connect", () => done(true));
    s.on("error", () => done(false));
  });
const head = (url, ms = 6000) =>
  new Promise((ok) => {
    const req = https.request(url, { method: "GET", timeout: ms }, (res) => { res.resume(); ok(res.statusCode); });
    req.on("timeout", () => { req.destroy(); ok(0); });
    req.on("error", () => ok(0));
    req.end();
  });

(async () => {
  console.log(`SBOMShield doctor on ${process.platform} (${process.arch})\n`);

  const major = Number(process.versions.node.split(".")[0]);
  major >= 20
    ? add("ok", "Node.js", `v${process.versions.node}`)
    : add("fail", "Node.js", `v${process.versions.node} is too old`, "Install Node 20 or newer (22 recommended) from nodejs.org.");

  const npmV = run("npm", ["--version"]);
  npmV ? add("ok", "npm", npmV) : add("fail", "npm", "not found", "Reinstall Node.js; npm ships with it.");

  for (const dir of ["server", "client"]) {
    fs.existsSync(path.join(root, dir, "node_modules"))
      ? add("ok", `${dir} packages`, "installed")
      : add("fail", `${dir} packages`, "node_modules missing", "Run: npm run install:all");
  }

  const envFile = path.join(root, "server", ".env");
  const env = { ...loadEnv(envFile) };
  if (!fs.existsSync(envFile)) {
    add("fail", "server/.env", "missing", "Run: npm run setup");
  } else {
    const secret = env.JWT_SECRET || "";
    if (secret.length < 32 || /change-?me|secret|example/i.test(secret)) add("fail", "JWT_SECRET", "missing, short or a placeholder", "Run: npm run setup -- --force (it writes a random one).");
    else add("ok", "JWT_SECRET", `${secret.length} characters`);
    if (env.SMTP_URL) add("ok", "Email (SMTP_URL)", "set");
    else add("warn", "Email (SMTP_URL)", "not set: links are printed in the server terminal", "Set SMTP_URL for real email, required in production.");
    if (env.REQUIRE_EMAIL_VERIFICATION === "true" && !env.SMTP_URL) add("fail", "Email verification", "required but no SMTP_URL, nobody could log in", "Set SMTP_URL or set REQUIRE_EMAIL_VERIFICATION=false.");
  }

  // MongoDB
  const uri = process.env.MONGO_TEST_URI || env.MONGO_URI || "mongodb://127.0.0.1:27017/sbomshield";
  let host = "127.0.0.1", port = 27017;
  try { const u = new URL(uri.replace(/^mongodb\+srv:/, "mongodb:")); host = u.hostname || host; port = Number(u.port) || 27017; } catch { /* keep defaults */ }
  (await tcp(host, port))
    ? add("ok", "MongoDB", `reachable at ${host}:${port}`)
    : add("fail", "MongoDB", `nothing is listening at ${host}:${port}`,
        isWin ? "Start the 'MongoDB' service (services.msc) or run: docker run -d -p 27017:27017 mongo:7"
        : process.platform === "darwin" ? "Run: brew services start mongodb-community   (or: docker run -d -p 27017:27017 mongo:7)"
        : "Run: sudo systemctl start mongod   (or: docker run -d -p 27017:27017 mongo:7)");

  // Docker
  const dv = run("docker", ["--version"]);
  if (!dv) add("warn", "Docker", "not installed (only needed for docker compose)", "Install Docker Desktop, then re-run.");
  else run("docker", ["info"]) ? add("ok", "Docker", `${dv}; daemon running`) : add("warn", "Docker", `${dv}, but the daemon is not running`, "Start Docker Desktop (Windows/macOS) or: sudo systemctl start docker");

  // Ports
  for (const [p, label] of [[5000, "API"], [5173, "Vite dev server"]]) {
    (await tcp("127.0.0.1", p, 800))
      ? add("warn", `Port ${p}`, `already in use (${label} may be running, or another app owns it)`, isWin ? `netstat -ano | findstr :${p}` : `lsof -i :${p}`)
      : add("ok", `Port ${p}`, "free");
  }

  // Live APIs
  const apis = [["OSV", "https://api.osv.dev/v1/vulns/GHSA-jf85-cpcp-j695"], ["CISA KEV", "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"], ["EPSS", "https://api.first.org/data/v1/epss?cve=CVE-2021-44228"], ["GitHub", "https://api.github.com/rate_limit"]];
  for (const [name, url] of apis) {
    const code = await head(url);
    code >= 200 && code < 400 ? add("ok", `${name} API`, `HTTP ${code}`) : add("warn", `${name} API`, code ? `HTTP ${code}` : "unreachable", "Check internet, proxy or firewall. Scans still run but findings or intel may be incomplete.");
  }

  const icon = { ok: "PASS", warn: "WARN", fail: "FAIL" };
  for (const r of results) {
    console.log(`${icon[r.level]}  ${r.name.padEnd(20)} ${r.detail}`);
    if (r.fix && r.level !== "ok") console.log(`        fix: ${r.fix}`);
  }
  const fails = results.filter((r) => r.level === "fail").length;
  console.log(`\n${results.filter((r) => r.level === "ok").length} passed, ${results.filter((r) => r.level === "warn").length} warnings, ${fails} failed`);
  process.exit(fails ? 1 : 0);
})();
