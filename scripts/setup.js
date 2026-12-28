#!/usr/bin/env node
// Cross-platform first-time setup: creates .env files with fresh random secrets (no cp, no openssl).
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

const root = path.join(__dirname, "..");
const hex = (n) => crypto.randomBytes(n).toString("hex");
const force = process.argv.includes("--force");

function write(file, content) {
  if (fs.existsSync(file) && !force) {
    console.log(`kept     ${path.relative(root, file)} (already exists; use --force to replace)`);
    return;
  }
  fs.writeFileSync(file, content, { mode: 0o600 });
  console.log(`created  ${path.relative(root, file)}`);
}

const serverEnv = [
  "PORT=5000",
  "MONGO_URI=mongodb://127.0.0.1:27017/sbomshield",
  `JWT_SECRET=${hex(32)}`,
  "CORS_ORIGIN=http://localhost:5173",
  "APP_URL=http://localhost:5173",
  "COOKIE_SECURE=false",
  "# Leave SMTP_URL empty in development: verification and reset links are printed in this terminal.",
  "SMTP_URL=",
  "MAIL_FROM=SBOMShield <no-reply@localhost>",
  "REQUIRE_EMAIL_VERIFICATION=false",
  "ACCESS_MINUTES=15",
  "REFRESH_DAYS=7",
  "METRICS_TOKEN=",
  "",
].join("\n");
write(path.join(root, "server", ".env"), serverEnv);

const dockerEnv = ["MONGO_USER=sbom", `MONGO_PASSWORD=${hex(16)}`, `JWT_SECRET=${hex(32)}`, "PUBLIC_URL=http://localhost:8080", "COOKIE_SECURE=false", ""].join("\n");
write(path.join(root, ".env"), dockerEnv);

console.log("\nNext: npm run install:all, then npm run doctor");
