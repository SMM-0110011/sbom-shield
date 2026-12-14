# SBOMShield Enterprise — Multi-Ecosystem CVE, Threat-Intel & CI/CD Platform (MERN)

## Features Included
1. **Multi-Ecosystem Scanning:** Supports `package-lock.json` (`npm` v1/v2/v3 with direct-to-transitive lineage), `requirements.txt` (`PyPI`), `pom.xml` (`Maven`), `go.mod` (`Go`), and `CycloneDX 1.5` JSON.
2. **CISA KEV & EPSS Exploit Prioritization:** Enriches CVEs with CISA Known Exploited Vulnerabilities flags and FIRST EPSS exploit-probability scores.
3. **Continuous Monitoring & Webhook Alerts:** `node-cron` background job re-checks `autoMonitor` projects every 6 hours and sends Slack/Discord webhook alerts on new Critical or KEV findings.
4. **Team Workspaces & Multi-User RBAC:** Invite registered teammates by email (`POST /api/projects/:projectId/members`) with per-workspace `developer` or `security_lead` roles. Only `security_lead` users can mark Critical/High CVEs as `accepted_risk`.
5. **Automated GitHub Fix PRs:** One-click GitHub Pull Request creation (`POST /api/findings/:findingId/create-pr`) for npm dependency upgrades, plus copyable `npm install` fix commands with breaking-major warnings.
6. **CI/CD Quality-Gate & Exports:** `POST /api/ci/scan` (`x-api-key` auth) returns HTTP `422` when Critical CVEs or High-risk licenses are detected; exports scans as CSV or CycloneDX 1.5 JSON.

---

## Prerequisites
- **Node.js 18+** or **Bun 1.x**
- **MongoDB** running locally on `127.0.0.1:27017` (or a MongoDB Atlas URI)

### Start MongoDB
- **Linux:** `sudo systemctl start mongod`
- **macOS (Homebrew):** `brew services start mongodb-community`
- **Windows (Admin terminal):** `net start MongoDB`
- **Docker:** `docker run -d --name sbom-mongo -p 27017:27017 mongo:7`
- **MongoDB Atlas:** Set `MONGO_URI` in `server/.env` to your `mongodb+srv://...` connection string.

---

## Quick Start with Bun (Recommended)

### 1. Backend (`server/`)
```bash
cd server
cp .env.example .env
bun install
bun run test
bun --watch index.js
```

### 2. Frontend (`client/`)
```bash
cd client
bun install
bun run dev
```
Open `http://localhost:5173`.

---

## Quick Start with npm

### 1. Backend (`server/`)
```bash
cd server
cp .env.example .env
npm install
npm test
npm run dev
```

### 2. Frontend (`client/`)
```bash
cd client
npm install
npm run dev
```

---

## Quick Start with Docker Compose
```bash
docker compose up --build
```

---

## Testing & Troubleshooting
- **Quick Demo Test:** Register as a `security_lead` at `http://localhost:5173`, create a project, and click **Upload Manifest** with the included `sample-vulnerable-package-lock.json` or `sample-requirements.txt` to inspect real CVEs, CISA KEV badges, EPSS scores, and `GPL-3.0` license-risk flags.
- **GitHub URL Scanning:** Works on public repositories that have `package-lock.json`, `requirements.txt`, `go.mod`, or `pom.xml` at the root of `main` or `master`. If your repo keeps manifests in a subfolder (e.g., `client/` or `server/`) or only has `package.json`, run `npm install --package-lock-only` locally and upload the generated lockfile.
- **MongoDB `ECONNREFUSED 127.0.0.1:27017`:** Ensure MongoDB is started before running `bun --watch index.js`, or configure `MONGO_URI` in `server/.env`.
