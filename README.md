# SBOMShield Enterprise — Multi-Ecosystem CVE, Threat-Intel & CI/CD Platform (MERN)

See the [User Manual](USER_MANUAL.md) for how to use the app.

## License
SBOMShield is free software: you can redistribute it and/or modify it under the terms of the **GNU General Public License v3.0** as published by the Free Software Foundation. See the [LICENSE](./LICENSE) file for the full text.

## Privacy
SBOMShield does not collect or track user data. See [PRIVACY_POLICY.md](./PRIVACY_POLICY.md) for details on local data handling, vulnerability lookup APIs, and third-party dependencies.

## Features Included
1. **Multi-Ecosystem Scanning:** Supports `package-lock.json` (`npm` v1/v2/v3 with direct-to-transitive lineage), `bun.lock`, `requirements.txt` (`PyPI`), `pom.xml` (`Maven`), `go.mod` (`Go`), and `CycloneDX 1.5` JSON.
2. **CISA KEV & EPSS Exploit Prioritization:** Enriches CVEs with CISA Known Exploited Vulnerabilities flags and FIRST EPSS exploit-probability scores. Severity comes from the advisory’s label or, failing that, its CVSS 3 score; advisories with neither are marked unrated and shown as medium.
3. **Continuous Monitoring & Webhook Alerts:** `node-cron` background job re-checks `autoMonitor` projects every 6 hours and sends Slack/Discord webhook alerts when a re-scan has Critical or KEV findings. Only Slack and Discord `https` webhook URLs can be saved.
4. **Team Workspaces & Multi-User RBAC:** Invite registered teammates by email (`POST /api/projects/:projectId/members`) with per-workspace `developer` or `security_lead` roles. The project owner or a `security_lead` can change project settings. Security Leads can also invite members, rotate the CI key and view an activity log. Only `security_lead` users can mark Critical/High CVEs as `accepted_risk`.
5. **Automated GitHub Fix PRs:** One-click GitHub Pull Request creation (`POST /api/findings/:findingId/create-pr`) for direct npm dependency upgrades (updates `package.json`, not the lockfile), plus copyable `npm install` fix commands with breaking-major warnings.
6. **CI/CD Quality-Gate & Exports:** `POST /api/ci/scan` (`x-api-key` auth) returns HTTP `422` when Critical CVEs, KEV vulnerabilities or High-risk licenses are detected. If OSV cannot be queried, the request fails with an error instead of passing. Scans can be exported as CSV or CycloneDX 1.5 JSON.

---

## Set `JWT_SECRET` (required)
The server uses this secret to sign login tokens and will not start without it. Generate one:

```bash
node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"
```

Put the output in an env file as `JWT_SECRET=<generated value>`:
- **Running with npm or Bun:** `server/.env` (create it with `cp .env.example .env`, then replace the placeholder).
- **Running with Docker Compose:** `.env` in the repository root, next to `docker-compose.yml`.

Never commit either file. Changing the secret signs everyone out.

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
Set `JWT_SECRET` in the root `.env` first (see above).
```bash
docker compose up --build
```

---

## Testing & Troubleshooting
- **Quick Demo Test:** Register as a `security_lead` at `http://localhost:5173`, create a project, and click **Upload Manifest** with `sample-vulnerable-package-lock.json` to see real CVEs, EPSS scores and a `GPL-3.0` license-risk flag. `sample-requirements.txt` demonstrates Python scanning. KEV badges appear only for vulnerabilities in CISA's list.
- **GitHub URL Scanning:** Searches all folders of a public repository (default branch) for `package-lock.json`, `bun.lock`, `requirements.txt`, `go.mod` and `pom.xml`, skipping `node_modules` and `vendor`, and creates one scan per file (up to 10). A repository with only `package.json` needs a lockfile: run `npm install --package-lock-only` and commit or upload it.
- **MongoDB `ECONNREFUSED 127.0.0.1:27017`:** Ensure MongoDB is started before running `bun --watch index.js`, or configure `MONGO_URI` in `server/.env`.
