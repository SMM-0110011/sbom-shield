# SBOMShield User Manual (version 2.9.0)

SBOMShield checks your project's dependencies for known vulnerabilities and license problems, shows what to fix first, and tracks the fixes.

## Part A. Install and run

### A1. Software you need
| Software | Version | Check with |
|---|---|---|
| Node.js (includes npm) | 20.19 or newer | `node -v` |
| MongoDB | 6 or newer, **or** Docker, **or** a free MongoDB Atlas cluster | `mongod --version` / `docker -v` |
| Git (optional) | any | `git --version` |

### A2. Fastest way: Docker
1. Copy `.env.example` to `.env` and set `MONGO_PASSWORD` and `JWT_SECRET` (make one with `openssl rand -hex 32`).
2. Run `docker compose up --build`.
3. Open `http://localhost:8080` and create an account.

### A3. Without Docker (three terminals)
**Terminal 1, database.** Use a local MongoDB service, or `docker run -d --name sbom-mongo -p 127.0.0.1:27017:27017 mongo:7`.
Atlas: put your connection string in `MONGO_URI` and add your IP address under *Network Access* in Atlas.

**Terminal 2, API.**
```bash
cd server
cp .env.example .env     # Windows: copy .env.example .env
# edit .env: set JWT_SECRET to a long random value, check MONGO_URI
npm install
npm run seed             # optional demo data
npm start
```
Open `http://localhost:5000/api/health`. You should see `"ok":true` and `"db":"up"`.

**Terminal 3, web app.**
```bash
cd client
npm install
npm run dev
```
Open `http://localhost:5173`.

MongoDB Compass: connect to `mongodb://127.0.0.1:27017`, open the `sbomshield` database.

## Part B. Using the app

### B1. Account and roles
Select **Create account**. Passwords need 8 or more characters with at least one letter and one number. Everyone starts as a **developer**.

| Role | Can do |
|---|---|
| Security Lead (project owner, or invited as one) | Everything a developer can, plus accept risk on Critical/High findings, change settings, rotate the CI key, invite people, delete scans |
| Developer | Run scans, update findings, read the project history |

You stay signed in for 8 hours. **Logout** ends the session. **Dark/Light** switches the theme.

### B2. Projects
Type a name and select **+ Project**. When a project is created, its **CI key** is shown once under **Policy & Team**. Copy it then; it cannot be shown again (rotate it to get a new one).

### B3. Scan
**Upload Manifest** accepts: `package-lock.json`, `yarn.lock`, `bun.lock`, `poetry.lock`, `Pipfile.lock`, `requirements.txt`, `go.mod`, `pom.xml`, or CycloneDX JSON. Other file types (for example .exe, .png, .zip) are refused with a clear message. `package.json` alone is not enough. To try it, upload `sample-vulnerable-package-lock.json`.

**Scan GitHub** takes a public repository address (up to 10 supported files are scanned).

If the vulnerability service (OSV.dev) cannot be reached, the scan stops with an error instead of reporting "no problems". If only the CISA KEV or EPSS feeds are down, the scan completes and shows a yellow warning.

### B4. Read the results
The bar under the toolbar shows the **CI gate** result (pass/fail for your policy) and what is **new or resolved** since the previous scan of the same file. Cards show totals; the chart shows severity.

| Term | Meaning |
|---|---|
| CISA KEV | Attackers are known to use this vulnerability. Fix first. |
| EPSS | Estimated chance of exploitation in the next 30 days |
| Direct / transitive | A package you chose, or one pulled in by another |
| License risk | Whether the license fits your project's allowed list |

Use the search box and the severity and status filters. Results load 25 at a time; use **Previous/Next**.

### B5. Fix and track
Select a row. Read the summary, copy the fix commands, set the status (Open, In Progress, Patched, Accepted Risk), add a note, and **Save Triage**. Accepting risk on a Critical or High finding needs a Security Lead and a written reason. Your triage carries over to the next scan of the same file.

**Open PR** (direct npm dependencies only): enter the repository address and a GitHub token with `repo` scope. The token is used once and never stored.

### B5a. Several findings at once
Tick the boxes at the start of the rows (or the box in the header for the whole page), choose a status and an optional note, then **Apply**. Rows you may not change (for example Critical/High accepted-risk as a developer, or accepted risk without a written reason) are skipped, and the message says how many.

### B5b. Compare scans and watch the trend
- **Risk over time** shows Critical and High counts across the last scans of the selected file.
- **Compare two scans** lists packages added, removed and upgraded, and vulnerabilities that are new or resolved, between any two scans you can open.
- **Security score** (A to F, 0 to 100) starts at 100 and subtracts 18 per Critical, 8 per High, 3 per Medium, 1 per Low, 12 per known-exploited (KEV) item and 6 per high-risk license. It is a quick signal, not a replacement for reading the findings.

### B5c. All packages
**Packages** in the top bar lists every package from the latest scan of each file across all your projects, including clean ones. Use the chips (CISA KEV, Critical, High, License risks, Fix available), the filters and the search box. Select a row to see its CVEs and where it appears. **Export CSV** saves the current view.

### B5d. History
**History** shows who did what in the selected project, newest first, for example "Priya Sharma (Developer) marked a finding as patched" or "Arjun Rao (Security lead) uploaded and scanned a file". Filter by person or by type (scans, findings, project, settings, team, security, automatic). Pipeline scans appear as "CI pipeline" and scheduled re-scans as "Scheduled monitor". Every member of the project can read it.

### B5e. Account
**Account** lets you change your password (your other sessions are signed out) and **Sign out everywhere**.

### B6. Policy & Team
- **Allowed licenses**: comma-separated names such as `MIT, Apache-2.0`.
- **CI gate**: choose the lowest severity that fails a pipeline (or none), whether known-exploited (KEV) findings fail it, whether high-risk licenses fail it, and whether Accepted Risk / Patched findings are ignored.
- **Webhook**: Slack or Discord `https` incoming-webhook URL for alerts on new critical or known-exploited findings.
- **Monitoring**: re-checks the project every 6 hours while the server runs.
- **Team**: invite people who already have an account. The answer is the same whether or not the email is registered (so the form cannot be used to find out who has an account); a registered person simply appears in the team list.

### B7. CI/CD
```bash
curl --fail-with-body -H "x-api-key: $SBOM_KEY" -F "lockfile=@package-lock.json" https://your-server/api/ci/scan
```
`200` means the gate passed, `422` means it failed (the JSON has `"gate":"failed"`, a `reason`, a list of `reasons` and the `policy` used). See `docs/CI_GATE_EXAMPLE.md`. Keep the key in your CI secrets.

### B8. Export
**CSV** (spreadsheets), **CycloneDX** and **SPDX** (SBOM formats, including packages with no findings).

## Part C. Troubleshooting
| You see | What to do |
|---|---|
| `JWT_SECRET is required` when the server starts | Set it in `server/.env`. In production it must be 32+ characters and not a placeholder. |
| Health returns 503 or the server cannot connect to the database | MongoDB is not running, or `MONGO_URI` is wrong. For Atlas, allow your IP address. |
| Browser shows "Cannot reach the server" | Start the API (terminal 2). The web app calls `/api` and Vite forwards it to port 5000. |
| Page goes back to login | Session expired (8 h) or cookies are blocked. Log in again. |
| `npm install` errors about engine | Upgrade Node.js to 20.19 or newer. |
| Port already in use | Change `PORT` in `server/.env` and `API_URL` when starting the client, or stop the other program. |
| "Too many failed attempts" | 5 wrong passwords for one email blocks login for 15 minutes. |
| Scan fails with 502 | OSV.dev was unreachable. Try again later. |
| No supported file found | Upload a lockfile, not `package.json`. |
| GitHub request limit reached | Wait up to an hour, upload the file, or set `GITHUB_TOKEN` in `server/.env`. |
| Only a security_lead can accept risk | Ask a Security Lead on the project. |
| "This session was ended" | You signed out everywhere or changed your password elsewhere. Log in again. |
| Lost the CI key | Rotate it in Policy & Team and update your pipeline. |
