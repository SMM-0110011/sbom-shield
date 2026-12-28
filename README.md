# SBOMShield Enterprise 3.0.0

Software Bill of Materials (SBOM) and vulnerability governance on the MERN stack. Upload a dependency file (or point at a GitHub repo) and get vulnerabilities from **OSV.dev**, **CISA KEV** and **EPSS** flags, license risk against your policy, triage with roles, a CI pass/fail gate, a project history of who did what, scan comparison and trends, an all-packages view with a security score, and CycloneDX / SPDX / VEX / CSV exports.

## Requirements
- Node.js 20.19 or newer (22 recommended) and npm
- MongoDB 6+ (local service, Docker or Atlas)
- Works on Windows 10/11, macOS and Linux. The same `npm run` commands are used everywhere; only shell-specific lines differ and both forms are shown.

## Quick start (any operating system)
```bash
npm run setup          # writes server/.env and .env with fresh random secrets (no cp, no openssl)
npm run install:all    # installs server and client packages
npm run doctor         # checks Node, MongoDB, Docker, ports and the live APIs, and tells you how to fix anything
```
Then in two terminals:
```bash
npm --prefix server run seed    # optional demo data
npm --prefix server start       # API on http://localhost:5000
npm --prefix client run dev     # web app on http://localhost:5173
```
MongoDB: use your local service, or run `docker run -d --name sbom-mongo -p 127.0.0.1:27017:27017 mongo:7`.

Environment variables for one command only:

| | bash (macOS/Linux) | PowerShell (Windows) |
|---|---|---|
| Different API port | `PORT=5001 npm --prefix server start` | `$env:PORT="5001"; npm --prefix server start` |
| Client to that port | `API_URL=http://localhost:5001 npm --prefix client run dev` | `$env:API_URL="http://localhost:5001"; npm --prefix client run dev` |
| Integration tests | `MONGO_TEST_URI=mongodb://127.0.0.1:27017/sbomshield_test npm --prefix server run test:integration` | `$env:MONGO_TEST_URI="mongodb://127.0.0.1:27017/sbomshield_test"; npm --prefix server run test:integration` |

macOS note: AirPlay Receiver uses port 5000 on recent macOS. Use `PORT=5001` as above, or switch AirPlay Receiver off.

Demo accounts (after `seed`): `ananya.rao@fintech-demo.local` / `ShieldLead@2026` (security lead), `karthik.nair@fintech-demo.local` / `ShieldDev@2026` (developer). The seed prints a CI key once.

Try the scanner with `samples/sample-80-packages-package-lock.json`: 80 packages, from clean ones to critical, 10 with no license, and 3 with copyleft licenses. How many show as vulnerable depends on live OSV data on the day you scan.

## Run with Docker
```bash
npm run setup            # creates the root .env (MONGO_PASSWORD, JWT_SECRET)
docker compose up --build
# open http://localhost:8080
```
Only the web port is published. MongoDB stays on the private network. Email (verification and reset) needs `SMTP_URL` in `.env`.

## New in 3.0.0 at a glance
- Password reset and email verification (emailed single-use links), two-factor login (TOTP and recovery codes), and refresh-token rotation with reuse detection.
- VEX export (CycloneDX 1.5) and Ed25519-signed exports (`?sign=true`), Prometheus `/metrics`.
- Full history across all projects with a project picker, who deleted what, and the packages removed. Deleted projects keep their history.
- CVE and EPSS explainer in the finding panel, a "No risk" bar in the chart, new logo and branding.
- `npm run doctor`, `npm run verify:local`, Windows/macOS/Linux CI matrix, a v3.0.0 Postman collection with tests, `docs/TROUBLESHOOTING.md`.

## Tests and checks
```bash
npm test                         # server unit tests (no database needed)
npm run build                    # client build
npm run verify:local             # everything incl. real-MongoDB tests and the Postman collection (needs MongoDB running)
npm --prefix server run openapi  # regenerates docs/openapi.json (a test fails if it is stale)
npm --prefix client run lint
```
The unit tests use stand-ins for the database models, and the packages query is run through the `mingo` query engine, so they need no MongoDB. `npm run verify:local` and GitHub Actions run the same checks against a real MongoDB.

### Postman
Import `docs/SBOMShield_v3.0.0.postman_collection.json` (variable `baseUrl` = `http://localhost:5000`, set `metricsToken` if `METRICS_TOKEN` is set). From a terminal, in the project root:
```bash
npx newman run docs/SBOMShield_v3.0.0.postman_collection.json --env-var baseUrl=http://localhost:5000 --env-var metricsToken=YOUR_TOKEN
```

## CI gate example
```bash
curl -s -X POST http://localhost:5000/api/ci/scan \
  -H "x-api-key: $SBOMSHIELD_KEY" -F "lockfile=@package-lock.json"
# HTTP 200 = gate passed, 422 = gate failed (the JSON has "gate", "reason" and "policy")
```

## Layout
`server/` routes, controllers, models, middleware, utils (parsers, OSV client, exporters), tests, seed. `client/` React 18, Vite 7, React Router 7, Recharts 3. `docs/openapi.json` is generated from the routes. `docs/` Postman collection and troubleshooting guide, `samples/` example dependency files, `scripts/` setup and doctor. Build checks also run on GitHub (`.github/workflows/ci.yml`); `docs/CI_GATE_EXAMPLE.md` shows how to wire the gate into a pipeline. See `USER_MANUAL.md` for the step-by-step guide and `CHANGELOG.md` for what changed.
