# SBOMShield Enterprise 2.9.0

Software Bill of Materials (SBOM) and vulnerability governance on the MERN stack. Upload a dependency file (or point at a GitHub repo) and get vulnerabilities from **OSV.dev**, **CISA KEV** and **EPSS** flags, license risk against your policy, triage with roles, a CI pass/fail gate, a project history of who did what, scan comparison and trends, an all-packages view with a security score, and CycloneDX / SPDX / CSV exports.

## Requirements
- Node.js 20.19 or newer
- MongoDB 6+ (local, Docker or Atlas)

## Run locally (3 terminals)
```bash
# 1. MongoDB: use your local service, or:
docker run -d --name sbom-mongo -p 127.0.0.1:27017:27017 mongo:7

# 2. API
cd server
cp .env.example .env          # set JWT_SECRET (openssl rand -hex 32); the server refuses to start with a short or placeholder secret
npm install
npm run seed                  # optional demo data
npm start                     # http://localhost:5000/api/health

# 3. Web app
cd client
npm install
npm run dev                   # http://localhost:5173  (/api is proxied to port 5000)
```
Demo accounts (after `npm run seed`): `ananya.rao@fintech-demo.local` / `ShieldLead@2026` (security lead), `karthik.nair@fintech-demo.local` / `ShieldDev@2026` (developer). The seed prints a CI key once.

## Run with Docker
```bash
cp .env.example .env     # set MONGO_PASSWORD and JWT_SECRET
docker compose up --build
# open http://localhost:8080
```
Only the web port is published. MongoDB stays on the private network.

## Tests and checks
```bash
cd server && npm test            # 143 tests (no database needed)
cd server && MONGO_TEST_URI=mongodb://127.0.0.1:27017/sbomshield_test npm run test:integration   # real MongoDB, wipes that database
cd server && npm run openapi     # regenerates docs/openapi.json (a test fails if it is stale)
cd client && npm run lint && npm run build
npm audit                        # in each folder
```
The unit tests use stand-ins for the database models, and the packages query is run through the `mingo` query engine, so they need no MongoDB. `npm run test:integration` runs the same checks against a real MongoDB (GitHub Actions starts one automatically).

## CI gate example
```bash
curl -s -X POST http://localhost:5000/api/ci/scan \
  -H "x-api-key: $SBOMSHIELD_KEY" -F "lockfile=@package-lock.json"
# HTTP 200 = gate passed, 422 = gate failed (the JSON has "gate", "reason" and "policy")
```

## Layout
`server/` routes, controllers, models, middleware, utils (parsers, OSV client, exporters), tests, seed. `client/` React 18, Vite 7, React Router 7, Recharts 3. `docs/openapi.json` is generated from the routes. `docs/` Postman collection. Build checks also run on GitHub (`.github/workflows/ci.yml`); `docs/CI_GATE_EXAMPLE.md` shows how to wire the gate into a pipeline. See `USER_MANUAL.md` for the step-by-step guide and `CHANGELOG.md` for what changed.
