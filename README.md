# SBOMShield Enterprise — Release 2.6.3

Automated Software Bill of Materials (SBOM), Vulnerability Intelligence (**OSV.dev**, **CISA KEV**, **EPSS**), and SPDX License Risk Governance built with the **MERN stack**.

## What's New in Release 2.6.3
Scan comparison, risk-over-time chart, bulk triage, configurable CI gate, sign-out-everywhere, request ids and a readiness probe. See [CHANGELOG.md](CHANGELOG.md) and `docs/CI_GATE_EXAMPLE.md`.

## Release 2.6.0 highlights
See [CHANGELOG.md](CHANGELOG.md). Highlights: HttpOnly-cookie login (no token in `localStorage`), hashed CI keys, correct 4xx errors, private MongoDB in Docker, React Router, server-side paging, 47 tests.

## Quick Start (Node 20+)

### 1. Backend
```bash
cd server
cp .env.example .env
# set JWT_SECRET (32+ random characters):
node -e "console.log(require('crypto').randomBytes(48).toString('hex'))"
npm install
npm run seed      # optional: realistic demo data (prints a demo CI key once)
npm test          # 47 tests
npm start         # http://localhost:5000
```
MongoDB must be running locally (or put an Atlas URI in `MONGO_URI`).

### 2. Frontend
```bash
cd client
npm install
npm run dev       # http://localhost:5173 (proxies /api to the server)
```

### 3. Everything in Docker (optional)
Create `.env` beside `docker-compose.yml` with `JWT_SECRET`, `MONGO_ROOT_USER`, `MONGO_ROOT_PASSWORD` (letters and numbers only), then `docker compose up --build` and open http://localhost:8080. MongoDB is not reachable from outside the compose network.

## Upgrading from 2.5.0 / 2.4.0
- Regenerate `JWT_SECRET` if it is shorter than 32 characters. Everyone must log in again.
- Existing CI keys keep working and are converted to hashes on first use.
- Passwords created earlier still work; the new 8-character rule applies to new passwords.

## Demo Accounts (after `npm run seed`)
- **Owner / Security Lead:** `ananya.rao@fintech-demo.local` / `ShieldLead@2026`
- **Developer:** `karthik.nair@fintech-demo.local` / `ShieldDev@2026`

## API testing
Import `docs/SBOMShield_v2.6.3.postman_collection.json`. Log in, copy the returned `token` into the `token` variable.
