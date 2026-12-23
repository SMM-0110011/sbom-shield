# SBOMShield Enterprise — Release 2.5.0

Automated Software Bill of Materials (SBOM), Vulnerability Intelligence (**OSV.dev**, **CISA KEV**, **EPSS**), and SPDX License Risk Governance built with the **MERN stack**.

## What's New in Release 2.5.0
- **Security Hardening**:
  - Removed `server/.env` from the repository/archive (only `.env.example` is tracked).
  - Locked public signup (`POST /api/auth/register`) to always assign the `developer` role.
  - Restricted CORS to explicit frontend origins via `CORS_ORIGIN`.
  - Added HTTP security headers (`securityHeaders.js`) and per-IP API rate limiting (`rateLimiter.js`).
  - Hidden `ciApiKey` from non-owner/non-lead collaborators.
- **Checklist-Complete Architecture**:
  - Separated backend into `routes/`, `controllers/`, `models/`, and `middleware/`.
  - Added central error-handling middleware (`errorHandler.js`) + `asyncHandler` + server-side validation (`validate.js`).
  - Full REST CRUD (`GET`, `POST`, `PUT`/`PATCH`, `DELETE`) for projects, members, scans, and findings.
  - Database indexes + query filtering, sorting, and pagination on projects, scans, and findings.
  - Added realistic demo seed script (`server/scripts/seed.js`).
  - Refactored React client with `AuthContext`, History-API `Router` with `ProtectedRoute`, and reusable components (`Navbar`, `AuthPage`, `FindingsTable`, `FindingDrawer`, `SettingsPanel`, `LoadingState`).
  - Added Postman collection at `docs/SBOMShield_v2.5.0.postman_collection.json`.

## Quick Start (Bun or Node)

### 1. Backend
```bash
cd server
cp .env.example .env
# Edit .env and set a strong JWT_SECRET and verify MONGO_URI + CORS_ORIGIN
bun install       # or: npm install
bun run seed      # optional: loads realistic demo data
bun run test      # runs 20/20 unit tests
bun --watch index.js
```

### 2. Frontend
```bash
cd client
bun install       # or: npm install
bun run dev       # http://localhost:5173
```

## Demo Accounts (after running `bun run seed`)
- **Owner / Security Lead:** `ananya.rao@fintech-demo.local` / `ShieldLead@2026`
- **Developer:** `karthik.nair@fintech-demo.local` / `ShieldDev@2026`
