# Changelog

## 2.6.3 (2026-12-20)
Release 2.6.1 (the file you uploaded) was checked against 2.6.2 (the build delivered earlier): the two zips are byte-for-byte identical, so nothing needed merging. 2.6.3 builds on that single code base.

### New features
- **Changes since the previous scan:** compares a scan with the earlier scan of the same file and lists new and fixed findings (`GET /api/scans/:id/compare/:otherId`).
- **Risk over time:** line chart of Critical and High counts across the last 12 scans of a file.
- **Bulk triage:** tick several findings and set their status at once (`PATCH /api/scans/:id/findings`, 1 to 200 ids). Only a security lead can accept risk on Critical/High; those rows are skipped and reported.
- **Configurable CI gate:** each project chooses whether Critical, High, KEV or high-risk licenses block a build (Policy & Team). The CI answer now lists the exact reasons and the policy used.
- **Sign out everywhere** (`POST /api/auth/logout-all`) on the Account page.
- **Operations:** `X-Request-Id` on every response with one JSON access-log line per request (method, path, status, time; never query strings, bodies, cookies or keys); `/api/ready` readiness probe; the Docker stack waits for a healthy API.
- **GitHub Actions workflow** (`.github/workflows/ci.yml`) runs the server tests and client build; `docs/CI_GATE_EXAMPLE.md` shows how to wire the gate into a pipeline.
- **Error boundary:** a rendering bug shows a message instead of a blank page.

### Fixes
- The “Project settings updated” message disappeared immediately after saving (the form reset also cleared it). Messages now clear only when another project is chosen.
- Version labels corrected in the header and login page.

### Quality
- Server tests: 47 passing (38 before). New tests cover the gate policy (including junk input), the CI endpoint under each policy, scan comparison and its access rules, bulk update rules and validation, sign-out-everywhere, request ids, readiness and the access log.

## 2.6.0 (2026-12-19)
### Security fixes
- **Login token no longer in `localStorage`.** The session is an HttpOnly, SameSite=Strict cookie (Secure in production). Page scripts cannot read it, so an XSS bug can no longer steal it. Cookie requests that change data must send `X-Requested-With: SBOMShield` (CSRF defence). API tools may still use `Authorization: Bearer`.
- **CI API key stored as a SHA-256 hash.** The full key is shown once (on create/rotate). Old plain-text keys are upgraded automatically on first use (`npm run migrate:ci-keys` does it in bulk).
- **Parse / upload errors are 4xx, not 500:** unreadable file 400, no dependencies 422, wrong extension 400, over 10 MB 413, OSV outage 502.
- **Scan lists no longer send the raw file** (`rawSnapshot` is excluded from queries; the monitor loads it explicitly).
- **Monitor no longer re-alerts** on findings it already announced; it alerts only for new Critical/KEV findings.
- **Docker:** MongoDB is no longer published to the host, runs with authentication, and the API runs as a non-root user.
- **Findings sorted by the database before paging** (`severityRank`), so page order is correct.
- JWT pinned to HS256, 8-hour expiry (was 7 days), and the account is re-checked on every request (deleted users / role changes / password changes take effect at once via `tokenVersion`).
- Start-up refuses a missing, short (<32) or placeholder `JWT_SECRET`.
- Password rule: 8+ characters with a letter and a number; bcrypt cost 12; login does the same work for unknown emails (no timing leak).
- Outsiders get 404 (not 403) for scans/findings; filters are whitelisted; GitHub URLs strictly validated; all external calls have time limits; webhooks never follow redirects; every GitHub auto-PR step is checked.
- API sends a restrictive CSP and `Cache-Control: no-store`; `X-Powered-By` removed; `/api/health` no longer lists CORS origins.

### Checklist upgrades
- Real **React Router** (`BrowserRouter`, `ProtectedRoute`, nested layout) replacing the hand-written router.
- `App.jsx` split into pages and components; `ProjectContext` added next to `AuthContext`.
- Findings table uses server-side filtering, sorting and pagination.
- `populate` used for scan history (`scannedBy`); unique index on project name per owner; schema `minlength/maxlength`.
- Server tests: 38 passing (was 20), including HTTP-level tests of cookies, CSRF, token tampering and the CI key.

### Practical upgrades
- Change password (signs out other sessions) and logout endpoints; `/api/auth/session`.
- Production-style Docker stack (nginx serving the built React app and proxying `/api`).
- CI key shown once with a copy button; lazy-loaded chart (smaller first load); accessible labels and focus outlines.

## 2.5.0 (2026-12-19)
See the 2.5.0 release notes: controllers/routes/models split, central error handler, CRUD, seed script, Postman collection.
