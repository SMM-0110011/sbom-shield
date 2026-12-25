# Changelog

## 2.6.2 (2026-12-19)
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
