# Changelog

## 2.6.1 (2026-12-20)
Security hardening, checklist completion and practical upgrades on top of 2.5.0.

### Security
- Login now uses an **HttpOnly, SameSite=Strict cookie** instead of a token in `localStorage`; non-GET cookie requests need a matching CSRF header. Bearer tokens still work for scripts (`x-return-token: true` on login returns one).
- JWT pinned to HS256, carries only the user id; the user is reloaded from the database on every request. `JWT_SECRET` is required and, in production, must be 32+ characters and not a placeholder.
- **CI API keys are stored as SHA-256 hashes** and shown once. Old plain keys are migrated to hashes on first use.
- Password policy: 8+ characters with a letter and a number (max 72 bytes). Login timing is equalised for unknown emails.
- Mass assignment closed: project updates accept only whitelisted, validated fields.
- Outsiders get 404 (not 403) for other people's projects, scans and findings.
- Parse and upload errors return 400/413 instead of 500; production hides internal error detail.
- `rawSnapshot` and `inventory` are never returned by list or detail endpoints.
- Webhooks: Slack/Discord https only, no redirects, 5 s timeout. GitHub tokens are used once and never stored.
- Accepting risk on Critical/High needs a Security Lead and a written justification.
- Dependencies: Mongoose 9, node-cron 4, Vite 7, React Router 7. `npm audit` reports 0 vulnerabilities (server production deps and client).
- Docker: MongoDB is no longer published to the host and requires a password; the server runs as a non-root user; the client is served by nginx with security headers.

### Checklist features added
- React Router (`react-router-dom`) with protected routes, a 404 page and an error boundary.
- Server-side filtering, search and pagination of findings (25 per page).
- Client-side validation matching the server, confirm-password field, accessible labels, ESLint config.
- `GET /api/auth/session` answers 200 with `{user:null}` when signed out, so the browser console has no red 401 on first load.
- Health endpoint (`/api/health`), seed script safeguards, Postman collection updated.

### Practical upgrades
- Scan diff (new / resolved since the previous scan) and a pass/fail **CI gate policy** per project (`gateSeverity`, `gateIgnoreAccepted`); the CI endpoint returns HTTP 422 when the gate fails.
- Triage state (status, notes) carries over to the next scan of the same file.
- Scans that cannot reach OSV.dev are aborted with 502; they are never reported as clean. KEV/EPSS outages are reported as warnings on the scan.
- Exports: CSV (spreadsheet-formula safe), CycloneDX 1.5 and **SPDX 2.3**, including clean packages.
- More formats: `yarn.lock`, `poetry.lock`, `Pipfile.lock` (plus the existing npm, bun, pip, Go, Maven, CycloneDX).
- Monitor job alerts only on newly found critical/KEV issues, has an overlap guard and error handling.
- GitHub fix PRs: npm direct dependencies only, no orphan branches, clear errors.
- Tests: 83 (up from 20).

### Upgrading from 2.5.0
- Existing users log in again (sessions are cookies now).
- Existing CI keys keep working and are converted to hashes on first use; rotate them if you want a new one.
- Run `npm install` in `server/` and `client/` (Node 20.19 or newer).

## 2.5.0 (2026-12-19)
MVC split, locked signup to developer, CORS allowlist, security headers and rate limits, full CRUD, indexes, seed script, Postman collection, React refactor, 20 tests.
