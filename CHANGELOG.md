# Changelog

## 2.8.0 (2026-12-20)
Merges the best of the 2.6.1, 2.6.2/2.6.3 and 2.7.0 builds into one release, on the 2.6.0 base that has zero known dependency advisories.

### Project history (new)
- **History page**: every member of a project can see who did what and when, newest first, filtered by person and by type (scans, findings, project, settings, team, security, automatic). Entries show the person's name and role, for example "Priya Sharma (developer) marked a finding as patched" or "Arjun Rao (security lead) uploaded and scanned a file".
- Recorded: project created and settings changed, file and GitHub scans, scan deleted, finding status changes (started, patched, accepted risk, reopened) and notes, bulk updates, fix pull requests opened, members invited, changed or removed, CI key rotated. The CI pipeline ("CI pipeline") and the scheduled monitor ("Scheduled monitor") appear under their own names.
- `GET /api/projects/:id/activity` is open to all members (it was security-lead only) and now returns `{ items, people, types, pagination }`.

### New features
- **All packages** page (`/packages`): the latest scan of every file across all your projects, including packages with no vulnerabilities, with quick filters (CISA KEV, Critical, High, license risks, fix available), project / ecosystem / sort filters, a detail row and CSV export.
- **Security score** (0-100, grade A-F) per scan and for the whole portfolio. Deterministic and explained in the manual.
- **Compare any two scans**: packages added, removed and upgraded, vulnerabilities new and resolved (`GET /api/scans/compare?base=&target=`).
- **Risk over time** chart: Critical and High counts for the last 12 scans of a file (`GET /api/projects/:id/trend`).
- **Bulk triage**: tick several findings and set one status for all (`PATCH /api/scans/:id/findings`, 1 to 200 ids). The same rules as single updates apply; rows a user may not change are skipped and reported.
- **Configurable CI gate**: lowest failing severity (Critical, High, Medium, Low, or None), plus separate switches for CISA KEV findings, high-risk licenses and whether accepted-risk findings count. The CI answer lists the reasons and the policy used.
- **Account page**: change password (ends other sessions) and **sign out everywhere** (`POST /api/auth/password`, `POST /api/auth/logout-all`), using a per-user token version.
- **Operations**: `X-Request-Id` on every response and one JSON access-log line per request (no query strings, bodies, cookies or keys); `/api/ready` probe; GitHub Actions workflow (tests, lint, build, audit); `docs/CI_GATE_EXAMPLE.md`.
- Sticky navigation bar, quick-filter chips, error boundary.

### Fixes
- The settings screen offered "never fail" and "any vulnerability" CI gate levels that the server rejected. Both now work.
- The activity log no longer disappears behind a 403 for developers.

### Tests and checks
- 104 server tests (83 in 2.6.0). `npm audit` reports 0 vulnerabilities on both sides.

## 2.6.0 (2026-12-20)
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
