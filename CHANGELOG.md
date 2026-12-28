# Changelog

## 3.0.0 (2026-12-22)
### Accounts and sessions
- **Password reset** by emailed single-use link (30 minutes). Same reply for known and unknown addresses; a reset signs out every device.
- **Email verification** (24-hour single-use link). Optional gate with `REQUIRE_EMAIL_VERIFICATION=true`, checked only after the password is right so it cannot be used to probe accounts.
- **Two-factor login (TOTP)** with QR set-up, 8 single-use recovery codes, replay protection, a 5-attempt lockout and encrypted secrets (AES-256-GCM). Disabling needs password plus a current code.
- **Refresh-token rotation**: 15-minute access token plus a rotating refresh token in an HttpOnly cookie. Reusing an old refresh token ends the whole session family. A 5-second grace window handles two tabs refreshing at once.
- With verification required, sign-up gives the same answer for new and already-registered emails, so it cannot be used to find registered emails (without it, a taken email still gets a neutral 409).
- The app now renews its session silently and the Account page manages two-factor.

### Supply-chain features
- **VEX export** (`format=vex`, CycloneDX 1.5 `analysis`): triage status maps to exploitable / in_triage / resolved / not_affected.
- **Signed exports**: add `sign=true` to get `X-SBOM-Signature` (Ed25519, over the exact response bytes). Public key at `GET /api/scans/signing-key`. Set `SBOM_SIGNING_KEY` to pin the key.
- **Prometheus metrics** at `/metrics` (requests, latency, auth events, database state, process stats). Off in production unless `METRICS_TOKEN` is set.

### History and visibility
- New **History** page: all projects or one (project select), filter by person, type and text. Deleted scans and projects stay listed with who deleted them and which packages were removed. Package additions and removals between scans are recorded.
- Deleting a project no longer deletes its history.
- **No risk** bar in the vulnerability chart (packages with no known CVE and an allowed license).
- Finding panel explains CVE ID, severity, EPSS, CISA KEV and fixed version in plain words.
- CI key **Copy** button moved to the right of the key.
- New logo, tagline "Track every risk. Prove every fix." and subtitle "Continuous SBOM governance and vulnerability triage".

### Tooling and documentation
- `npm run setup` / `doctor` / `verify:local` (no `cp` or `openssl` needed), `.gitattributes`, CI matrix on Ubuntu, Windows and macOS, a Postman job in CI.
- Postman collection v3.0.0: 55 requests with assertions on every one (accounts, projects, team, scans, triage, CI, exports, history, metrics). Only its database-free part has been run by the author.
- `docs/TROUBLESHOOTING.md`; `samples/sample-80-packages-package-lock.json`.

### Upgrading from 2.9.0
- Existing users get `emailVerified: false`. This only matters if you turn on `REQUIRE_EMAIL_VERIFICATION`; mark old users verified first (see the troubleshooting guide).
- Sessions: access cookies now live 15 minutes and renew through the refresh cookie. Everyone signs in once after the upgrade.
- Old scans have no "No risk" count; re-scan to get it.
- Set `SMTP_URL` in production, or reset and verification emails are not sent.

## 2.9.0 (2026-12-20)
A hardening release built from an audit of 2.8.0. No features were removed.

### Security
- **Login timing**: the stand-in hash used for unknown emails now has the same bcrypt cost as real hashes, so "no such user" takes as long as "wrong password". Older, lower-cost hashes are upgraded automatically at the next sign-in.
- **Email enumeration**: sign-up no longer says the email exists (same neutral message, the hash is always computed first, and a race on the unique index gives the same message). Inviting a member gives the same answer for registered, unknown and owner emails.
- **JWT_SECRET** is checked in every environment, not only when `NODE_ENV=production`. Short secrets and placeholders (including the old docker example value) stop the server from starting. Production warns when `TRUST_PROXY` is missing.
- **Lockouts survive restarts and span instances**: failed-login counters live in MongoDB (`LoginAttempt`, with a TTL index and atomic counting). Tests use the in-memory store.
- **CI limiter** counts per API key, with a separate generous per-address limit, so one noisy pipeline cannot block another behind the same proxy.
- **Upload type check** restored: only dependency files are accepted; anything else is a 400 before it is read.

### Correctness and performance
- **All packages** is now one MongoDB aggregation (`$unionWith`, `$group`, `$facet`): filtering, sorting and paging happen in the database, the summary covers the whole scope, and memory use no longer grows with the portfolio. The old 50,000-finding cap and warning are gone.
- **Project delete** removes findings, scans and activity first and the project last, one step at a time, so a failure part-way never leaves orphans and Delete can simply be pressed again.
- `/api/auth/me` answers from the user the auth middleware already loaded (one query fewer).

### Engineering
- `app.js` (`createApp`) split from `index.js`; tests now cover real HTTP requests.
- **OpenAPI** description generated from the routers (`npm run openapi`), with a test that fails when it is out of date.
- Integration tests for a real MongoDB (`npm run test:integration`), wired into GitHub Actions with a Mongo service container.
- Chart code loads on demand: the main JavaScript file fell from 648 kB to 240 kB.
- Recharts 3, ESLint 10 (with an npm override for `eslint-plugin-react`, whose peer range has not caught up), react-hooks plugin 7 (the new `set-state-in-effect` rule is switched off on purpose).
- 39 new server tests (143 total), including every failure path of the fix-PR flow.

### Not changed on purpose
- `bcryptjs` stays: it needs no native build, and the async version yields to the event loop. Switching to native `bcrypt` is a deployment decision.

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
