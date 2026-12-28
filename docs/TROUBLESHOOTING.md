# SBOMShield troubleshooting

Start here: **`npm run doctor`** (project root). It checks Node, packages, `.env`, MongoDB, Docker, ports and the live APIs, and prints a fix for anything wrong. Works on Windows, macOS and Linux.

Find your symptom, then follow the fix. Commands are shown for **bash** (macOS/Linux) and **PowerShell** (Windows).

## 1. Installing

| Symptom | Cause | Fix |
|---|---|---|
| `npm: command not found` / `'npm' is not recognized` | Node is not installed or not on PATH | Install Node 22 LTS from nodejs.org, then open a **new** terminal. |
| `Unsupported engine` or syntax errors on start | Node older than 20 | `node -v`; install 20.19+ (22 recommended). |
| PowerShell: `running scripts is disabled on this system` | Execution policy blocks `npm.ps1` | `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned`, or use Command Prompt. |
| `EACCES` permission errors on macOS/Linux | npm installed with sudo earlier | Do not use sudo. `sudo chown -R $(whoami) ~/.npm`, then retry. |
| `npm ERR! ERESOLVE` in `client` | Peer-dependency clash | Run `npm ci` (not `npm install`); the lockfile and `overrides` resolve it. |
| Slow or failing install behind a company proxy | Proxy not configured | `npm config set proxy http://host:port` and `npm config set https-proxy http://host:port`. |
| Path too long (Windows) | Project nested deep | Move the folder near the drive root (`C:\dev\sbom`) and enable long paths: `git config --system core.longpaths true`. |
| Shell scripts show `\r` errors | CRLF line endings | `.gitattributes` fixes this on new clones. For an old clone: `git add --renormalize .`. |

## 2. Starting the server

| Symptom | Fix |
|---|---|
| `JWT_SECRET must be at least 32 characters` | Run `npm run setup` (writes a random one), or set it yourself. Placeholders such as `change-me` are rejected on purpose. |
| `Failed to connect to MongoDB` then exit | MongoDB is not running or `MONGO_URI` is wrong. See section 3. |
| `EADDRINUSE: address already in use :::5000` | Another program uses port 5000. **macOS Monterey and later: AirPlay Receiver uses 5000.** Either turn it off (System Settings > General > AirDrop & Handoff > AirPlay Receiver) or set `PORT=5001` in `server/.env` and start the client with `API_URL=http://localhost:5001` (bash) / `$env:API_URL="http://localhost:5001"; npm run dev` (PowerShell). Find the owner: `lsof -i :5000` or `netstat -ano \| findstr :5000`. |
| `Port 5173 is in use` | Another Vite is running. Close it; Vite picks the next port, then add that origin to `CORS_ORIGIN`. |
| Server warns about `TRUST_PROXY` | You run production behind nginx or a load balancer: set `TRUST_PROXY=1`. |
| `/metrics` returns 404 | In production it is off until `METRICS_TOKEN` is set. Then call it with `Authorization: Bearer <token>`. |
| `/metrics` returns 401 | Token missing or wrong. |

## 3. MongoDB

| Symptom | Fix |
|---|---|
| `ECONNREFUSED 127.0.0.1:27017` | Start it. Windows: start the **MongoDB** service in `services.msc`. macOS: `brew services start mongodb-community`. Linux: `sudo systemctl start mongod`. Any OS: `docker run -d --name sbom-mongo -p 127.0.0.1:27017:27017 mongo:7`. |
| `Authentication failed` | Docker Compose: `MONGO_PASSWORD` in `.env` changed after the volume was created. Reset: `docker compose down -v` (this **deletes the data**). |
| `ENOTFOUND` with `mongodb+srv://` (Atlas) | Check internet/DNS, and that your IP is allowed in Atlas Network Access. |
| `MongoServerSelectionError ... timed out` | Wrong host/port, firewall, or Atlas IP allow-list. |
| Integration tests skipped | Set `MONGO_TEST_URI` (bash: `MONGO_TEST_URI=mongodb://127.0.0.1:27017/sbomshield_test npm run test:integration`; PowerShell: `$env:MONGO_TEST_URI="mongodb://127.0.0.1:27017/sbomshield_test"; npm run test:integration`). That database is wiped. |
| `/api/health` returns 503 | The API is up but the database is not connected. |

## 4. Docker

| Symptom | Fix |
|---|---|
| `Cannot connect to the Docker daemon` | Start Docker Desktop (Windows/macOS) or `sudo systemctl start docker` (Linux). |
| `set MONGO_PASSWORD in .env` / `set JWT_SECRET in .env` | Run `npm run setup`, which writes the root `.env`. |
| Port 8080 already allocated | Change `"8080:80"` in `docker-compose.yml` and `PUBLIC_URL` to match. |
| Login works then logs out at once | `COOKIE_SECURE=true` while using plain `http://`. Set it to `false` for local http, `true` only behind https. |
| Build fails on Apple Silicon | Update Docker Desktop. The official images are multi-architecture. |
| Changed code but nothing changed | `docker compose up --build`. |

## 5. Signing in, sessions and cookies

| Symptom | Fix |
|---|---|
| "CSRF token missing or invalid. Refresh the page" (403) | The `sbom_csrf` cookie is missing: reload the page. From Postman/curl, send the cookie value in `x-csrf-token`, or log in with header `x-return-token: true` and use `Authorization: Bearer`. |
| Logged out right after login | Cookies blocked, a different host in use (`127.0.0.1` vs `localhost`), or `COOKIE_SECURE=true` over http. Use one address consistently. |
| Logged out after about 15 minutes | Should not happen: the refresh token renews quietly. If it does, check that cookies for `/api/auth` are allowed and the clock is correct. |
| "Too many failed attempts. Try again in N minute(s)" (429) | Lockout after repeated wrong passwords, per email+address and per address. Wait, or reset the password by email. In development you can clear the `loginattempts` collection. |
| Everyone signed out suddenly | `JWT_SECRET` changed, or "Sign out everywhere" / a password reset was used. Sign in again. |
| "Please confirm your email address first" | `REQUIRE_EMAIL_VERIFICATION=true`. Click "Send the link again" on the login page. |
| Existing users cannot log in after upgrading to 3.0.0 with verification required | Old accounts have `emailVerified: false`. Mark them verified once: `db.users.updateMany({}, {$set:{emailVerified:true}})` in mongosh, or leave verification off. |
| Session lost when the same account is used in two browsers | Normal for refresh rotation only if one token is replayed. If you see "This session was ended because its token was used twice", a refresh token was used twice (stolen or a stale tab). Log in again. |

## 6. Email (verification and password reset)

| Symptom | Fix |
|---|---|
| No email arrives in development | With `SMTP_URL` empty the link is printed in the **server terminal** (`[mail] ...`). |
| No email arrives in production | Production sends nothing without `SMTP_URL`, by design. Set `SMTP_URL`, `MAIL_FROM` and `APP_URL`. |
| `Invalid login` / `ECONNECTION` from the mailer | Wrong SMTP credentials, port or TLS mode. Port 465 = `smtps://`, 587 = `smtp://` with STARTTLS. Gmail needs an app password. |
| Link opens but says "invalid or has expired" | Links work **once**; verification lasts 24 hours and reset 30 minutes. Request a new one. A newer request also invalidates the older link. |
| Link points to the wrong address | Set `APP_URL` to the address people use. |
| Reset email for an unknown address | You get the same reply on purpose, so nobody can discover which emails are registered. |

## 7. Two-factor login

| Symptom | Fix |
|---|---|
| "That code is not correct" with a correct-looking code | Phone clock drift. Turn on automatic time. Codes change every 30 seconds; one step either side is accepted. |
| Same code rejected twice | A code works once. Wait for the next one. |
| Locked after 5 wrong codes | Wait 15 minutes, or use a recovery code. |
| Lost the phone | Use a recovery code (each works once) on the login screen: "Lost your phone? Use a recovery code". Then make new codes. |
| Lost phone and recovery codes | An administrator must clear the account's `twoFactor` field in the database. There is deliberately no self-service bypass. |
| "This sign-in step expired" | The password step is valid for 5 minutes. Start again. |
| QR code does not show | Type the key shown under it into the app instead. |
| `TOTP_ENCRYPTION_KEY` or `JWT_SECRET` changed | Stored two-factor secrets cannot be decrypted any more. Clear `twoFactor` for affected users and set up again. Pin `TOTP_ENCRYPTION_KEY` once so later `JWT_SECRET` rotations do not break it. |

## 8. Uploading and scanning

| Symptom | Fix |
|---|---|
| "Upload a dependency file such as package-lock.json ..." (400) | Wrong file type. Supported: package-lock.json, yarn.lock, requirements.txt, poetry.lock, Pipfile.lock, go.mod, pom.xml, CycloneDX JSON. |
| File too large | Limit is 10 MB. |
| "Scan limit reached (30 per 10 minutes)" | Wait, or scan less often. |
| Scan finishes with warnings or zero vulnerabilities | OSV.dev, CISA or EPSS could not be reached (proxy, firewall, offline). Run `npm run doctor`. Findings are only as complete as the live data fetched. |
| 0 packages found | The file is empty, a `package.json` instead of a lockfile, or a workspace file. Upload the lockfile. |
| Lots of "UNKNOWN" licenses | The lockfile has no license data (yarn.lock, requirements.txt). Packages without a license are flagged for review by design. |
| GitHub scan: 404 / 403 / rate limited | Private repo needs a token with `repo` read access. Unauthenticated limit is 60/hour: set `GITHUB_TOKEN`. |
| Fix PR creation fails | Token needs `repo` (write) rights, the package must be a **direct npm** dependency, and a fixed version must exist. The token is used once and never stored. |

## 9. CI gate

| Symptom | Fix |
|---|---|
| 401 from `/api/ci/scan` | Key wrong or rotated. Keys show only once: rotate and copy the new one. |
| 422 | The gate failed. The JSON explains why (`gate`, `reason`, `policy`). It is not an error. |
| 429 | Too many scans for that key; slow the pipeline. |
| Key copied with a trailing space | Trim it. Send as header `x-api-key`. |

## 10. History, packages and charts

| Symptom | Fix |
|---|---|
| History empty | Nothing happened yet, or filters are narrow: set Project to "All projects", Person to "Everyone", and clear the search. |
| Deleted project missing from History | Only the **owner** sees a deleted project's history. |
| Old scans show no "No risk" bar | They were made before 3.0.0 and the number was not stored. Re-scan the file. |
| Severity depends on the day | Severities come from live OSV data; advisories are added and re-scored over time. |

## 11. Exports and signatures

| Symptom | Fix |
|---|---|
| Signature does not verify | Verify the **exact bytes** downloaded (do not re-format the JSON). Get the key from `GET /api/scans/signing-key`. |
| Signatures stopped verifying after a restart or deploy | No `SBOM_SIGNING_KEY` set: the key is derived from `JWT_SECRET`, which changed. Set a fixed `SBOM_SIGNING_KEY`. |
| `Unknown format` | Use `csv`, `cyclonedx`, `spdx` or `vex`. |

## 12. Postman / newman

| Symptom | Fix |
|---|---|
| Every POST returns 403 CSRF | Import the **collection** (its pre-request script copies the cookie into the header). Do not send requests from another tool without the header. |
| "Could not get any response" | Server not running or `baseUrl` wrong. It is the server root, e.g. `http://localhost:5000`, **without** `/api`. |
| Upload request cannot find the file | Run newman from the project root; the path is `samples/sample-80-packages-package-lock.json`. In the Postman app, re-select the file. |
| Metrics tests fail | Set the `metricsToken` variable to the server's `METRICS_TOKEN`. |
| Scan test fails on `totalPackages` | The server could not parse the sample, or an older server is running. |
| Register returns 409 on a re-run | The collection makes a fresh email each run; clear the `email`/`stamp` variables. |

## 13. Still stuck

1. Run `npm run doctor` and read every WARN and FAIL.
2. Look at the **server terminal**: each request logs a line with an id; errors include the same id.
3. Run `npm run verify:local` for a full pass/fail report.
4. Open a new issue with: your OS, `node -v`, the doctor output, and the exact error text.
