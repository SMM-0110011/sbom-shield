# Changelog

## Unreleased
- Dark mode with a Light/Dark button on every screen. The first visit follows the device setting and the choice is remembered.
- New color scheme, cards, header and logo, and charts that follow the theme.

## 2.3.0

### Added
- Security Leads can invite members to projects they belong to, rotate the CI key and view an activity log.
- `bun.lock` files can be uploaded and are found when scanning a GitHub repository.
- Login is blocked for 15 minutes after 5 failed attempts for the same email and address.

### Fixed
- CycloneDX Maven, Go and scoped npm packages keep their full names, so their vulnerabilities are found.
- The recommended fixed version is the smallest one newer than the installed version, preferring the same major version.

## 2.2.0
- Version check and upgrade commands for npm, Bun, pip, Go and Maven.
- Help section with terminal steps for Windows, macOS and Linux, and troubleshooting.

## 2.1.1
- Added a favicon.
- Severity is calculated from the CVSS 3 score when an advisory has no label; unrated advisories are marked.

## 2.1.0
- Refreshed dashboard design.
- New login and signup screen.
- Easier-to-read findings table.

## 2.0.0

### GitHub scanning
- Searches subfolders, creates one scan per manifest and reports clearer errors.
- Scheduled monitoring re-checks every manifest of the last scanned repository.

### Breaking changes
- `JWT_SECRET` is required; the built-in fallback is gone.
- Only the project owner or a `security_lead` can change project settings.
- Only Slack and Discord `https` webhook URLs can be saved.
- Auto-PR is limited to direct dependencies.
- The CI gate also fails on KEV vulnerabilities.

### Fixed
- Scans fail when OSV is unavailable instead of reporting packages as clean.
- All advisories per package are checked, not only the first 3.
- Unknown and LGPL licenses are rated medium risk; SPDX `AND`/`OR` expressions are evaluated.
- "Patched" findings that are still detected reopen; triage no longer carries over between versions.
- Findings sort by KEV, then severity, then EPSS.
- Discord alerts use the correct payload field.
- Docker Compose client can reach the API.
- A failed scheduled scan no longer stops the remaining projects.

### Security
- Upgraded `multer` to 2.x to address known vulnerabilities in 1.x.
- Malformed IDs no longer crash the server.
- CSV export is protected against formula injection.

### Repository
- Added `.gitignore`, `.dockerignore` files and safety tests.
