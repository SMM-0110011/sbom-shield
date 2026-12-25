# SBOMShield User Manual (version 2.6.3)

SBOMShield checks your project’s dependencies for known vulnerabilities and license problems, helps you decide what to fix first and tracks the fixes. For installation, see [README.md](README.md).

## 1. Create an account
Open `http://localhost:5173`, open the **Create account** tab, enter your name, email and a password of at least 8 characters with a letter and a number, then select **Sign up**. New accounts are always Developers; a project owner or Security Lead can give you the Security Lead role inside a project.

| Role | Can do |
|---|---|
| Security Lead | Everything a Developer can do, plus: accept risk on Critical or High findings, change settings and invite members in any project they belong to, rotate the CI key and view the activity log. |
| Developer | Run scans and update findings. Can change settings only for projects they own. |

In your own projects you are the owner and have full Security Lead powers. In a project you were invited to, you have the role given in the invitation.

**Dark mode:** select **Dark** or **Light** at the top right of any screen. The first time, the app follows your device's setting, and it remembers your choice afterwards.

## 2. Create a project
Type a name in **New project name** and select **+ Project**. Use the project list to switch between projects.

## 3. Run a scan

### Upload a file
Select **Upload Manifest** and choose one of these:

| Ecosystem | File | Note |
|---|---|---|
| npm | `package-lock.json` | `package.json` alone is not enough |
| Bun | `bun.lock` | Licenses are not listed in this file, so they show as unknown |
| Python | `requirements.txt` | Only lines using `==`, `>=` or `~=` are read, and the version written is the one checked |
| Go | `go.mod` | |
| Java | `pom.xml` | Dependencies need a version written out in the file |
| Any of the above | CycloneDX JSON | |

To try the app, upload `sample-vulnerable-package-lock.json` from the repository.

### Scan a GitHub repository
Paste the address of a **public** repository and select **Scan GitHub**. Up to 10 supported files are scanned, including those in subfolders, and each gets its own scan. Pick between them in the scan list.

## 4. Read the results
The summary shows total packages, Critical/High findings, known-exploited findings and the percentage remediated. The charts show severity and how risk changes across scans.

| Term | Meaning |
|---|---|
| Exploited (KEV) | Attackers are known to be using this vulnerability. Fix it first. |
| Unrated | The advisory gives no usable severity, so it is shown as medium. Read it before deciding. |
| EPSS | Estimated chance of exploitation in the next 30 days. |
| Direct / transitive | A package you chose, or one pulled in by another package. |
| License risk | Whether the license fits your project’s allowed list. |

Search by package or CVE, or filter by severity. **License Only** shows license issues without a vulnerability.

## 5. Fix and track a finding
Select **Inspect** on a row.
1. Read the summary. If a fixed version is listed, **Copy Fix Command** copies an `npm install` command (for npm packages). For other ecosystems, update the version in your manifest.
2. Set the status: **Open**, **In Progress**, **Patched** or **Accepted Risk**.
3. Add a note and select **Save Update**.

After fixing, scan again. A finding marked Patched reopens if it is still detected.

### Open a fix pull request
For a direct npm dependency with a fixed version, enter the repository address and a GitHub personal access token with `repo` scope, then select **Open Fix Pull Request**. It changes `package.json` only, so update the lockfile on that branch before merging.

**Commands and terminal help:** the Inspect panel gives a version check command and an upgrade command for Windows, macOS or Linux, with beginner steps under **New to the terminal?** Select **Help** in the header for the terminal tutorial and troubleshooting.

## 6. Project settings
Select **Policy, Team & CI**.
- **Allowed licenses:** comma-separated SPDX names, such as `MIT, Apache-2.0`. Applies to later scans.
- **Alerts:** add a Slack or Discord webhook URL. Alerts are sent for Critical or known-exploited findings after uploads and scheduled scans.
- **Monitoring:** tick the 6-hour option to have the server re-check the project while it is running.
- **Team:** the project owner or a Security Lead can invite people who already have an account.
- **CI key and activity (Security Lead):** **Rotate CI key** replaces the key, so update it in your CI system. The activity log lists status changes, setting changes, invitations and key rotations.

Select **Save Workspace Settings** after changing the first three.

## 7. Check builds in CI
Copy the CI key from **Policy, Team & CI** and keep it in your CI system’s secrets.

```bash
curl --fail-with-body -H "x-api-key: $SBOM_KEY" \
  -F "lockfile=@package-lock.json" \
  https://your-server/api/ci/scan
```

The request returns `200` if the build passes and `422` if it has Critical or known-exploited vulnerabilities or high-risk licenses.

## 8. Export reports
Select **Export CSV** for spreadsheets or **Export CycloneDX** for an SBOM file.

## 9. Problems

| You see | What to do |
|---|---|
| Repository not found, or it is private | Check the address, or upload the file instead. |
| No supported file found | Upload a lockfile. `yarn.lock` is not supported. |
| GitHub request limit reached | Wait up to an hour, or upload the file. |
| OSV query or lookup failed | The vulnerability service is unavailable. Scan again later. |
| Too many failed attempts | After 5 wrong passwords for an email, login is blocked for 15 minutes. Wait, then try again. |
| Only a security_lead can accept risk | Ask a Security Lead on the project. |


## Changes in 2.6.0 you will notice
- **CI key:** shown in full only once, right after it is created or rotated. Copy it then; afterwards only its first characters are shown. If lost, rotate it.
- **Account page:** change your password. Other browsers are signed out.
- **Findings:** now paged (25 per page) with search and filters handled by the server.
- Sessions last 8 hours.


## New in 2.6.3
- **Changes since the previous scan:** after you scan the same file again, a card lists what is new and what was fixed. A line chart shows Critical and High counts over time.
- **Bulk triage:** tick the boxes at the left of the findings table (or the top box for the whole page), then choose **Set status…**. Developers cannot accept risk on Critical/High findings; those rows are skipped and you are told how many.
- **CI gate rules:** in **Policy & Team** choose which findings block a build. Owners and Security Leads can change this.
- **Account → Sign out everywhere:** ends every session on every device.
