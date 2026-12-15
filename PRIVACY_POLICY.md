# Privacy Policy for SBOMShield

**Effective Date:** December 15, 2026  
**Version:** 2.4.0  

## 1. Our Core Privacy Stance
SBOMShield is built with a privacy-first, minimal-data philosophy. **The SBOMShield development team does not collect, harvest, sell, rent, or monetize personal data, analytics, or behavioral telemetry from users.**

## 2. Data Processed by the Application
Because SBOMShield is a self-hosted / locally deployed Software Bill of Materials (SBOM) and vulnerability scanning tool, all application data remains within the infrastructure where you deploy it (such as your local machine, private server, or Docker environment):

* **Account & Authentication Data:** Usernames, hashed passwords, and session tokens (JWT) stored in your configured MongoDB instance solely to authenticate access to your projects.
* **Project & Scan Artifacts:** Uploaded lockfiles/manifests (e.g., `package-lock.json`, `requirements.txt`), dependency metadata, vulnerability findings, and activity logs generated during scans.
* **Local Browser Storage:** Theme preferences (Light/Dark mode) and authentication tokens stored locally in your browser to keep you signed in and remember your UI settings.

The SBOMShield team has no access to your database, uploaded files, or scan results unless you explicitly share them.

## 3. External Services & Vulnerability Intelligence Lookups
To identify known vulnerabilities and enrich threat intelligence, the SBOMShield backend queries external public security databases when you run a scan:

* **OSV (Open Source Vulnerabilities) / Threat Intelligence APIs:** Package names and version numbers extracted from your manifests are sent to vulnerability lookup endpoints (such as Google's OSV API) to check for known CVEs. Source code and private credentials are never transmitted.
* **GitHub Integration (Optional):** If you scan a GitHub repository, the server communicates with GitHub's API to fetch manifest files according to your configured access settings.

## 4. Third-Party Packages, Libraries, and Infrastructure
SBOMShield relies on open-source libraries and infrastructure components (such as Node.js/Bun, React, Express, MongoDB, Docker, and npm/PyPI packages). 

* While these dependencies are used strictly to run the application and do not send user telemetry to the SBOMShield team, **each third-party package, runtime, API provider, or hosting platform is governed by its own respective license and privacy policy.**
* If you deploy SBOMShield on a third-party cloud provider or database host (e.g., MongoDB Atlas, AWS, Render, Vercel), data storage and network logs are subject to that provider's privacy terms.

## 5. Data Retention & Control
You retain full ownership and control over all data stored in your SBOMShield deployment. You may delete projects, scan histories, user accounts, or the entire database at any time directly through the application or your MongoDB instance.

## 6. Changes to This Policy
If future versions of SBOMShield introduce optional features that affect data handling, this Privacy Policy will be updated alongside the corresponding release notes in `CHANGELOG.md`.

## 7. Contact
For privacy questions or security concerns regarding SBOMShield, please open an issue on the project's GitHub repository:  
`https://github.com/SMM-0110011/sbom-shield`