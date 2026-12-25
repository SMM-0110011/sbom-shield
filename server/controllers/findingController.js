const Project = require("../models/Project");
const Finding = require("../models/Finding");
const Scan = require("../models/Scan");
const { VALID_FINDING_STATUSES } = require("../middleware/validate");
const safeFetch = require("../utils/safeFetch");
const parseGithubUrl = require("../utils/githubUrl");
const { hasAccess, getWorkspaceRole, recordActivity } = require("./projectController");

async function updateFinding(req, res) {
  const finding = await Finding.findById(req.params.findingId);
  if (!finding) return res.status(404).json({ error: "Finding not found" });

  const project = await Project.findById(finding.projectId);
  // 404 (not 403) so outsiders cannot learn which finding ids exist
  if (!hasAccess(project, req.user.id)) return res.status(404).json({ error: "Finding not found" });

  const effectiveRole = getWorkspaceRole(project, req.user);
  const isHighSev = finding.severity === "critical" || finding.severity === "high";

  if (req.body.status !== undefined && !VALID_FINDING_STATUSES.includes(req.body.status)) {
    return res.status(400).json({ error: `Invalid status. Allowed: ${VALID_FINDING_STATUSES.join(", ")}` });
  }
  if (req.body.status === "accepted_risk" && isHighSev && effectiveRole !== "security_lead") {
    return res.status(403).json({
      error: "Only the project owner or a security_lead can accept risk on Critical or High CVEs",
    });
  }

  const before = finding.status;
  if (req.body.status) finding.status = req.body.status;
  if (req.body.remediationNote !== undefined) finding.remediationNote = String(req.body.remediationNote).slice(0, 1000);
  finding.updatedByName = req.user.name;
  finding.updatedByRole = effectiveRole;
  await finding.save();

  if (finding.status !== before) {
    await recordActivity(project, req, "changed a finding", `${finding.packageName} ${finding.cveId || ""}: ${before} -> ${finding.status}`);
  }
  res.json(finding);
}

// Change the status of many findings in one scan at once (up to 200)
async function bulkUpdateFindings(req, res) {
  const scan = await Scan.findById(req.params.scanId);
  if (!scan) return res.status(404).json({ error: "Scan not found" });
  const project = await Project.findById(scan.projectId);
  if (!hasAccess(project, req.user.id)) return res.status(404).json({ error: "Scan not found" });

  const ids = Array.isArray(req.body.ids) ? [...new Set(req.body.ids.map(String))] : [];
  if (ids.length === 0 || ids.length > 200 || !ids.every((id) => /^[a-f0-9]{24}$/i.test(id))) {
    return res.status(400).json({ error: "Send between 1 and 200 valid finding ids" });
  }
  if (!VALID_FINDING_STATUSES.includes(req.body.status)) {
    return res.status(400).json({ error: `Invalid status. Allowed: ${VALID_FINDING_STATUSES.join(", ")}` });
  }

  const role = getWorkspaceRole(project, req.user);
  const inScan = { _id: { $in: ids }, scanId: scan._id };
  const allowed = { ...inScan };
  // The same rule as a single update: only a security lead may accept risk on Critical/High
  if (req.body.status === "accepted_risk" && role !== "security_lead") allowed.severity = { $nin: ["critical", "high"] };

  const found = await Finding.countDocuments(inScan);
  const set = { status: req.body.status, updatedByName: req.user.name, updatedByRole: role };
  if (req.body.remediationNote !== undefined) set.remediationNote = String(req.body.remediationNote).slice(0, 1000);
  const result = await Finding.updateMany(allowed, { $set: set });

  const updated = result.matchedCount ?? 0;
  if (updated > 0) await recordActivity(project, req, "bulk-updated findings", `${updated} finding(s) -> ${req.body.status}`);
  res.json({
    updated,
    skippedForRole: found - updated, // Critical/High that this role may not accept as risk
    notFound: ids.length - found,
  });
}

async function createRemediationPr(req, res) {
  const finding = await Finding.findById(req.params.findingId);
  if (!finding) return res.status(404).json({ error: "Finding not found" });

  const project = await Project.findById(finding.projectId);
  if (!hasAccess(project, req.user.id)) return res.status(404).json({ error: "Finding not found" });
  if (!finding.fixedVersion) {
    return res.status(400).json({ error: "No fixed version available for this finding" });
  }

  if (finding.dependencyType !== "direct") {
    return res.status(400).json({ error: "Auto-PR supports direct dependencies only; upgrade the parent package" });
  }

  const githubToken = String(req.body.githubToken || "").trim();
  if (!githubToken) return res.status(400).json({ error: "A GitHub Personal Access Token is required" });
  const { owner, repo } = parseGithubUrl(req.body.repoUrl);
  const base = `https://api.github.com/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}`;
  const ghHeaders = {
    Authorization: `Bearer ${githubToken}`,
    Accept: "application/vnd.github+json",
    "Content-Type": "application/json",
    "User-Agent": "SBOMShield-Scanner",
  };
  // Every GitHub step is checked, so a failed step is reported instead of producing a half-made PR
  const gh = async (url, options, failMessage) => {
    const r = await safeFetch(url, { ...options, headers: ghHeaders }).catch(() => {
      throw Object.assign(new Error("GitHub could not be reached"), { status: 502 });
    });
    const data = await r.json().catch(() => ({}));
    if (!r.ok) throw Object.assign(new Error(data.message ? `${failMessage}: ${data.message}` : failMessage), { status: r.status === 404 ? 404 : 400 });
    return data;
  };

  const repoData = await gh(base, {}, "Unable to access the GitHub repository");
  const baseBranch = repoData.default_branch || "main";
  const refData = await gh(`${base}/git/ref/heads/${encodeURIComponent(baseBranch)}`, {}, "Could not read the default branch");
  const baseSha = refData.object?.sha;

  const branchName = `sbomshield/fix-${finding.packageName.replace(/[^a-zA-Z0-9_-]/g, "-")}-${Date.now()}`;
  await gh(`${base}/git/refs`, { method: "POST", body: JSON.stringify({ ref: `refs/heads/${branchName}`, sha: baseSha }) }, "Could not create the fix branch");

  const pkgFile = await gh(`${base}/contents/package.json?ref=${encodeURIComponent(baseBranch)}`, {}, "package.json not found in repository");
  const pkgJson = JSON.parse(Buffer.from(pkgFile.content, "base64").toString("utf-8"));

  if (pkgJson.dependencies?.[finding.packageName]) {
    pkgJson.dependencies[finding.packageName] = `^${finding.fixedVersion}`;
  } else if (pkgJson.devDependencies?.[finding.packageName]) {
    pkgJson.devDependencies[finding.packageName] = `^${finding.fixedVersion}`;
  } else {
    return res.status(400).json({ error: `${finding.packageName} is not listed in that repository's package.json` });
  }

  await gh(
    `${base}/contents/package.json`,
    {
      method: "PUT",
      body: JSON.stringify({
        message: `fix(security): upgrade ${finding.packageName} to ${finding.fixedVersion}`,
        content: Buffer.from(JSON.stringify(pkgJson, null, 2) + "\n").toString("base64"),
        sha: pkgFile.sha,
        branch: branchName,
      }),
    },
    "Could not commit the version change"
  );

  const prData = await gh(
    `${base}/pulls`,
    {
      method: "POST",
      body: JSON.stringify({
        title: `[SBOMShield] Upgrade ${finding.packageName} to ${finding.fixedVersion}`,
        head: branchName,
        base: baseBranch,
        body: `Automated security remediation for **${finding.cveId || "CVE"}** (${finding.severity}).`,
      }),
    },
    "Pull request could not be created"
  );

  finding.prUrl = prData.html_url;
  finding.status = "in_progress";
  await finding.save();
  await recordActivity(project, req, "created a remediation PR", `${finding.packageName}@${finding.fixedVersion}`);

  res.json({ prUrl: prData.html_url, finding });
}

module.exports = { updateFinding, bulkUpdateFindings, createRemediationPr };
