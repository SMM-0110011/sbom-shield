const Project = require("../models/Project");
const Finding = require("../models/Finding");
const { VALID_FINDING_STATUSES } = require("../middleware/validate");
const { hasAccess, getWorkspaceRole, recordActivity } = require("./projectController");

async function updateFinding(req, res) {
  const finding = await Finding.findById(req.params.findingId);
  if (!finding) return res.status(404).json({ error: "Finding not found" });

  const project = await Project.findById(finding.projectId);
  if (!hasAccess(project, req.user.id)) return res.status(403).json({ error: "Forbidden" });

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

async function createRemediationPr(req, res) {
  const finding = await Finding.findById(req.params.findingId);
  if (!finding) return res.status(404).json({ error: "Finding not found" });
  if (!finding.fixedVersion) {
    return res.status(400).json({ error: "No fixed version available for this finding" });
  }

  const project = await Project.findById(finding.projectId);
  if (!hasAccess(project, req.user.id)) return res.status(403).json({ error: "Forbidden" });

  if (finding.dependencyType !== "direct") {
    return res.status(400).json({ error: "Auto-PR supports direct dependencies only; upgrade the parent package" });
  }

  const { githubToken, repoUrl } = req.body;
  const match = String(repoUrl || "").match(/github\.com\/([^/]+)\/([^/#?]+)/i);
  if (!githubToken || !match) {
    return res.status(400).json({ error: "Valid GitHub repo URL and Personal Access Token required" });
  }

  const [, owner, rawRepo] = match;
  const repo = rawRepo.replace(/\.git$/, "");
  const ghHeaders = {
    Authorization: `Bearer ${githubToken}`,
    Accept: "application/vnd.github+json",
    "Content-Type": "application/json",
  };

  const repoInfo = await fetch(`https://api.github.com/repos/${owner}/${repo}`, { headers: ghHeaders });
  if (!repoInfo.ok) return res.status(400).json({ error: "Unable to access GitHub repo" });
  const repoData = await repoInfo.json();
  const baseBranch = repoData.default_branch || "main";

  const refRes = await fetch(`https://api.github.com/repos/${owner}/${repo}/git/ref/heads/${baseBranch}`, {
    headers: ghHeaders,
  });
  const refData = await refRes.json();
  const baseSha = refData.object?.sha;

  const branchName = `sbomshield/fix-${finding.packageName.replace(/[^a-zA-Z0-9_-]/g, "-")}-${Date.now()}`;
  await fetch(`https://api.github.com/repos/${owner}/${repo}/git/refs`, {
    method: "POST",
    headers: ghHeaders,
    body: JSON.stringify({ ref: `refs/heads/${branchName}`, sha: baseSha }),
  });

  const pkgRes = await fetch(`https://api.github.com/repos/${owner}/${repo}/contents/package.json?ref=${baseBranch}`, {
    headers: ghHeaders,
  });
  if (!pkgRes.ok) return res.status(404).json({ error: "package.json not found in repository" });
  const pkgFile = await pkgRes.json();
  const pkgJson = JSON.parse(Buffer.from(pkgFile.content, "base64").toString("utf-8"));

  if (pkgJson.dependencies?.[finding.packageName]) {
    pkgJson.dependencies[finding.packageName] = `^${finding.fixedVersion}`;
  } else if (pkgJson.devDependencies?.[finding.packageName]) {
    pkgJson.devDependencies[finding.packageName] = `^${finding.fixedVersion}`;
  }

  await fetch(`https://api.github.com/repos/${owner}/${repo}/contents/package.json`, {
    method: "PUT",
    headers: ghHeaders,
    body: JSON.stringify({
      message: `fix(security): upgrade ${finding.packageName} to ${finding.fixedVersion}`,
      content: Buffer.from(JSON.stringify(pkgJson, null, 2) + "\n").toString("base64"),
      sha: pkgFile.sha,
      branch: branchName,
    }),
  });

  const prRes = await fetch(`https://api.github.com/repos/${owner}/${repo}/pulls`, {
    method: "POST",
    headers: ghHeaders,
    body: JSON.stringify({
      title: `[SBOMShield] Upgrade ${finding.packageName} to ${finding.fixedVersion}`,
      head: branchName,
      base: baseBranch,
      body: `Automated security remediation for **${finding.cveId || "CVE"}** (${finding.severity}).`,
    }),
  });
  const prData = await prRes.json();
  if (!prRes.ok) return res.status(400).json({ error: prData.message || "PR creation failed" });

  finding.prUrl = prData.html_url;
  finding.status = "in_progress";
  await finding.save();
  await recordActivity(project, req, "created a remediation PR", `${finding.packageName}@${finding.fixedVersion}`);

  res.json({ prUrl: prData.html_url, finding });
}

module.exports = { updateFinding, createRemediationPr };
