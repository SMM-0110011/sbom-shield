const Project = require("../models/Project");
const Finding = require("../models/Finding");
const { hasAccess, getWorkspaceRole, recordActivity } = require("./projectController");
const { createFixPullRequest } = require("../utils/githubPr");
const { parseGithubRepo } = require("../utils/urls");

async function loadFindingWithProject(req, res) {
  const finding = await Finding.findById(req.params.findingId);
  if (!finding) {
    res.status(404).json({ error: "Finding not found" });
    return {};
  }
  const project = await Project.findById(finding.projectId);
  if (!hasAccess(project, req.user.id)) {
    // same answer as "not found", so ids of other teams' findings cannot be probed
    res.status(404).json({ error: "Finding not found" });
    return {};
  }
  return { finding, project };
}

async function updateFinding(req, res) {
  const { finding, project } = await loadFindingWithProject(req, res);
  if (!finding) return;

  const role = getWorkspaceRole(project, req.user);
  const isHighSeverity = finding.severity === "critical" || finding.severity === "high";
  const { status, remediationNote } = req.body;

  if (status === "accepted_risk") {
    if (isHighSeverity && role !== "security_lead") {
      return res.status(403).json({
        error: "Only the project owner or a security_lead can accept risk on Critical or High findings",
      });
    }
    const note = remediationNote !== undefined ? remediationNote : finding.remediationNote;
    if (!note || note.trim().length < 10) {
      return res.status(400).json({ error: "Accepting a risk needs a written justification (at least 10 characters)" });
    }
  }

  const before = finding.status;
  if (status) finding.status = status;
  if (remediationNote !== undefined) finding.remediationNote = remediationNote;
  finding.updatedByName = req.user.name;
  finding.updatedByRole = role;
  await finding.save();

  if (finding.status !== before) {
    await recordActivity(project, req, "changed a finding", `${finding.packageName} ${finding.cveId || ""}: ${before} -> ${finding.status}`);
  }
  res.json(finding);
}

async function createRemediationPr(req, res) {
  const { finding, project } = await loadFindingWithProject(req, res);
  if (!finding) return;

  if (finding.ecosystem !== "npm") {
    return res.status(400).json({ error: "Automatic pull requests support npm projects only" });
  }
  if (!finding.fixedVersion) {
    return res.status(400).json({ error: "No fixed version is available for this finding" });
  }
  if (finding.dependencyType !== "direct") {
    return res.status(400).json({ error: "Automatic pull requests support direct dependencies only. Upgrade the parent package instead." });
  }

  const repo = parseGithubRepo(req.body?.repoUrl);
  const token = String(req.body?.githubToken || "").trim();
  if (!repo || !token || token.length > 255) {
    return res.status(400).json({ error: "A valid GitHub repository URL and a Personal Access Token are required" });
  }

  // The token is used for these requests only. It is never stored or logged.
  const prUrl = await createFixPullRequest({ owner: repo.owner, repo: repo.repo, token, finding });

  finding.prUrl = prUrl;
  finding.status = "in_progress";
  await finding.save();
  await recordActivity(project, req, "created a remediation PR", `${finding.packageName}@${finding.fixedVersion}`);
  res.json({ prUrl, finding });
}

module.exports = { updateFinding, createRemediationPr };
