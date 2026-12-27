const Project = require("../models/Project");
const Finding = require("../models/Finding");
const Scan = require("../models/Scan");
const { VALID_FINDING_STATUSES } = require("../middleware/validate");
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

// How a status change reads in the project history
const STATUS_ACTION = {
  patched: "marked a finding as patched",
  accepted_risk: "accepted risk on a finding",
  in_progress: "started working on a finding",
  open: "reopened a finding",
};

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
  const noteBefore = finding.remediationNote;
  if (status) finding.status = status;
  if (remediationNote !== undefined) finding.remediationNote = remediationNote;
  finding.updatedByName = req.user.name;
  finding.updatedByRole = role;
  await finding.save();

  if (finding.status !== before) {
    await recordActivity(project, req, STATUS_ACTION[finding.status] || "changed a finding", `${finding.packageName} ${finding.cveId || ""}: ${before} -> ${finding.status}`.replace("  ", " "), "finding");
  } else if (remediationNote !== undefined && remediationNote !== noteBefore) {
    await recordActivity(project, req, "updated a finding note", `${finding.packageName} ${finding.cveId || ""}`.trim(), "finding");
  }
  res.json(finding);
}

// Sets one status on up to 200 findings of a scan. Rows the user may not change are skipped and reported,
// so the same rules as single updates apply (Critical/High risk acceptance needs a security lead and a reason).
async function bulkUpdateFindings(req, res) {
  const { ids, status, remediationNote } = req.body || {};
  if (!Array.isArray(ids) || ids.length < 1 || ids.length > 200 || !ids.every((i) => /^[a-f0-9]{24}$/i.test(String(i)))) {
    return res.status(400).json({ error: "Send between 1 and 200 valid finding ids" });
  }
  if (!VALID_FINDING_STATUSES.includes(status)) {
    return res.status(400).json({ error: `Invalid status. Allowed: ${VALID_FINDING_STATUSES.join(", ")}` });
  }
  const note = typeof remediationNote === "string" ? remediationNote.trim().slice(0, 1000) : undefined;

  const scan = await Scan.findById(req.params.scanId).select("projectId").lean();
  const project = scan ? await Project.findById(scan.projectId) : null;
  if (!scan || !hasAccess(project, req.user.id)) return res.status(404).json({ error: "Scan not found" });

  const role = getWorkspaceRole(project, req.user);
  const found = await Finding.find({ _id: { $in: ids }, scanId: scan._id }).select("severity remediationNote packageName").lean();
  const allowed = [];
  const skipped = [];
  for (const f of found) {
    if (status === "accepted_risk") {
      if ((f.severity === "critical" || f.severity === "high") && role !== "security_lead") {
        skipped.push({ id: String(f._id), reason: "Only a security_lead can accept risk on Critical or High findings" });
        continue;
      }
      const effective = note !== undefined ? note : f.remediationNote;
      if (!effective || effective.trim().length < 10) {
        skipped.push({ id: String(f._id), reason: "Accepting a risk needs a written justification (at least 10 characters)" });
        continue;
      }
    }
    allowed.push(f._id);
  }
  if (allowed.length) {
    const set = { status, updatedByName: req.user.name, updatedByRole: role };
    if (note !== undefined) set.remediationNote = note;
    await Finding.updateMany({ _id: { $in: allowed } }, { $set: set });
    await recordActivity(project, req, "bulk-updated findings", `${allowed.length} finding(s) set to ${status}`, "finding");
  }
  res.json({ updated: allowed.length, skipped, notFound: ids.length - found.length });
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
  await recordActivity(project, req, "opened a fix pull request", `${finding.packageName}@${finding.fixedVersion}`, "finding");
  res.json({ prUrl, finding });
}

module.exports = { updateFinding, createRemediationPr, bulkUpdateFindings };
