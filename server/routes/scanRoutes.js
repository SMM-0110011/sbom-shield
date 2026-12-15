const express = require("express");
const multer = require("multer");
const authMiddleware = require("../middleware/auth");
const User = require("../models/User");
const Project = require("../models/Project");
const Scan = require("../models/Scan");
const Finding = require("../models/Finding");
const Activity = require("../models/Activity");
const findManifests = require("../utils/githubManifests");
const executeScan = require("../utils/runScan");
const { sendWebhookAlert } = require("../utils/monitorJob");

const router = express.Router();
const upload = multer({ storage: multer.memoryStorage() });

function hasAccess(project, userId) {
  if (!project) return false;
  if (String(project.ownerId) === String(userId)) return true;
  return (project.members || []).some((m) => String(m.userId) === String(userId));
}

function getWorkspaceRole(project, user) {
  if (String(project.ownerId) === String(user.id)) return user.role;
  const member = (project.members || []).find((m) => String(m.userId) === String(user.id));
  return member ? member.role : user.role;
}

const isLead = (project, user) => hasAccess(project, user.id) && getWorkspaceRole(project, user) === "security_lead";

async function record(project, req, action, detail = "") {
  try {
    await Activity.create({
      projectId: project._id,
      userName: req.user.name,
      role: getWorkspaceRole(project, req.user),
      action,
      detail,
    });
  } catch (err) {
    console.error("Activity log failed:", err.message);
  }
}

// Malformed IDs otherwise throw inside async handlers and crash the server
for (const name of ["projectId", "scanId", "findingId"]) {
  router.param(name, (req, res, next, id) =>
    /^[a-f0-9]{24}$/i.test(id) ? next() : res.status(404).json({ error: "Not found" })
  );
}

const WEBHOOK = /^https:\/\/(hooks\.slack\.com|discord\.com|discordapp\.com)\//;

// CI/CD quality-gate endpoint authenticated via x-api-key
router.post("/ci/scan", upload.single("lockfile"), async (req, res) => {
  try {
    const apiKey = req.headers["x-api-key"];
    if (!apiKey) return res.status(401).json({ error: "Missing x-api-key header" });

    const project = await Project.findOne({ ciApiKey: apiKey });
    if (!project) return res.status(403).json({ error: "Invalid CI API key" });
    if (!req.file) return res.status(400).json({ error: "lockfile is required" });

    const rawText = req.file.buffer.toString("utf-8");
    const { scan } = await executeScan({
      project,
      rawText,
      fileName: req.file.originalname,
      sourceType: "ci",
    });

    const failed = scan.severityCounts.critical > 0 || scan.kevCount > 0 || scan.licenseRiskCount > 0;
    if (failed && project.webhookUrl) {
      await sendWebhookAlert(project.webhookUrl, project.name, scan);
    }
    return res.status(failed ? 422 : 200).json({
      gate: failed ? "failed" : "passed",
      reason: failed
        ? `Blocked: ${scan.severityCounts.critical} critical CVEs, ${scan.kevCount} known-exploited, ${scan.licenseRiskCount} high-risk licenses`
        : "All quality gates passed",
      scan,
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

router.use(authMiddleware);

router.get("/projects", async (req, res) => {
  const projects = await Project.find({
    $or: [{ ownerId: req.user.id }, { "members.userId": req.user.id }],
  }).sort({ createdAt: -1 });
  res.json(projects);
});

router.post("/projects", async (req, res) => {
  try {
    const project = await Project.create({
      name: req.body.name,
      description: req.body.description || "",
      ownerId: req.user.id,
    });
    res.status(201).json(project);
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

router.patch("/projects/:projectId", async (req, res) => {
  try {
    const project = await Project.findById(req.params.projectId);
    if (!hasAccess(project, req.user.id)) return res.status(404).json({ error: "Project not found" });

    if (String(project.ownerId) !== req.user.id && getWorkspaceRole(project, req.user) !== "security_lead") {
      return res.status(403).json({ error: "Only the owner or a security_lead can change policy" });
    }
    if (req.body.webhookUrl && !WEBHOOK.test(req.body.webhookUrl)) {
      return res.status(400).json({ error: "Webhook must be a Slack or Discord https URL" });
    }
    if (req.body.allowedLicenses) project.allowedLicenses = req.body.allowedLicenses;
    if (req.body.autoMonitor !== undefined) project.autoMonitor = Boolean(req.body.autoMonitor);
    if (req.body.webhookUrl !== undefined) project.webhookUrl = req.body.webhookUrl;
    await project.save();
    await record(project, req, "changed project settings");
    res.json(project);
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

router.post("/projects/:projectId/members", async (req, res) => {
  try {
    const project = await Project.findById(req.params.projectId);
    if (!hasAccess(project, req.user.id)) return res.status(404).json({ error: "Project not found" });
    if (String(project.ownerId) !== req.user.id && !isLead(project, req.user)) {
      return res.status(403).json({ error: "Only the owner or a security_lead can invite members" });
    }

    const invitee = await User.findOne({ email: String(req.body.email || "").toLowerCase() });
    if (!invitee) return res.status(404).json({ error: "Registered user with that email not found" });

    const exists = project.members.some((m) => String(m.userId) === String(invitee._id));
    if (!exists) {
      project.members.push({
        userId: invitee._id,
        name: invitee.name,
        email: invitee.email,
        role: req.body.role === "security_lead" ? "security_lead" : "developer",
      });
      await project.save();
      await record(project, req, "invited a member", `${invitee.email} as ${req.body.role === "security_lead" ? "security_lead" : "developer"}`);
    }
    res.json(project);
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

router.post("/projects/:projectId/rotate-key", async (req, res) => {
  try {
    const project = await Project.findById(req.params.projectId);
    if (!isLead(project, req.user)) return res.status(403).json({ error: "Only a security_lead can rotate the CI key" });
    project.ciApiKey = "sbom_" + require("crypto").randomBytes(16).toString("hex");
    await project.save();
    await record(project, req, "rotated the CI key");
    res.json(project);
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

router.get("/projects/:projectId/activity", async (req, res) => {
  try {
    const project = await Project.findById(req.params.projectId);
    if (!isLead(project, req.user)) return res.status(403).json({ error: "Only a security_lead can view the activity log" });
    res.json(await Activity.find({ projectId: project._id }).sort({ createdAt: -1 }).limit(100));
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

router.get("/projects/:projectId/scans", async (req, res) => {
  const project = await Project.findById(req.params.projectId);
  if (!hasAccess(project, req.user.id)) return res.status(404).json({ error: "Project not found" });

  const scans = await Scan.find({ projectId: project._id }).sort({ scannedAt: -1 });
  res.json(scans);
});

router.post("/scans/:projectId", upload.single("lockfile"), async (req, res) => {
  try {
    const project = await Project.findById(req.params.projectId);
    if (!hasAccess(project, req.user.id)) return res.status(404).json({ error: "Project not found" });
    if (!req.file) return res.status(400).json({ error: "Dependency file is required" });

    const rawText = req.file.buffer.toString("utf-8");
    const result = await executeScan({
      project,
      rawText,
      userId: req.user.id,
      fileName: req.file.originalname,
      sourceType: "upload",
    });
    if ((result.scan.severityCounts.critical > 0 || result.scan.kevCount > 0) && project.webhookUrl) {
      await sendWebhookAlert(project.webhookUrl, project.name, result.scan);
    }
    res.status(201).json(result);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

router.post("/scans/:projectId/github", async (req, res) => {
  try {
    const project = await Project.findById(req.params.projectId);
    if (!hasAccess(project, req.user.id)) return res.status(404).json({ error: "Project not found" });

    const match = String(req.body.repoUrl || "").match(/github\.com\/([^/]+)\/([^/#?]+)/i);
    if (!match) return res.status(400).json({ error: "Valid GitHub repository URL required" });

    const [, owner, rawRepo] = match;
    const repo = rawRepo.replace(/\.git$/, "");
    const { files, warnings } = await findManifests(owner, repo);
    const scans = [];
    for (const file of files) {
      try {
        const { scan } = await executeScan({
          project,
          rawText: file.text,
          userId: req.user.id,
          fileName: `${owner}/${repo}/${file.path}`,
          sourceType: "github",
        });
        scans.push(scan);
      } catch (err) {
        warnings.push(`${file.path}: ${err.message}`);
      }
    }
    if (scans.length === 0) return res.status(502).json({ error: warnings.join("; ") });
    res.status(201).json({ scans, warnings });
  } catch (err) {
    res.status(err.status || 500).json({ error: err.message });
  }
});

router.get("/scans/:scanId", async (req, res) => {
  const scan = await Scan.findById(req.params.scanId);
  if (!scan) return res.status(404).json({ error: "Scan not found" });

  const project = await Project.findById(scan.projectId);
  if (!hasAccess(project, req.user.id)) return res.status(403).json({ error: "Forbidden" });

  const filter = { scanId: scan._id };
  if (req.query.severity && req.query.severity !== "all") filter.severity = req.query.severity;
  if (req.query.status && req.query.status !== "all") filter.status = req.query.status;

  const findings = await Finding.find(filter).lean();
  const order = ["critical", "high", "medium", "low", "none"];
  findings.sort((a, b) =>
    b.isKev - a.isKev || order.indexOf(a.severity) - order.indexOf(b.severity) || b.epssScore - a.epssScore
  );
  res.json({ scan, findings });
});

router.get("/scans/:scanId/export", async (req, res) => {
  const scan = await Scan.findById(req.params.scanId);
  if (!scan) return res.status(404).json({ error: "Scan not found" });

  const project = await Project.findById(scan.projectId);
  if (!hasAccess(project, req.user.id)) return res.status(403).json({ error: "Forbidden" });

  const findings = await Finding.find({ scanId: scan._id }).lean();
  const format = (req.query.format || "csv").toLowerCase();

  if (format === "cyclonedx") {
    const cdx = {
      bomFormat: "CycloneDX",
      specVersion: "1.5",
      version: 1,
      metadata: {
        timestamp: scan.scannedAt,
        component: { name: project.name, type: "application" },
      },
      components: findings.map((f) => ({
        type: "library",
        name: f.packageName,
        version: f.installedVersion,
        scope: f.dependencyType === "direct" ? "required" : "optional",
        licenses: [{ license: { id: f.license } }],
      })),
      vulnerabilities: findings
        .filter((f) => f.cveId)
        .map((f) => ({
          id: f.cveId,
          ratings: [{ severity: f.severity }],
          description: f.advisorySummary,
          recommendation: f.fixedVersion ? `Upgrade to ${f.fixedVersion}` : "Review advisory",
        })),
    };
    res.setHeader("Content-Disposition", `attachment; filename=sbomshield-${scan._id}.cdx.json`);
    return res.json(cdx);
  }

  const header = [
    "Ecosystem",
    "Package",
    "Version",
    "Type",
    "ParentPackage",
    "CVE",
    "Severity",
    "CISA_KEV",
    "EPSS_Pct",
    "FixedVersion",
    "License",
    "LicenseRisk",
    "Status",
    "UpdatedBy",
    "RemediationNote",
  ].join(",");

  // prefix formula characters so spreadsheets don't execute cell contents
  const esc = (v) => `"${String(v ?? "").replace(/^[=+\-@\t\r]/, "'$&").replace(/"/g, '""')}"`;
  const rows = findings.map((f) =>
    [
      f.ecosystem,
      f.packageName,
      f.installedVersion,
      f.dependencyType,
      f.parentPackage || "",
      f.cveId || "",
      f.severity,
      f.isKev ? "YES" : "NO",
      f.epssScore || 0,
      f.fixedVersion || "",
      f.license,
      f.licenseRisk,
      f.status,
      f.updatedByName || "",
      f.remediationNote || "",
    ]
      .map(esc)
      .join(",")
  );

  res.setHeader("Content-Type", "text/csv");
  res.setHeader("Content-Disposition", `attachment; filename=sbomshield-${scan._id}.csv`);
  res.send([header, ...rows].join("\n"));
});

router.patch("/findings/:findingId", async (req, res) => {
  try {
    const finding = await Finding.findById(req.params.findingId);
    if (!finding) return res.status(404).json({ error: "Finding not found" });

    const project = await Project.findById(finding.projectId);
    if (!hasAccess(project, req.user.id)) return res.status(403).json({ error: "Forbidden" });

    const effectiveRole = getWorkspaceRole(project, req.user);
    const isHighSev = finding.severity === "critical" || finding.severity === "high";
    if (req.body.status === "accepted_risk" && isHighSev && effectiveRole !== "security_lead") {
      return res.status(403).json({
        error: "Only a security_lead can accept risk on Critical or High CVEs",
      });
    }

    const before = finding.status;
    if (req.body.status) finding.status = req.body.status;
    if (req.body.remediationNote !== undefined) finding.remediationNote = req.body.remediationNote;
    finding.updatedByName = req.user.name;
    finding.updatedByRole = effectiveRole;
    await finding.save();
    if (finding.status !== before) {
      await record(project, req, "changed a finding", `${finding.packageName} ${finding.cveId || ""}: ${before} to ${finding.status}`);
    }

    res.json(finding);
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

router.post("/findings/:findingId/create-pr", async (req, res) => {
  try {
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

    res.json({ prUrl: prData.html_url, finding });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

module.exports = router;
