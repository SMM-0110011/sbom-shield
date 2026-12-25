const Project = require("../models/Project");
const Scan = require("../models/Scan");
const Finding = require("../models/Finding");
const findManifests = require("../utils/githubManifests");
const executeScan = require("../utils/runScan");
const { sendWebhookAlert } = require("../utils/monitorJob");
const { evaluateGate } = require("../utils/gatePolicy");
const { diffFindings } = require("../utils/compareScans");
const parseGithubUrl = require("../utils/githubUrl");
const { VALID_SEVERITIES, VALID_FINDING_STATUSES } = require("../middleware/validate");
const { hashCiKey } = require("../utils/apiKey");
const { hasAccess, canAdminProject, recordActivity } = require("./projectController");

// Keys are stored hashed. A project created before 2.6.0 still holds a plain-text key:
// it is accepted once, converted to a hash, and the plain value is deleted.
async function findProjectByCiKey(plain) {
  const hash = hashCiKey(plain);
  const found = await Project.findOne({ ciKeyHash: hash });
  if (found) return found;
  const legacy = await Project.collection.findOne({ ciApiKey: plain }, { projection: { _id: 1 } });
  if (!legacy) return null;
  await Project.collection.updateOne(
    { _id: legacy._id },
    { $set: { ciKeyHash: hash, ciKeyPrefix: plain.slice(0, 11) }, $unset: { ciApiKey: "" } }
  );
  return Project.findById(legacy._id);
}

async function ciScan(req, res) {
  const apiKey = req.headers["x-api-key"];
  if (!apiKey) return res.status(401).json({ error: "Missing x-api-key header" });

  const project = await findProjectByCiKey(String(apiKey));
  if (!project) return res.status(403).json({ error: "Invalid CI API key" });
  if (!req.file) return res.status(400).json({ error: "lockfile is required" });

  const rawText = req.file.buffer.toString("utf-8");
  const { scan } = await executeScan({
    project,
    rawText,
    fileName: req.file.originalname,
    sourceType: "ci",
  });

  const gate = evaluateGate(scan, project.gatePolicy);
  if (gate.failed && project.webhookUrl) {
    await sendWebhookAlert(project.webhookUrl, project.name, scan);
  }
  return res.status(gate.failed ? 422 : 200).json({
    gate: gate.failed ? "failed" : "passed",
    reason: gate.failed ? `Blocked: ${gate.reasons.join(", ")}` : "All quality gates passed",
    policy: gate.policy,
    scan: await withoutSnapshot(scan),
  });
}

async function withoutSnapshot(scan) {
  const obj = scan.toObject ? scan.toObject() : { ...scan };
  delete obj.rawSnapshot;
  return obj;
}

// Compares a scan with an earlier one of the same project: what is new, what was fixed
async function compareScans(req, res) {
  const [current, baseline] = await Promise.all([Scan.findById(req.params.scanId), Scan.findById(req.params.otherId)]);
  if (!current || !baseline) return res.status(404).json({ error: "Scan not found" });
  if (String(current.projectId) !== String(baseline.projectId)) {
    return res.status(400).json({ error: "Both scans must belong to the same project" });
  }
  const project = await Project.findById(current.projectId);
  if (!hasAccess(project, req.user.id)) return res.status(404).json({ error: "Scan not found" });

  const fields = "packageName installedVersion cveId severity isKev license";
  const [now, before] = await Promise.all([
    Finding.find({ scanId: current._id }).select(fields).lean(),
    Finding.find({ scanId: baseline._id }).select(fields).lean(),
  ]);
  const meta = (s) => ({ id: s._id, fileName: s.fileName, scannedAt: s.scannedAt });
  res.json({ current: meta(current), baseline: meta(baseline), ...diffFindings(now, before) });
}

async function listScans(req, res) {
  const project = await Project.findById(req.params.projectId);
  if (!hasAccess(project, req.user.id)) return res.status(404).json({ error: "Project not found" });

  const page = Math.max(1, parseInt(req.query.page, 10) || 1);
  const limit = Math.min(100, Math.max(1, parseInt(req.query.limit, 10) || 50));

  // rawSnapshot is excluded by the schema, so lists stay small; scannedBy is populated for display
  const scans = await Scan.find({ projectId: project._id })
    .populate("scannedBy", "name")
    .sort({ scannedAt: -1 })
    .skip((page - 1) * limit)
    .limit(limit);
  res.json(scans);
}

async function uploadScan(req, res) {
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
  await recordActivity(project, req, "ran a file scan", req.file.originalname);
  if ((result.scan.severityCounts.critical > 0 || result.scan.kevCount > 0) && project.webhookUrl) {
    await sendWebhookAlert(project.webhookUrl, project.name, result.scan);
  }
  res.status(201).json({ scan: await withoutSnapshot(result.scan), findingsCount: result.findingsCount });
}

async function githubScan(req, res) {
  const project = await Project.findById(req.params.projectId);
  if (!hasAccess(project, req.user.id)) return res.status(404).json({ error: "Project not found" });

  const { owner, repo } = parseGithubUrl(req.body.repoUrl);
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
      scans.push(await withoutSnapshot(scan));
    } catch (err) {
      warnings.push(`${file.path}: ${err.message}`);
    }
  }
  if (scans.length === 0) {
    return res.status(502).json({ error: warnings.join("; ") || "No supported manifests scanned" });
  }
  await recordActivity(project, req, "ran a GitHub scan", `${owner}/${repo} (${scans.length} file(s))`);
  res.status(201).json({ scans, warnings });
}

async function getScan(req, res) {
  const scan = await Scan.findById(req.params.scanId);
  if (!scan) return res.status(404).json({ error: "Scan not found" });

  const project = await Project.findById(scan.projectId);
  if (!hasAccess(project, req.user.id)) return res.status(404).json({ error: "Scan not found" });

  const filter = { scanId: scan._id };
  const severity = String(req.query.severity || "all");
  const status = String(req.query.status || "all");
  if (severity !== "all") {
    if (!VALID_SEVERITIES.includes(severity)) return res.status(400).json({ error: "Invalid severity filter" });
    filter.severity = severity;
  }
  if (status !== "all") {
    if (!VALID_FINDING_STATUSES.includes(status)) return res.status(400).json({ error: "Invalid status filter" });
    filter.status = status;
  }
  if (req.query.q) {
    const escaped = String(req.query.q).trim().replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    filter.$or = [
      { packageName: { $regex: escaped, $options: "i" } },
      { cveId: { $regex: escaped, $options: "i" } },
      { license: { $regex: escaped, $options: "i" } },
    ];
  }

  const page = Math.max(1, parseInt(req.query.page, 10) || 1);
  const limit = req.query.limit ? Math.min(500, Math.max(1, parseInt(req.query.limit, 10) || 50)) : 0;

  const totalCount = await Finding.countDocuments(filter);
  // Sorted by the database BEFORE paging, so page 2 really follows page 1
  let query = Finding.find(filter).sort({ isKev: -1, severityRank: 1, epssScore: -1, packageName: 1, _id: 1 });
  if (limit > 0) query = query.skip((page - 1) * limit).limit(limit);

  const findings = await query.lean();
  res.json({
    scan,
    findings,
    pagination: {
      total: totalCount,
      page,
      limit: limit || totalCount,
      totalPages: limit > 0 ? Math.max(1, Math.ceil(totalCount / limit)) : 1,
    },
  });
}

async function deleteScan(req, res) {
  const scan = await Scan.findById(req.params.scanId);
  if (!scan) return res.status(404).json({ error: "Scan not found" });

  const project = await Project.findById(scan.projectId);
  if (!hasAccess(project, req.user.id)) return res.status(404).json({ error: "Scan not found" });
  if (!canAdminProject(project, req.user)) {
    return res.status(403).json({ error: "Only the owner or a security_lead can delete scans" });
  }

  await Promise.all([
    Finding.deleteMany({ scanId: scan._id }),
    Scan.deleteOne({ _id: scan._id }),
  ]);
  await recordActivity(project, req, "deleted a scan", scan.fileName);
  res.json({ deleted: true, id: String(scan._id) });
}

async function exportScan(req, res) {
  const scan = await Scan.findById(req.params.scanId);
  if (!scan) return res.status(404).json({ error: "Scan not found" });

  const project = await Project.findById(scan.projectId);
  if (!hasAccess(project, req.user.id)) return res.status(404).json({ error: "Scan not found" });

  const findings = await Finding.find({ scanId: scan._id }).sort({ isKev: -1, severityRank: 1, epssScore: -1, packageName: 1 }).lean();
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
    "Ecosystem", "Package", "Version", "Type", "ParentPackage", "CVE", "Severity",
    "CISA_KEV", "EPSS_Pct", "FixedVersion", "License", "LicenseRisk", "Status",
    "UpdatedBy", "RemediationNote",
  ].join(",");

  const esc = (v) => `"${String(v ?? "").replace(/^[=+\-@\t\r]/, "'$&").replace(/"/g, '""')}"`;
  const rows = findings.map((f) =>
    [
      f.ecosystem, f.packageName, f.installedVersion, f.dependencyType, f.parentPackage || "",
      f.cveId || "", f.severity, f.isKev ? "YES" : "NO", f.epssScore || 0, f.fixedVersion || "",
      f.license, f.licenseRisk, f.status, f.updatedByName || "", f.remediationNote || "",
    ]
      .map(esc)
      .join(",")
  );

  res.setHeader("Content-Type", "text/csv");
  res.setHeader("Content-Disposition", `attachment; filename=sbomshield-${scan._id}.csv`);
  res.send([header, ...rows].join("\n"));
}

module.exports = {
  ciScan,
  listScans,
  compareScans,
  uploadScan,
  githubScan,
  getScan,
  deleteScan,
  exportScan,
};
