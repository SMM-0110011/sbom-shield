const Project = require("../models/Project");
const Scan = require("../models/Scan");
const Finding = require("../models/Finding");
const findManifests = require("../utils/githubManifests");
const executeScan = require("../utils/runScan");
const { sendWebhookAlert } = require("../utils/monitorJob");
const { toCsv, toCycloneDx, toSpdx } = require("../utils/exporters");
const { VALID_FINDING_STATUSES, VALID_SEVERITIES } = require("../middleware/validate");
const { hasAccess, canAdminProject, recordActivity, escapeRegex } = require("./projectController");

function webhookLine(scan, gate) {
  const failures = gate?.reasons?.length ? `Gate failed: ${gate.reasons.join(", ")}.` : "";
  return failures;
}

async function ciScan(req, res) {
  const apiKey = String(req.headers["x-api-key"] || "");
  if (!apiKey) return res.status(401).json({ error: "Missing x-api-key header" });

  let project = await Project.findOne({ ciApiKeyHash: Project.hashCiKey(apiKey) });
  if (!project) {
    // keys created before 2.6 were stored in plain text; the first use converts them to a hash
    project = await Project.findOne({ ciApiKey: apiKey }).select("+ciApiKey");
    if (project) {
      project.ciApiKeyHash = Project.hashCiKey(apiKey);
      project.ciApiKeyPrefix = apiKey.slice(0, 10);
      project.ciApiKey = undefined;
      await project.save();
    }
  }
  if (!project) return res.status(403).json({ error: "Invalid CI API key" });
  if (!req.file) return res.status(400).json({ error: "A dependency file is required in the 'lockfile' field" });

  const { scan, gate } = await executeScan({
    project,
    rawText: req.file.buffer.toString("utf-8"),
    fileName: req.file.originalname,
    sourceType: "ci",
  });

  if (!gate.passed && project.webhookUrl) {
    await sendWebhookAlert(project.webhookUrl, project.name, scan, webhookLine(scan, gate));
  }
  return res.status(gate.passed ? 200 : 422).json({
    gate: gate.passed ? "passed" : "failed",
    reason: gate.passed ? "All quality gates passed" : `Blocked: ${gate.reasons.join("; ")}`,
    scan,
  });
}

async function listScans(req, res) {
  const project = await Project.findById(req.params.projectId);
  if (!hasAccess(project, req.user.id)) return res.status(404).json({ error: "Project not found" });

  const page = Math.max(1, parseInt(req.query.page, 10) || 1);
  const limit = Math.min(100, Math.max(1, parseInt(req.query.limit, 10) || 50));

  const scans = await Scan.find({ projectId: project._id })
    .sort({ scannedAt: -1 })
    .skip((page - 1) * limit)
    .limit(limit)
    .populate("scannedBy", "name")
    .lean();
  res.json(scans.map(({ scannedBy, ...rest }) => ({ ...rest, scannedByName: scannedBy?.name || "" })));
}

async function uploadScan(req, res) {
  const project = await Project.findById(req.params.projectId);
  if (!hasAccess(project, req.user.id)) return res.status(404).json({ error: "Project not found" });
  if (!req.file) return res.status(400).json({ error: "A dependency file is required in the 'lockfile' field" });

  const result = await executeScan({
    project,
    rawText: req.file.buffer.toString("utf-8"),
    userId: req.user.id,
    fileName: req.file.originalname,
    sourceType: "upload",
  });
  await recordActivity(project, req, "ran a file scan", req.file.originalname);
  if (result.scan.diff?.newAlerts?.length > 0 && project.webhookUrl) {
    await sendWebhookAlert(project.webhookUrl, project.name, result.scan, "New Critical/KEV findings since the previous scan.");
  }
  res.status(201).json(result);
}

async function githubScan(req, res) {
  const project = await Project.findById(req.params.projectId);
  if (!hasAccess(project, req.user.id)) return res.status(404).json({ error: "Project not found" });

  const { owner, repo } = req.githubRepo;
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
      // an outage aborts the whole request; a bad individual file is reported and skipped
      if (err.status === 502) throw err;
      warnings.push(`${file.path}: ${err.message}`);
    }
  }
  if (scans.length === 0) {
    return res.status(422).json({ error: warnings.join("; ") || "No supported manifests could be scanned" });
  }
  await recordActivity(project, req, "ran a GitHub scan", `${owner}/${repo} (${scans.length} file(s))`);
  res.status(201).json({ scans, warnings });
}

async function getScan(req, res) {
  const scan = await Scan.findById(req.params.scanId).lean();
  if (!scan) return res.status(404).json({ error: "Scan not found" });

  const project = await Project.findById(scan.projectId);
  if (!hasAccess(project, req.user.id)) return res.status(404).json({ error: "Scan not found" });

  const filter = { scanId: scan._id };
  const { severity, status, q } = req.query;
  if (severity && severity !== "all") {
    if (!VALID_SEVERITIES.includes(severity)) return res.status(400).json({ error: "Unknown severity filter" });
    filter.severity = severity;
  }
  if (status && status !== "all") {
    if (!VALID_FINDING_STATUSES.includes(status)) return res.status(400).json({ error: "Unknown status filter" });
    filter.status = status;
  }
  if (q && String(q).trim()) {
    const rx = { $regex: escapeRegex(String(q).slice(0, 80)), $options: "i" };
    filter.$or = [{ packageName: rx }, { cveId: rx }, { license: rx }, { parentPackage: rx }];
  }

  const page = Math.max(1, parseInt(req.query.page, 10) || 1);
  const limit = Math.min(500, Math.max(1, parseInt(req.query.limit, 10) || 100));

  const [total, findings] = await Promise.all([
    Finding.countDocuments(filter),
    // sorting and paging happen inside MongoDB, so every page is in the right order
    Finding.find(filter)
      .sort({ isKev: -1, severityRank: -1, epssScore: -1, packageName: 1, _id: 1 })
      .skip((page - 1) * limit)
      .limit(limit)
      .lean(),
  ]);

  res.json({
    scan,
    findings,
    pagination: { total, page, limit, totalPages: Math.max(1, Math.ceil(total / limit)) },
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

  await Promise.all([Finding.deleteMany({ scanId: scan._id }), Scan.deleteOne({ _id: scan._id })]);
  await recordActivity(project, req, "deleted a scan", scan.fileName);
  res.json({ deleted: true, id: String(scan._id) });
}

const EXPORT_FORMATS = ["csv", "cyclonedx", "spdx"];

async function exportScan(req, res) {
  const scan = await Scan.findById(req.params.scanId).select("+inventory").lean();
  if (!scan) return res.status(404).json({ error: "Scan not found" });

  const project = await Project.findById(scan.projectId);
  if (!hasAccess(project, req.user.id)) return res.status(404).json({ error: "Scan not found" });

  const format = String(req.query.format || "csv").toLowerCase();
  if (!EXPORT_FORMATS.includes(format)) {
    return res.status(400).json({ error: `Unknown format. Use one of: ${EXPORT_FORMATS.join(", ")}` });
  }
  const findings = await Finding.find({ scanId: scan._id }).lean();

  if (format === "csv") {
    res.setHeader("Content-Type", "text/csv; charset=utf-8");
    res.setHeader("Content-Disposition", `attachment; filename=sbomshield-${scan._id}.csv`);
    return res.send(toCsv(findings));
  }
  const body = format === "cyclonedx" ? toCycloneDx(scan, project, findings) : toSpdx(scan, project, findings);
  const ext = format === "cyclonedx" ? "cdx.json" : "spdx.json";
  res.setHeader("Content-Disposition", `attachment; filename=sbomshield-${scan._id}.${ext}`);
  return res.json(body);
}

module.exports = { ciScan, listScans, uploadScan, githubScan, getScan, deleteScan, exportScan };
