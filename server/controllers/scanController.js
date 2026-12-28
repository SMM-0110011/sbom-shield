const Project = require("../models/Project");
const Scan = require("../models/Scan");
const Finding = require("../models/Finding");
const findManifests = require("../utils/githubManifests");
const executeScan = require("../utils/runScan");
const { sendWebhookAlert } = require("../utils/monitorJob");
const { toCsv, toCycloneDx, toSpdx, toVex } = require("../utils/exporters");
const signing = require("../utils/signing");
const { VALID_FINDING_STATUSES, VALID_SEVERITIES } = require("../middleware/validate");
const { diffScans } = require("../utils/compareScans");
const { postureForScan } = require("../utils/riskScore");
const { hasAccess, canAdminProject, recordActivity, recordSystemActivity, escapeRegex, capList } = require("./projectController");

// "Who removed these packages?": whoever uploaded the newer file that no longer lists them is on record
async function recordPackageChanges(record, fileName, changes) {
  if (!changes || (changes.removed.length === 0 && changes.added.length === 0)) return;
  const meta = { fileName, removed: capList(changes.removed), added: capList(changes.added), removedCount: changes.removed.length, addedCount: changes.added.length };
  const action = changes.removed.length ? "scan removed packages from the inventory" : "scan added packages to the inventory";
  await record(action, `${fileName}: ${changes.removed.length} removed, ${changes.added.length} added since the previous scan`, "package", meta);
}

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

  const { scan, gate, packageChanges } = await executeScan({
    project,
    rawText: req.file.buffer.toString("utf-8"),
    fileName: req.file.originalname,
    sourceType: "ci",
  });
  await recordPackageChanges((a, d, t, m) => recordSystemActivity(project, "CI pipeline", "ci", a, d, t, m), req.file.originalname, packageChanges);

  await recordSystemActivity(project, "CI pipeline", "ci", "ran a CI gate scan", `${req.file.originalname}: gate ${gate.passed ? "passed" : "failed"}`, "automation");
  if (!gate.passed && project.webhookUrl) {
    await sendWebhookAlert(project.webhookUrl, project.name, scan, webhookLine(scan, gate));
  }
  return res.status(gate.passed ? 200 : 422).json({
    gate: gate.passed ? "passed" : "failed",
    reason: gate.passed ? "All quality gates passed" : `Blocked: ${gate.reasons.join("; ")}`,
    reasons: gate.reasons,
    policy: gate.policy,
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
  const sc = result.scan.severityCounts || {};
  await recordActivity(
    project, req, "uploaded and scanned a file",
    `${req.file.originalname}: ${result.scan.totalPackages} packages, ${sc.critical || 0} critical, ${sc.high || 0} high`,
    "scan"
  );
  await recordPackageChanges((a, d, t, m) => recordActivity(project, req, a, d, t, m), req.file.originalname, result.packageChanges);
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
      const result = await executeScan({
        project,
        rawText: file.text,
        userId: req.user.id,
        fileName: `${owner}/${repo}/${file.path}`,
        sourceType: "github",
      });
      scans.push(result.scan);
      await recordPackageChanges((a, d, t, m) => recordActivity(project, req, a, d, t, m), `${owner}/${repo}/${file.path}`, result.packageChanges);
    } catch (err) {
      // an outage aborts the whole request; a bad individual file is reported and skipped
      if (err.status === 502) throw err;
      warnings.push(`${file.path}: ${err.message}`);
    }
  }
  if (scans.length === 0) {
    return res.status(422).json({ error: warnings.join("; ") || "No supported manifests could be scanned" });
  }
  await recordActivity(project, req, "scanned a GitHub repository", `${owner}/${repo} (${scans.length} file(s))`, "scan");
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
    scan: { ...scan, posture: postureForScan(scan) },
    findings,
    pagination: { total, page, limit, totalPages: Math.max(1, Math.ceil(total / limit)) },
  });
}

async function deleteScan(req, res) {
  const scan = await Scan.findById(req.params.scanId).select("+inventory");
  if (!scan) return res.status(404).json({ error: "Scan not found" });

  const project = await Project.findById(scan.projectId);
  if (!hasAccess(project, req.user.id)) return res.status(404).json({ error: "Scan not found" });
  if (!canAdminProject(project, req.user)) {
    return res.status(403).json({ error: "Only the owner or a security_lead can delete scans" });
  }

  const packages = (scan.inventory || []).map((p) => `${p.name}@${p.version}`);
  const findingCount = await Finding.countDocuments({ scanId: scan._id });
  // The line is written FIRST: if the delete then fails, there is a record of the attempt, never a delete without a record
  await recordActivity(
    project, req, "deleted a scan",
    `${scan.fileName}: ${scan.totalPackages} package(s) and ${findingCount} finding(s) removed`,
    "deletion",
    { fileName: scan.fileName, scanId: String(scan._id), scannedAt: scan.scannedAt, packageCount: scan.totalPackages, findingCount, removed: capList(packages), removedCount: packages.length }
  );
  await Finding.deleteMany({ scanId: scan._id });
  await Scan.deleteOne({ _id: scan._id });
  res.json({ deleted: true, id: String(scan._id) });
}

const EXPORT_FORMATS = ["csv", "cyclonedx", "spdx", "vex"];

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
  const body = format === "cyclonedx" ? toCycloneDx(scan, project, findings) : format === "vex" ? toVex(scan, project, findings) : toSpdx(scan, project, findings);
  const ext = format === "cyclonedx" ? "cdx.json" : format === "vex" ? "vex.json" : "spdx.json";
  res.setHeader("Content-Disposition", `attachment; filename=sbomshield-${scan._id}.${ext}`);
  res.setHeader("Content-Type", "application/json; charset=utf-8");
  // serialise once so the signature covers exactly the bytes that are sent
  const text = JSON.stringify(body);
  if (String(req.query.sign) === "true") {
    res.setHeader("X-SBOM-Signature", signing.sign(text));
    res.setHeader("X-SBOM-Signature-Alg", "Ed25519");
    res.setHeader("X-SBOM-Key-Id", signing.keyId());
  }
  return res.send(text);
}

// Public key for checking X-SBOM-Signature
function signingKey(req, res) {
  return res.json({ algorithm: "Ed25519", keyId: signing.keyId(), publicKeyPem: signing.publicKeyPem(), derivedFromJwtSecret: signing.isDerivedKey() });
}

// Compare any two scans the user can open (for example this week's and last month's)
async function compareScans(req, res) {
  const { base, target } = req.query;
  const isId = (v) => /^[a-f0-9]{24}$/i.test(String(v || ""));
  if (!isId(base) || !isId(target)) return res.status(400).json({ error: "Valid base and target scan ids are required" });
  if (String(base) === String(target)) return res.status(400).json({ error: "Choose two different scans to compare" });

  const [baseScan, targetScan] = await Promise.all([
    Scan.findById(base).select("+inventory").lean(),
    Scan.findById(target).select("+inventory").lean(),
  ]);
  if (!baseScan || !targetScan) return res.status(404).json({ error: "Scan not found" });
  const [baseProject, targetProject] = await Promise.all([
    Project.findById(baseScan.projectId),
    Project.findById(targetScan.projectId),
  ]);
  // same answer as "not found" so scan ids of other teams cannot be probed
  if (!hasAccess(baseProject, req.user.id) || !hasAccess(targetProject, req.user.id)) {
    return res.status(404).json({ error: "Scan not found" });
  }
  const [baseFindings, targetFindings] = await Promise.all([
    Finding.find({ scanId: baseScan._id }).lean(),
    Finding.find({ scanId: targetScan._id }).lean(),
  ]);
  const brief = (s) => ({ _id: s._id, fileName: s.fileName, scannedAt: s.scannedAt });
  res.json({
    baseScan: brief(baseScan),
    targetScan: brief(targetScan),
    diff: diffScans({
      baseFindings, targetFindings, baseInventory: baseScan.inventory, targetInventory: targetScan.inventory,
    }),
  });
}

// Critical / High / KEV counts over the last 12 scans of one file, oldest first (for the trend chart)
async function getTrend(req, res) {
  const project = await Project.findById(req.params.projectId);
  if (!hasAccess(project, req.user.id)) return res.status(404).json({ error: "Project not found" });

  let fileName = typeof req.query.file === "string" ? req.query.file.slice(0, 200) : "";
  if (!fileName) {
    const last = await Scan.findOne({ projectId: project._id }).sort({ scannedAt: -1 }).select("fileName").lean();
    fileName = last ? last.fileName : "";
  }
  if (!fileName) return res.json({ fileName: "", points: [] });

  const scans = await Scan.find({ projectId: project._id, fileName })
    .sort({ scannedAt: -1 })
    .limit(12)
    .select("scannedAt severityCounts kevCount totalPackages")
    .lean();
  const points = scans.reverse().map((s) => ({
    scanId: s._id,
    scannedAt: s.scannedAt,
    critical: s.severityCounts?.critical || 0,
    high: s.severityCounts?.high || 0,
    kev: s.kevCount || 0,
    totalPackages: s.totalPackages || 0,
  }));
  res.json({ fileName, points });
}

module.exports = {
  signingKey, ciScan, listScans, uploadScan, githubScan, getScan, deleteScan, exportScan, compareScans, getTrend };
