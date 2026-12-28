const Scan = require("../models/Scan");
const Finding = require("../models/Finding");
const parseDependencyInput = require("./parseLockfile");
const { queryOsvBatchDetailed } = require("./osvClient");
const { analyze } = require("./analyze");

const keyOf = (p) => `${p.name}@${p.version}`;

// name@version lists, so "lodash 4.17.15 -> 4.17.21" shows as one removed and one added
function diffInventory(before, after) {
  const b = new Set(before.map(keyOf)), a = new Set(after.map(keyOf));
  const removed = [...b].filter((k) => !a.has(k)).sort();
  const added = [...a].filter((k) => !b.has(k)).sort();
  return { removed, added };
}

const MAX_SNAPSHOT_CHARS = 500000;
const MAX_INVENTORY = 20000;

// Parses, enriches and saves one scan. Nothing is written until OSV has answered for every package,
// so a failed lookup never leaves a half-finished or falsely clean scan behind.
async function executeScan({ project, rawText, userId, fileName, sourceType, skipIfUnchanged = false }) {
  const name = fileName || "package-lock.json";
  const parsed = parseDependencyInput(rawText, name);
  const { vulnMap, warnings: intelWarnings } = await queryOsvBatchDetailed(parsed.packages);

  // Triage state is carried forward from the previous scan of the same file
  const prevScan = await Scan.findOne({ projectId: project._id, fileName: name })
    .sort({ scannedAt: -1 })
    .select("_id signature +inventory")
    .lean();
  const prevFindings = prevScan ? await Finding.find({ scanId: prevScan._id }).lean() : null;

  const analysis = analyze({
    packages: parsed.packages,
    vulnMap,
    allowedLicenses: project.allowedLicenses,
    prevFindings,
    policy: project,
    ecosystem: parsed.ecosystem,
  });

  if (skipIfUnchanged && prevScan && prevScan.signature === analysis.signature) {
    const { inventory: _drop, ...light } = prevScan;
    return { scan: light, unchanged: true, findingsCount: 0, gate: analysis.gate };
  }

  // Which packages disappeared from (or appeared in) this file since the previous scan of it
  const packageChanges = prevScan ? diffInventory(prevScan.inventory || [], analysis.inventory) : null;

  const warnings = [...parsed.warnings, ...intelWarnings];
  if (parsed.packages.length > MAX_INVENTORY) {
    warnings.push(`Only the first ${MAX_INVENTORY} packages are kept in the SBOM export.`);
  }

  const scanDoc = await Scan.create({
    projectId: project._id,
    scannedBy: userId || project.ownerId,
    sourceType: parsed.format === "cyclonedx" ? "cyclonedx" : sourceType || "upload",
    ecosystem: parsed.ecosystem,
    format: parsed.format,
    fileName: name,
    ...analysis.summary,
    warnings,
    signature: analysis.signature,
    diff: analysis.diff ? { ...analysis.diff, previousScanId: prevScan?._id } : undefined,
    gate: analysis.gate,
    rawSnapshot: rawText.length < MAX_SNAPSHOT_CHARS ? rawText : "",
    inventory: analysis.inventory.slice(0, MAX_INVENTORY),
  });

  try {
    if (analysis.findings.length > 0) {
      await Finding.insertMany(
        analysis.findings.map((f) => ({ ...f, scanId: scanDoc._id, projectId: project._id }))
      );
    }
  } catch (err) {
    await Scan.deleteOne({ _id: scanDoc._id });
    throw err;
  }

  // The response never carries the raw file or the full package list
  const scan = scanDoc.toObject();
  delete scan.rawSnapshot;
  delete scan.inventory;
  return { scan, findingsCount: analysis.findings.length, gate: analysis.gate, packageChanges };
}

module.exports = executeScan;
module.exports.diffInventory = diffInventory;
