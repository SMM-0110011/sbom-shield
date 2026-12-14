const Scan = require("../models/Scan");
const Finding = require("../models/Finding");
const parseDependencyInput = require("./parseLockfile");
const evaluateLicense = require("./licenseEvaluator");
const queryOsvBatch = require("./osvClient");

async function executeScan({ project, rawText, userId, fileName, sourceType }) {
  const { format, ecosystem, packages } = parseDependencyInput(rawText, fileName);
  const vulnMap = await queryOsvBatch(packages);

  const priorFindings = await Finding.find({
    projectId: project._id,
  }).sort({ updatedAt: -1 });

  const carryOver = new Map();
  for (const pf of priorFindings) {
    const k = `${pf.packageName}@${pf.installedVersion}::${pf.cveId || "LICENSE"}`;
    if (!carryOver.has(k)) {
      carryOver.set(k, {
        // still detected means it was not actually patched
        status: pf.status === "patched" ? "open" : pf.status,
        remediationNote: pf.remediationNote,
        updatedByName: pf.updatedByName,
        updatedByRole: pf.updatedByRole,
      });
    }
  }

  const severityCounts = { critical: 0, high: 0, medium: 0, low: 0 };
  let directCount = 0;
  let transitiveCount = 0;
  let licenseRiskCount = 0;
  let kevCount = 0;

  const scan = await Scan.create({
    projectId: project._id,
    scannedBy: userId || project.ownerId,
    sourceType: format === "cyclonedx" ? "cyclonedx" : sourceType || "upload",
    ecosystem,
    fileName: fileName || "package-lock.json",
    totalPackages: packages.length,
    rawSnapshot: rawText.length < 500000 ? rawText : "",
  });

  const findingDocs = [];
  for (const pkg of packages) {
    if (pkg.dependencyType === "direct") directCount++;
    else transitiveCount++;

    const licenseRisk = evaluateLicense(pkg.license, project.allowedLicenses);
    if (licenseRisk === "high") licenseRiskCount++;

    const key = `${pkg.ecosystem || "npm"}::${pkg.name}@${pkg.version}`;
    const vulns = vulnMap.get(key) || [];

    if (vulns.length === 0) {
      if (licenseRisk !== "low") {
        const prev = carryOver.get(`${pkg.name}@${pkg.version}::LICENSE`);
        findingDocs.push({
          scanId: scan._id,
          projectId: project._id,
          ecosystem: pkg.ecosystem || ecosystem,
          packageName: pkg.name,
          installedVersion: pkg.version,
          dependencyType: pkg.dependencyType,
          parentPackage: pkg.parentPackage,
          license: pkg.license,
          licenseRisk,
          severity: "none",
          advisorySummary: "License policy review required",
          status: prev ? prev.status : "open",
          remediationNote: prev ? prev.remediationNote : "",
          updatedByName: prev ? prev.updatedByName : "",
          updatedByRole: prev ? prev.updatedByRole : "",
        });
      }
    } else {
      for (const v of vulns) {
        if (severityCounts[v.severity] !== undefined) severityCounts[v.severity]++;
        if (v.isKev) kevCount++;
        const prev = carryOver.get(`${pkg.name}@${pkg.version}::${v.cveId}`);
        findingDocs.push({
          scanId: scan._id,
          projectId: project._id,
          ecosystem: pkg.ecosystem || ecosystem,
          packageName: pkg.name,
          installedVersion: pkg.version,
          dependencyType: pkg.dependencyType,
          parentPackage: pkg.parentPackage,
          license: pkg.license,
          licenseRisk,
          cveId: v.cveId,
          severity: v.severity,
          isKev: v.isKev || false,
          epssScore: v.epssScore || 0,
          advisorySummary: v.summary,
          fixedVersion: v.fixedVersion,
          status: prev ? prev.status : "open",
          remediationNote: prev ? prev.remediationNote : "",
          updatedByName: prev ? prev.updatedByName : "",
          updatedByRole: prev ? prev.updatedByRole : "",
        });
      }
    }
  }

  if (findingDocs.length > 0) {
    await Finding.insertMany(findingDocs);
  }

  scan.directCount = directCount;
  scan.transitiveCount = transitiveCount;
  scan.severityCounts = severityCounts;
  scan.licenseRiskCount = licenseRiskCount;
  scan.kevCount = kevCount;
  await scan.save();

  return { scan, findingsCount: findingDocs.length };
}

module.exports = executeScan;
