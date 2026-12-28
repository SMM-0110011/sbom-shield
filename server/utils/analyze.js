const crypto = require("crypto");
const evaluateLicense = require("./licenseEvaluator");

const SEVERITY_RANK = { critical: 4, high: 3, medium: 2, low: 1, none: 0 };

const findingKey = (ecosystem, name, version, cveId) =>
  `${ecosystem || "npm"}::${name}@${version}::${cveId || "LICENSE"}`;

// Decides whether a scan passes the project's CI quality gate.
// Findings with an approved exception (accepted_risk) are skipped unless the project says otherwise.
function evaluateGate(findings, policy = {}) {
  const threshold = policy.gateSeverity || "critical";
  const ignoreAccepted = policy.gateIgnoreAccepted !== false;
  const considered = findings.filter((f) => !(ignoreAccepted && f.status === "accepted_risk"));

  // "none" turns the severity rule off; KEV and license rules can each be switched off too
  const severe = threshold === "none" ? [] : considered.filter((f) => f.cveId && SEVERITY_RANK[f.severity] >= SEVERITY_RANK[threshold]);
  const kev = policy.gateFailOnKev === false ? [] : considered.filter((f) => f.isKev);
  const licensePkgs = new Set(
    (policy.gateFailOnLicense === false ? [] : considered).filter((f) => f.licenseRisk === "high").map((f) => `${f.ecosystem}::${f.packageName}@${f.installedVersion}`)
  );

  const reasons = [];
  if (severe.length) reasons.push(`${severe.length} ${threshold}-or-higher vulnerabilit${severe.length === 1 ? "y" : "ies"}`);
  if (kev.length) reasons.push(`${kev.length} known-exploited (CISA KEV) finding${kev.length === 1 ? "" : "s"}`);
  if (licensePkgs.size) reasons.push(`${licensePkgs.size} package${licensePkgs.size === 1 ? "" : "s"} with a high-risk license`);
  return {
    passed: reasons.length === 0,
    reasons,
    policy: { severity: threshold, failOnKev: policy.gateFailOnKev !== false, failOnLicense: policy.gateFailOnLicense !== false, ignoreAccepted },
  };
}

// Pure function: turns parsed packages + OSV results + the previous scan's findings into everything
// that gets saved. It never touches the database, which keeps it easy to test.
function analyze({ packages, vulnMap, allowedLicenses = [], prevFindings = null, policy = {}, ecosystem = "npm" }) {
  const prevByKey = new Map();
  for (const pf of prevFindings || []) {
    prevByKey.set(findingKey(pf.ecosystem, pf.packageName, pf.installedVersion, pf.cveId), pf);
  }

  const severityCounts = { critical: 0, high: 0, medium: 0, low: 0 };
  let noRiskCount = 0; // packages with no known CVE and an acceptable license
  let directCount = 0;
  let transitiveCount = 0;
  let licenseRiskCount = 0;
  let kevCount = 0;
  const findings = [];
  const inventory = [];

  function carry(key, base) {
    const prev = prevByKey.get(key);
    const doc = { ...base, status: "open", remediationNote: "", updatedByName: "", updatedByRole: "", prUrl: "" };
    if (!prev) return doc;
    doc.remediationNote = prev.remediationNote || "";
    doc.updatedByName = prev.updatedByName || "";
    doc.updatedByRole = prev.updatedByRole || "";
    doc.prUrl = prev.prUrl || "";
    if (prev.status === "patched") {
      // still detected, so it was not actually fixed
      doc.status = "open";
      const note = "[auto] Re-opened: still detected after being marked patched.";
      doc.remediationNote = doc.remediationNote ? `${doc.remediationNote}\n${note}`.slice(0, 1000) : note;
    } else {
      doc.status = prev.status;
    }
    return doc;
  }

  for (const pkg of packages) {
    const eco = pkg.ecosystem || ecosystem;
    if (pkg.dependencyType === "direct") directCount++;
    else transitiveCount++;

    const licenseRisk = evaluateLicense(pkg.license, allowedLicenses);
    if (licenseRisk === "high") licenseRiskCount++;
    inventory.push({
      name: pkg.name,
      version: pkg.version,
      ecosystem: eco,
      dependencyType: pkg.dependencyType,
      parentPackage: pkg.parentPackage || "",
      license: pkg.license,
      licenseRisk,
    });

    const vulns = vulnMap.get(`${eco}::${pkg.name}@${pkg.version}`) || [];
    const common = {
      ecosystem: eco,
      packageName: pkg.name,
      installedVersion: pkg.version,
      dependencyType: pkg.dependencyType,
      parentPackage: pkg.parentPackage || "",
      license: pkg.license,
      licenseRisk,
    };

    if (vulns.length === 0) {
      if (licenseRisk === "low") noRiskCount++;
      if (licenseRisk !== "low") {
        findings.push(
          carry(findingKey(eco, pkg.name, pkg.version, null), {
            ...common,
            cveId: null,
            severity: "none",
            advisorySummary: "License policy review required",
          })
        );
      }
      continue;
    }
    for (const v of vulns) {
      if (severityCounts[v.severity] !== undefined) severityCounts[v.severity]++;
      if (v.isKev) kevCount++;
      findings.push(
        carry(findingKey(eco, pkg.name, pkg.version, v.cveId), {
          ...common,
          cveId: v.cveId,
          severity: v.severity,
          isKev: Boolean(v.isKev),
          epssScore: v.epssScore || 0,
          advisorySummary: v.summary,
          fixedVersion: v.fixedVersion || "",
        })
      );
    }
  }

  const keys = findings.map((f) => `${findingKey(f.ecosystem, f.packageName, f.installedVersion, f.cveId)}|${f.severity}|${f.isKev ? 1 : 0}`).sort();
  const signature = crypto.createHash("sha256").update(`${packages.length}\n${keys.join("\n")}`).digest("hex");

  let diff = null;
  if (prevFindings) {
    const currentKeys = new Set(findings.map((f) => findingKey(f.ecosystem, f.packageName, f.installedVersion, f.cveId)));
    const fresh = findings.filter((f) => !prevByKey.has(findingKey(f.ecosystem, f.packageName, f.installedVersion, f.cveId)));
    let resolved = 0;
    for (const k of prevByKey.keys()) if (!currentKeys.has(k)) resolved++;
    diff = {
      newCount: fresh.length,
      resolvedCount: resolved,
      unchangedCount: findings.length - fresh.length,
      newAlerts: fresh
        .filter((f) => f.severity === "critical" || f.isKev)
        .slice(0, 20)
        .map((f) => ({ packageName: f.packageName, cveId: f.cveId, severity: f.severity, isKev: Boolean(f.isKev) })),
    };
  }

  return {
    findings,
    inventory,
    signature,
    diff,
    gate: evaluateGate(findings, policy),
    summary: {
      totalPackages: packages.length,
      directCount,
      transitiveCount,
      severityCounts,
      noRiskCount,
      licenseRiskCount,
      kevCount,
    },
  };
}

module.exports = { analyze, evaluateGate, findingKey, SEVERITY_RANK };
