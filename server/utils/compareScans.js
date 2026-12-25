// Identity of a finding across two scans: the same package version with the same CVE (or license issue)
function findingKey(f) {
  return `${f.packageName}@${f.installedVersion}::${f.cveId || `license:${f.license || "unknown"}`}`;
}

const RANK = { critical: 0, high: 1, medium: 2, low: 3, none: 4 };
const bySeverity = (a, b) => (RANK[a.severity] ?? 4) - (RANK[b.severity] ?? 4) || a.packageName.localeCompare(b.packageName);
const brief = (f) => ({ packageName: f.packageName, installedVersion: f.installedVersion, cveId: f.cveId || null, severity: f.severity, isKev: Boolean(f.isKev), license: f.license || "" });

// current = newer scan, baseline = older scan.
// added = present now but not before; resolved = present before but gone now.
function diffFindings(current, baseline, limit = 50) {
  const before = new Map(baseline.map((f) => [findingKey(f), f]));
  const now = new Map(current.map((f) => [findingKey(f), f]));
  const added = [...now].filter(([k]) => !before.has(k)).map(([, f]) => f);
  const resolved = [...before].filter(([k]) => !now.has(k)).map(([, f]) => f);
  const unchanged = [...now.keys()].filter((k) => before.has(k)).length;
  return {
    summary: { added: added.length, resolved: resolved.length, unchanged },
    added: added.sort(bySeverity).slice(0, limit).map(brief),
    resolved: resolved.sort(bySeverity).slice(0, limit).map(brief),
  };
}

module.exports = { findingKey, diffFindings };
