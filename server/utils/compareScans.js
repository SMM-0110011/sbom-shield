// Compares two scans (base = older, target = newer): which packages were added, removed or changed
// version, and which vulnerabilities appeared or were fixed. Pure functions, no database access.
const pkgKey = (eco, name) => `${String(eco || "npm").toLowerCase()}::${name}`;
const vulnKey = (f) => `${pkgKey(f.ecosystem, f.packageName)}@${f.installedVersion}::${f.cveId}`;
const RANK = { critical: 0, high: 1, medium: 2, low: 3, none: 4 };
const bySeverity = (a, b) => (RANK[a.severity] ?? 4) - (RANK[b.severity] ?? 4) || a.packageName.localeCompare(b.packageName);
const brief = (f) => ({
  packageName: f.packageName, installedVersion: f.installedVersion, cveId: f.cveId,
  severity: f.severity, isKev: Boolean(f.isKev), fixedVersion: f.fixedVersion || "",
});

// Uses the stored package inventory when there is one (so clean packages count), else the findings
function packageMap(inventory, findings) {
  const map = new Map();
  if (Array.isArray(inventory) && inventory.length) {
    for (const c of inventory) {
      const k = pkgKey(c.ecosystem, c.name);
      if (!map.has(k)) map.set(k, { ecosystem: c.ecosystem || "npm", packageName: c.name, version: c.version });
    }
  } else {
    for (const f of findings) {
      const k = pkgKey(f.ecosystem, f.packageName);
      if (!map.has(k)) map.set(k, { ecosystem: f.ecosystem || "npm", packageName: f.packageName, version: f.installedVersion });
    }
  }
  return map;
}

function diffScans({ baseFindings = [], targetFindings = [], baseInventory = null, targetInventory = null, limit = 100 }) {
  const base = packageMap(baseInventory, baseFindings);
  const target = packageMap(targetInventory, targetFindings);
  const addedPackages = [];
  const upgradedPackages = [];
  const removedPackages = [];
  for (const [k, t] of target) {
    const b = base.get(k);
    if (!b) addedPackages.push(t);
    else if (b.version !== t.version) {
      upgradedPackages.push({ ecosystem: t.ecosystem, packageName: t.packageName, fromVersion: b.version, toVersion: t.version });
    }
  }
  for (const [k, b] of base) if (!target.has(k)) removedPackages.push(b);

  const baseVulns = new Map(baseFindings.filter((f) => f.cveId).map((f) => [vulnKey(f), f]));
  const targetVulns = new Map(targetFindings.filter((f) => f.cveId).map((f) => [vulnKey(f), f]));
  const addedVulns = [...targetVulns].filter(([k]) => !baseVulns.has(k)).map(([, f]) => f).sort(bySeverity);
  const resolvedVulns = [...baseVulns].filter(([k]) => !targetVulns.has(k)).map(([, f]) => f).sort(bySeverity);

  const cut = (arr) => arr.slice(0, limit);
  return {
    summary: {
      addedPackages: addedPackages.length,
      removedPackages: removedPackages.length,
      upgradedPackages: upgradedPackages.length,
      addedVulns: addedVulns.length,
      resolvedVulns: resolvedVulns.length,
    },
    addedPackages: cut(addedPackages),
    removedPackages: cut(removedPackages),
    upgradedPackages: cut(upgradedPackages),
    addedVulns: cut(addedVulns).map(brief),
    resolvedVulns: cut(resolvedVulns).map(brief),
    truncated: [addedPackages, removedPackages, upgradedPackages, addedVulns, resolvedVulns].some((a) => a.length > limit),
  };
}

module.exports = { diffScans, packageMap };
