const nums = (v) => String(v).replace(/^v/i, "").split(/[.+-]/).map((p) => parseInt(p, 10) || 0);

function compareVersions(a, b) {
  const x = nums(a);
  const y = nums(b);
  for (let i = 0; i < Math.max(x.length, y.length); i++) {
    const d = (x[i] || 0) - (y[i] || 0);
    if (d) return d;
  }
  return 0;
}

// Pick the smallest fixed version above the installed one, preferring the same major version
function extractFixedVersion(vuln, pkgName, installed) {
  const fixes = [];
  for (const aff of vuln.affected || []) {
    if (aff.package?.name !== pkgName) continue;
    for (const range of aff.ranges || []) {
      for (const evt of range.events || []) if (evt.fixed) fixes.push(evt.fixed);
    }
  }
  const newer = installed ? fixes.filter((f) => compareVersions(f, installed) > 0) : fixes;
  const sameMajor = installed ? newer.filter((f) => nums(f)[0] === nums(installed)[0]) : newer;
  const pool = sameMajor.length ? sameMajor : newer;
  return pool.sort(compareVersions)[0] || "";
}

module.exports = { extractFixedVersion, compareVersions };
