const HIGH = /^(A?GPL-|UNLICENSED$)/;

function evaluateLicense(licenseStr, allowedLicenses = []) {
  const allowed = new Set(allowedLicenses.map((l) => l.toUpperCase()));
  const text = String(licenseStr || "UNKNOWN").toUpperCase().replace(/[()]/g, "").trim();
  // "A OR B": you may choose either, so take the best. "A AND B": all apply.
  const rank = (id) => (allowed.has(id) ? 0 : HIGH.test(id) ? 2 : 1);
  const best = Math.min(...text.split(/\s+OR\s+/).map((c) => Math.max(...c.split(/\s+AND\s+/).map(rank))));
  return ["low", "medium", "high"][best];
}

module.exports = evaluateLicense;
