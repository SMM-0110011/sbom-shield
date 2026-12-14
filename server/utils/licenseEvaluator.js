const HIGH_RISK = ["GPL-3.0", "AGPL-3.0", "GPL-2.0", "UNLICENSED", "UNKNOWN"];
const MEDIUM_RISK = ["LGPL-2.1", "LGPL-3.0", "MPL-2.0", "EPL-2.0"];

function evaluateLicense(licenseStr, allowedLicenses = []) {
  const normalized = (licenseStr || "UNKNOWN").trim();
  if (allowedLicenses.map((l) => l.toUpperCase()).includes(normalized.toUpperCase())) {
    return "low";
  }
  if (HIGH_RISK.some((l) => normalized.toUpperCase().includes(l))) return "high";
  if (MEDIUM_RISK.some((l) => normalized.toUpperCase().includes(l))) return "medium";
  return "medium";
}

module.exports = evaluateLicense;
