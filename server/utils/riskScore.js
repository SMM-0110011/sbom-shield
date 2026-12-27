// A single 0-100 number (and letter) that summarises how risky a scan or a portfolio is.
// Deterministic: the same counts always give the same score. It is a quick signal, not a replacement for the findings.
const WEIGHTS = { critical: 18, high: 8, medium: 3, low: 1, kev: 12, licenseRisk: 6 };

function computePostureScore({ critical = 0, high = 0, medium = 0, low = 0, kev = 0, licenseRisk = 0 } = {}) {
  const n = (v) => Math.max(0, Number(v) || 0);
  const penalty =
    n(critical) * WEIGHTS.critical + n(high) * WEIGHTS.high + n(medium) * WEIGHTS.medium +
    n(low) * WEIGHTS.low + n(kev) * WEIGHTS.kev + n(licenseRisk) * WEIGHTS.licenseRisk;
  const score = Math.max(0, Math.min(100, Math.round(100 - penalty)));
  const grade = score >= 90 ? "A" : score >= 80 ? "B" : score >= 65 ? "C" : score >= 50 ? "D" : "F";
  return { score, grade, penalty };
}

function postureForScan(scan) {
  const c = scan.severityCounts || {};
  return computePostureScore({
    critical: c.critical, high: c.high, medium: c.medium, low: c.low,
    kev: scan.kevCount, licenseRisk: scan.licenseRiskCount,
  });
}

module.exports = { computePostureScore, postureForScan, WEIGHTS };
