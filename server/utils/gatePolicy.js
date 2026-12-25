// The CI gate decides whether a build may continue. Each project chooses which findings block it.
const DEFAULT_GATE_POLICY = { failOnCritical: true, failOnHigh: false, failOnKev: true, failOnLicense: true };
const POLICY_KEYS = Object.keys(DEFAULT_GATE_POLICY);

// Keeps only known keys and forces real booleans; anything missing falls back to the default
function normalizeGatePolicy(input = {}) {
  const src = input && typeof input.toObject === "function" ? input.toObject() : input || {};
  const out = {};
  for (const k of POLICY_KEYS) out[k] = typeof src[k] === "boolean" ? src[k] : DEFAULT_GATE_POLICY[k];
  return out;
}

function evaluateGate(scan, policy) {
  const p = normalizeGatePolicy(policy);
  const sev = scan.severityCounts || {};
  const reasons = [];
  if (p.failOnCritical && sev.critical > 0) reasons.push(`${sev.critical} critical CVEs`);
  if (p.failOnHigh && sev.high > 0) reasons.push(`${sev.high} high CVEs`);
  if (p.failOnKev && scan.kevCount > 0) reasons.push(`${scan.kevCount} known-exploited (CISA KEV)`);
  if (p.failOnLicense && scan.licenseRiskCount > 0) reasons.push(`${scan.licenseRiskCount} high-risk licenses`);
  return { failed: reasons.length > 0, reasons, policy: p };
}

module.exports = { DEFAULT_GATE_POLICY, POLICY_KEYS, normalizeGatePolicy, evaluateGate };
