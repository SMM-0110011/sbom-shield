// CVSS 3.x base score, per the FIRST specification
const W = {
  AV: { N: 0.85, A: 0.62, L: 0.55, P: 0.2 },
  AC: { L: 0.77, H: 0.44 },
  UI: { N: 0.85, R: 0.62 },
  CIA: { H: 0.56, L: 0.22, N: 0 },
};

function cvss3Score(vector) {
  const m = Object.fromEntries(String(vector).split("/").map((p) => p.split(":")));
  const changed = m.S === "C";
  const pr = { N: 0.85, L: changed ? 0.68 : 0.62, H: changed ? 0.5 : 0.27 }[m.PR];
  const iss = 1 - (1 - W.CIA[m.C]) * (1 - W.CIA[m.I]) * (1 - W.CIA[m.A]);
  const impact = changed ? 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 : 6.42 * iss;
  const total = impact + 8.22 * W.AV[m.AV] * W.AC[m.AC] * pr * W.UI[m.UI];
  if (Number.isNaN(total)) return null;
  if (impact <= 0) return 0;
  return Math.ceil(Math.min(changed ? 1.08 * total : total, 10) * 10 - 1e-9) / 10;
}

// Returns null when the advisory carries no usable rating
function rateSeverity(vuln) {
  const label = String(vuln.database_specific?.severity || "").toUpperCase();
  const known = { CRITICAL: "critical", HIGH: "high", MODERATE: "medium", MEDIUM: "medium", LOW: "low" };
  if (known[label]) return known[label];

  const all = [...(vuln.severity || []), ...(vuln.affected || []).flatMap((a) => a.severity || [])];
  const scores = all.filter((s) => s.type === "CVSS_V3").map((s) => cvss3Score(s.score)).filter((n) => n !== null);
  if (!scores.length) return null;
  const score = Math.max(...scores);
  return score >= 9 ? "critical" : score >= 7 ? "high" : score >= 4 ? "medium" : "low";
}

module.exports = rateSeverity;
