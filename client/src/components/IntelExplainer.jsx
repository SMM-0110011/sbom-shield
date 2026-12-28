// Explains every number and badge shown under "CVE / Intel" in plain words
const SEVERITY_TEXT = {
  critical: "Critical (CVSS 9.0 to 10.0): easy to abuse and the damage is severe. Fix first.",
  high: "High (CVSS 7.0 to 8.9): serious weakness. Fix in the current sprint.",
  medium: "Medium (CVSS 4.0 to 6.9): needs particular conditions to be abused. Plan the fix.",
  low: "Low (CVSS 0.1 to 3.9): limited impact. Fix when convenient.",
  none: "No CVE here. This row is a license-policy review, not a vulnerability.",
};

function epssBand(p) {
  if (p >= 50) return "very likely to be exploited soon";
  if (p >= 10) return "a real chance of exploitation";
  if (p >= 1) return "a small chance of exploitation";
  return "unlikely to be exploited in the next 30 days";
}

export default function IntelExplainer({ finding }) {
  const epss = Number(finding.epssScore) || 0;
  return (
    <section className="intel-box" aria-label="What the CVE and intel numbers mean">
      <h4>What these numbers mean</h4>
      <dl className="intel-list">
        <dt>CVE ID <code>{finding.cveId || "none"}</code></dt>
        <dd>
          {finding.cveId
            ? <>The public catalogue number of this weakness: <code>CVE-YEAR-NUMBER</code>. Search it on nvd.nist.gov for the full advisory.</>
            : "This finding has no CVE. It comes from the license policy."}
        </dd>

        <dt>Severity <span className={`badge sev-${finding.severity}`}>{finding.severity}</span></dt>
        <dd>{SEVERITY_TEXT[finding.severity] || SEVERITY_TEXT.none} It says how bad the flaw is, not how likely an attack is.</dd>

        <dt>EPSS <span className="badge badge-epss">{epss > 0 ? `${epss.toFixed(1)}%` : "0%"}</span></dt>
        <dd>
          Exploit Prediction Scoring System (FIRST.org). It is the estimated chance, from 0% to 100%, that this CVE is
          exploited in the wild <strong>within the next 30 days</strong>. {epss > 0
            ? <>At {epss.toFixed(1)}% it is {epssBand(epss)}.</>
            : "No score was found (a new CVE or the EPSS service was unreachable), so treat it as unknown, not as safe."}
          {" "}Rule of thumb: under 1% low, 1 to 10% watch, over 10% act soon.
        </dd>

        <dt>CISA KEV {finding.isKev ? <span className="badge badge-kev">CISA KEV</span> : <span className="badge">not listed</span>}</dt>
        <dd>
          {finding.isKev
            ? "On the US CISA Known Exploited Vulnerabilities list: attackers are using it right now. Treat it as urgent whatever the severity."
            : "Not on the CISA list of flaws known to be exploited. That does not mean safe, only that no confirmed attacks were reported."}
        </dd>

        <dt>Fixed version <code>{finding.fixedVersion || "none"}</code></dt>
        <dd>{finding.fixedVersion ? "The first release that removes this flaw. Upgrade to it or later." : "No fixed release is known. Look for a replacement package or record a reason under Accepted Risk."}</dd>
      </dl>
      <p className="muted small">Priority order used by the table: CISA KEV first, then severity, then EPSS.</p>
    </section>
  );
}
