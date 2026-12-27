export default function KpiCards({ scan }) {
  const c = scan.severityCounts || {};
  return (
    <section className="kpi-grid">
      {scan.posture && (
        <div className={`kpi-card posture grade-${scan.posture.grade}`} title="Deterministic score from severity, KEV and license counts">
          <span className="muted small">Security Score</span>
          <strong>{scan.posture.grade} <span className="small">{scan.posture.score}/100</span></strong>
        </div>
      )}
      <div className="kpi-card"><span className="muted small">Total Packages</span><strong>{scan.totalPackages}</strong></div>
      <div className="kpi-card critical"><span className="muted small">Critical CVEs</span><strong>{c.critical || 0}</strong></div>
      <div className="kpi-card high"><span className="muted small">High CVEs</span><strong>{c.high || 0}</strong></div>
      <div className="kpi-card kev"><span className="muted small">CISA KEV</span><strong>{scan.kevCount || 0}</strong></div>
      <div className="kpi-card"><span className="muted small">License Risks</span><strong>{scan.licenseRiskCount || 0}</strong></div>
    </section>
  );
}
