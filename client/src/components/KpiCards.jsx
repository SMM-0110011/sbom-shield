export default function KpiCards({ scan }) {
  const c = scan.severityCounts || {};
  return (
    <section className="kpi-grid">
      <div className="kpi-card"><span className="muted small">Total Packages</span><strong>{scan.totalPackages}</strong></div>
      <div className="kpi-card critical"><span className="muted small">Critical CVEs</span><strong>{c.critical || 0}</strong></div>
      <div className="kpi-card high"><span className="muted small">High CVEs</span><strong>{c.high || 0}</strong></div>
      <div className="kpi-card kev"><span className="muted small">CISA KEV</span><strong>{scan.kevCount || 0}</strong></div>
      <div className="kpi-card"><span className="muted small">License Risks</span><strong>{scan.licenseRiskCount || 0}</strong></div>
    </section>
  );
}
