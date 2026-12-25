import { BarChart, Bar, XAxis, YAxis, Tooltip, ResponsiveContainer, CartesianGrid } from "recharts";

export default function ScanSummary({ scan }) {
  const sev = scan.severityCounts || {};
  const chartData = [
    { name: "Critical", count: sev.critical || 0 },
    { name: "High", count: sev.high || 0 },
    { name: "Medium", count: sev.medium || 0 },
    { name: "Low", count: sev.low || 0 },
  ];
  const tiles = [
    { label: "Total Packages", value: scan.totalPackages, cls: "" },
    { label: "Critical CVEs", value: sev.critical || 0, cls: "critical" },
    { label: "High CVEs", value: sev.high || 0, cls: "high" },
    { label: "CISA KEV", value: scan.kevCount || 0, cls: "kev" },
    { label: "License Risks", value: scan.licenseRiskCount || 0, cls: "" },
  ];
  return (
    <>
      <section className="kpi-grid">
        {tiles.map((t) => (
          <div key={t.label} className={`kpi-card ${t.cls}`}>
            <span className="muted small">{t.label}</span>
            <strong>{t.value}</strong>
          </div>
        ))}
      </section>
      <section className="card chart-card">
        <h3>Vulnerability Breakdown</h3>
        <div style={{ width: "100%", height: 220 }}>
          <ResponsiveContainer>
            <BarChart data={chartData}>
              <CartesianGrid strokeDasharray="3 3" opacity={0.25} />
              <XAxis dataKey="name" />
              <YAxis allowDecimals={false} />
              <Tooltip />
              <Bar dataKey="count" fill="var(--accent)" radius={[6, 6, 0, 0]} />
            </BarChart>
          </ResponsiveContainer>
        </div>
      </section>
    </>
  );
}
