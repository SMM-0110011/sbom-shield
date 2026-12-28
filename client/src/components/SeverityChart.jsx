import { Bar, BarChart, Cell, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";

export default function SeverityChart({ counts = {}, noRisk = null }) {
  const data = [
    ...(noRisk === null || noRisk === undefined ? [] : [{ name: "No risk", count: noRisk, color: "#16a34a" }]),
    { name: "Critical", count: counts.critical || 0, color: "#b91c1c" },
    { name: "High", count: counts.high || 0, color: "#ea580c" },
    { name: "Medium", count: counts.medium || 0, color: "#ca8a04" },
    { name: "Low", count: counts.low || 0, color: "#2563eb" },
  ];
  return (
    <section className="card chart-card">
      <h3>Vulnerability Breakdown</h3>
      <p className="muted small" style={{ margin: "0 0 6px" }}>Bars are CVEs by severity; <strong>No risk</strong> is packages with no known CVE and an acceptable license.</p>
      <div style={{ width: "100%", height: 220 }}>
        <ResponsiveContainer>
          <BarChart data={data}>
            <CartesianGrid strokeDasharray="3 3" opacity={0.25} />
            <XAxis dataKey="name" />
            <YAxis allowDecimals={false} />
            <Tooltip />
            <Bar dataKey="count" radius={[6, 6, 0, 0]}>{data.map((d) => <Cell key={d.name} fill={d.color} />)}</Bar>
          </BarChart>
        </ResponsiveContainer>
      </div>
    </section>
  );
}
