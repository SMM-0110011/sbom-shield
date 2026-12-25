import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";

export default function SeverityChart({ counts = {} }) {
  const data = [
    { name: "Critical", count: counts.critical || 0 },
    { name: "High", count: counts.high || 0 },
    { name: "Medium", count: counts.medium || 0 },
    { name: "Low", count: counts.low || 0 },
  ];
  return (
    <section className="card chart-card">
      <h3>Vulnerability Breakdown</h3>
      <div style={{ width: "100%", height: 220 }}>
        <ResponsiveContainer>
          <BarChart data={data}>
            <CartesianGrid strokeDasharray="3 3" opacity={0.25} />
            <XAxis dataKey="name" />
            <YAxis allowDecimals={false} />
            <Tooltip />
            <Bar dataKey="count" fill="var(--accent)" radius={[6, 6, 0, 0]} />
          </BarChart>
        </ResponsiveContainer>
      </div>
    </section>
  );
}
