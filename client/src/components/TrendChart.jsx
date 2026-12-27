import { useEffect, useState } from "react";
import { CartesianGrid, Legend, Line, LineChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { api } from "../api/client.js";

// Critical and High counts over the last scans of one file
export default function TrendChart({ projectId, fileName, refreshKey }) {
  const [points, setPoints] = useState([]);

  useEffect(() => {
    let cancelled = false;
    api(`/projects/${projectId}/trend?file=${encodeURIComponent(fileName)}`)
      .then((d) => !cancelled && setPoints(d.points || []))
      .catch(() => !cancelled && setPoints([]));
    return () => {
      cancelled = true;
    };
  }, [projectId, fileName, refreshKey]);

  const data = points.map((p) => ({ ...p, label: new Date(p.scannedAt).toLocaleDateString() }));
  return (
    <section className="card chart-card">
      <h3>Risk over time <span className="muted small">({fileName})</span></h3>
      {data.length < 2 ? (
        <p className="muted">Scan this file at least twice to see how risk changes over time.</p>
      ) : (
        <div style={{ width: "100%", height: 220 }}>
          <ResponsiveContainer>
            <LineChart data={data}>
              <CartesianGrid strokeDasharray="3 3" opacity={0.25} />
              <XAxis dataKey="label" />
              <YAxis allowDecimals={false} />
              <Tooltip />
              <Legend />
              <Line type="monotone" dataKey="critical" name="Critical" stroke="var(--danger)" strokeWidth={2} dot />
              <Line type="monotone" dataKey="high" name="High" stroke="var(--warn)" strokeWidth={2} dot />
            </LineChart>
          </ResponsiveContainer>
        </div>
      )}
    </section>
  );
}
