import { useEffect, useState } from "react";

export default function Activity({ projectId, headers, refreshKey }) {
  const [items, setItems] = useState(null);
  useEffect(() => {
    fetch(`/api/projects/${projectId}/activity`, { headers })
      .then((r) => (r.ok ? r.json() : []))
      .then(setItems)
      .catch(() => setItems([]));
  }, [projectId, refreshKey]);
  return (
    <details>
      <summary>Activity log (Security Lead only)</summary>
      {items?.length === 0 && <p className="muted">Nothing recorded yet.</p>}
      {items?.map((a) => (
        <p key={a._id} className="sub">
          {new Date(a.createdAt).toLocaleString()} · <strong>{a.userName}</strong> ({a.role}) {a.action}
          {a.detail ? `: ${a.detail}` : ""}
        </p>
      ))}
    </details>
  );
}
