import { useEffect, useState } from "react";
import { api } from "./api/client.js";

export default function Activity({ projectId, refreshKey }) {
  const [items, setItems] = useState(null);
  useEffect(() => {
    let cancelled = false;
    api(`/projects/${projectId}/activity`)
      .then((list) => !cancelled && setItems(list))
      .catch(() => !cancelled && setItems([]));
    return () => {
      cancelled = true;
    };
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
