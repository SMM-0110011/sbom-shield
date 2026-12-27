import { useState } from "react";
import { api } from "../api/client.js";

// Appears when rows are ticked: set one status on all of them at once
export default function BulkBar({ scanId, ids, onClear, onDone }) {
  const [status, setStatus] = useState("in_progress");
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState({ type: "", text: "" });

  async function apply() {
    setBusy(true);
    setMessage({ type: "", text: "" });
    try {
      const body = { ids, status };
      if (note.trim()) body.remediationNote = note.trim();
      const r = await api(`/scans/${scanId}/findings`, { method: "PATCH", body });
      const skipped = r.skipped?.length ? ` ${r.skipped.length} skipped: ${r.skipped[0].reason}.` : "";
      setMessage({ type: r.updated ? "success" : "error", text: `${r.updated} updated.${skipped}` });
      if (r.updated) onDone();
    } catch (err) {
      setMessage({ type: "error", text: err.message });
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="bulk-bar">
      <strong>{ids.length} selected</strong>
      <select aria-label="New status" value={status} onChange={(e) => setStatus(e.target.value)}>
        <option value="open">Open</option>
        <option value="in_progress">In Progress</option>
        <option value="patched">Patched</option>
        <option value="accepted_risk">Accepted Risk</option>
      </select>
      <input
        aria-label="Note for all selected"
        placeholder={status === "accepted_risk" ? "Reason (required, 10+ characters)" : "Note (optional)"}
        value={note}
        onChange={(e) => setNote(e.target.value)}
        maxLength={1000}
      />
      <button className="btn-primary btn-sm" onClick={apply} disabled={busy}>{busy ? "Saving..." : "Apply"}</button>
      <button className="btn-outline btn-sm" onClick={onClear}>Clear</button>
      {message.text && <span className={message.type === "success" ? "bulk-ok" : "bulk-err"} role="status">{message.text}</span>}
    </div>
  );
}
