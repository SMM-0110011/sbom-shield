import { useState, useEffect } from "react";
import { FixSteps } from "../Help.jsx";
import { useAuth } from "../context/AuthContext.jsx";

export default function FindingDrawer({ finding, onClose, onUpdated }) {
  const { authHeaders } = useAuth();
  const [status, setStatus] = useState(finding?.status || "open");
  const [note, setNote] = useState(finding?.remediationNote || "");
  const [repoUrl, setRepoUrl] = useState("");
  const [githubToken, setGithubToken] = useState("");
  const [saving, setSaving] = useState(false);
  const [creatingPr, setCreatingPr] = useState(false);
  const [error, setError] = useState("");
  const [success, setSuccess] = useState("");

  useEffect(() => {
    setStatus(finding?.status || "open");
    setNote(finding?.remediationNote || "");
    setError("");
    setSuccess("");
  }, [finding]);

  if (!finding) return null;

  async function saveTriage(e) {
    e.preventDefault();
    setSaving(true);
    setError("");
    setSuccess("");
    try {
      const res = await fetch(`/api/findings/${finding._id}`, {
        method: "PATCH",
        headers: authHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify({ status, remediationNote: note }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        setError(data.error || "Failed to update finding");
        return;
      }
      setSuccess("Finding updated and logged.");
      onUpdated(data);
    } catch {
      setError("Network error while saving.");
    } finally {
      setSaving(false);
    }
  }

  async function handleCreatePr(e) {
    e.preventDefault();
    setCreatingPr(true);
    setError("");
    setSuccess("");
    try {
      const res = await fetch(`/api/findings/${finding._id}/create-pr`, {
        method: "POST",
        headers: authHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify({ repoUrl, githubToken }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        setError(data.error || "PR creation failed");
        return;
      }
      setSuccess("Pull request created on GitHub.");
      onUpdated(data.finding);
    } catch {
      setError("Network error creating PR.");
    } finally {
      setCreatingPr(false);
    }
  }

  return (
    <div className="drawer-backdrop" onClick={onClose}>
      <aside className="drawer" onClick={(e) => e.stopPropagation()}>
        <div className="drawer-header">
          <div>
            <h3>{finding.packageName}@{finding.installedVersion}</h3>
            <p className="muted small">{finding.cveId || "License Risk"} · {finding.ecosystem}</p>
          </div>
          <button className="btn-outline" onClick={onClose}>Close</button>
        </div>

        <p>{finding.advisorySummary || "No advisory summary available."}</p>

        {error && <div className="alert alert-error">{error}</div>}
        {success && <div className="alert alert-success">{success}</div>}

        <form onSubmit={saveTriage} className="stack-form">
          <label className="field">
            <span>Triage Status</span>
            <select value={status} onChange={(e) => setStatus(e.target.value)}>
              <option value="open">Open</option>
              <option value="in_progress">In Progress</option>
              <option value="patched">Patched</option>
              <option value="accepted_risk">Accepted Risk (Owner/Lead for Critical &amp; High)</option>
            </select>
          </label>
          <label className="field">
            <span>Remediation Note</span>
            <textarea
              rows={3}
              value={note}
              onChange={(e) => setNote(e.target.value)}
              placeholder="Document patch plan, workaround, or justification..."
            />
          </label>
          <button type="submit" className="btn-primary" disabled={saving}>
            {saving ? "Saving..." : "Save Triage"}
          </button>
        </form>

        <FixSteps finding={finding} />

        {finding.dependencyType === "direct" && finding.fixedVersion && (
          <form onSubmit={handleCreatePr} className="stack-form" style={{ marginTop: 14 }}>
            <h4>Auto-Create GitHub Remediation PR</h4>
            <input
              type="url"
              placeholder="https://github.com/owner/repo"
              value={repoUrl}
              onChange={(e) => setRepoUrl(e.target.value)}
            />
            <input
              type="password"
              placeholder="GitHub Personal Access Token"
              value={githubToken}
              onChange={(e) => setGithubToken(e.target.value)}
            />
            <button type="submit" className="btn-outline" disabled={creatingPr}>
              {creatingPr ? "Creating PR..." : `Open PR -> ${finding.fixedVersion}`}
            </button>
          </form>
        )}
      </aside>
    </div>
  );
}
