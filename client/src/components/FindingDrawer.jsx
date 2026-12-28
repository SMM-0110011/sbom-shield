import { useState, useEffect } from "react";
import { FixSteps } from "../Help.jsx";
import { api } from "../api/client.js";
import IntelExplainer from "./IntelExplainer.jsx";

export default function FindingDrawer({ finding, onClose, onUpdated }) {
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
      const data = await api(`/findings/${finding._id}`, { method: "PATCH", body: { status, remediationNote: note } });
      setSuccess("Finding updated and logged.");
      onUpdated(data);
    } catch (err) {
      setError(err.message);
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
      const data = await api(`/findings/${finding._id}/create-pr`, { method: "POST", body: { repoUrl, githubToken } });
      setGithubToken("");
      setSuccess("Pull request created on GitHub.");
      onUpdated(data.finding);
    } catch (err) {
      setError(err.message);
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

        <IntelExplainer finding={finding} />

        {error && <div className="alert alert-error">{error}</div>}
        {success && <div className="alert alert-success">{success}</div>}

        <form onSubmit={saveTriage} className="stack-form">
          <label className="field">
            <span>Triage Status</span>
            <select value={status} onChange={(e) => setStatus(e.target.value)}>
              <option value="open">Open</option>
              <option value="in_progress">In Progress</option>
              <option value="patched">Patched</option>
              <option value="accepted_risk">Accepted Risk (Security Lead for Critical &amp; High)</option>
            </select>
          </label>
          <label className="field">
            <span>Remediation Note</span>
            <textarea
              rows={3}
              value={note}
              onChange={(e) => setNote(e.target.value)}
              placeholder="Patch plan, workaround, or justification (required for accepted risk on Critical/High)..."
            />
          </label>
          <button type="submit" className="btn-primary" disabled={saving}>
            {saving ? "Saving..." : "Save Triage"}
          </button>
        </form>

        <FixSteps finding={finding} />

        {finding.dependencyType === "direct" && finding.ecosystem === "npm" && finding.fixedVersion && (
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
              placeholder="GitHub token (used once, never stored)" autoComplete="off"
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
