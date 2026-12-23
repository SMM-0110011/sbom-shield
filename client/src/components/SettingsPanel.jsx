import { useEffect, useState } from "react";
import Activity from "../Activity.jsx";
import { useAuth } from "../context/AuthContext.jsx";
import { EmptyState } from "./LoadingState.jsx";

export default function SettingsPanel({ project, onProjectUpdated, onProjectDeleted }) {
  const { authHeaders, user } = useAuth();
  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const [policyText, setPolicyText] = useState("");
  const [webhookUrl, setWebhookUrl] = useState("");
  const [autoMonitor, setAutoMonitor] = useState(false);
  const [inviteEmail, setInviteEmail] = useState("");
  const [inviteRole, setInviteRole] = useState("developer");
  const [message, setMessage] = useState("");
  const [error, setError] = useState("");
  const [activityKey, setActivityKey] = useState(0);
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    if (!project) return;
    setName(project.name || "");
    setDescription(project.description || "");
    setPolicyText((project.allowedLicenses || []).join(", "));
    setWebhookUrl(project.webhookUrl || "");
    setAutoMonitor(Boolean(project.autoMonitor));
    setMessage("");
    setError("");
  }, [project]);

  if (!project) {
    return (
      <EmptyState
        title="No project selected"
        description="Create or select a project from the Dashboard to manage policy, team members, and CI keys."
      />
    );
  }

  const isOwner = String(project.ownerId) === String(user?.id);
  const myMember = (project.members || []).find((m) => String(m.userId) === String(user?.id));
  const isAdmin = isOwner || myMember?.role === "security_lead";

  async function savePolicy(e) {
    e.preventDefault();
    setSaving(true);
    setError("");
    setMessage("");
    try {
      const allowedLicenses = policyText.split(",").map((s) => s.trim()).filter(Boolean);
      const res = await fetch(`/api/projects/${project._id}`, {
        method: "PUT",
        headers: authHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify({ name, description, allowedLicenses, webhookUrl, autoMonitor }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        setError(data.error || "Could not save project settings");
        return;
      }
      onProjectUpdated(data);
      setActivityKey((k) => k + 1);
      setMessage("Project settings updated.");
    } catch {
      setError("Network error saving settings.");
    } finally {
      setSaving(false);
    }
  }

  async function handleInvite(e) {
    e.preventDefault();
    setError("");
    setMessage("");
    if (!inviteEmail.trim()) {
      setError("Please enter an email address to invite.");
      return;
    }
    const res = await fetch(`/api/projects/${project._id}/members`, {
      method: "POST",
      headers: authHeaders({ "Content-Type": "application/json" }),
      body: JSON.stringify({ email: inviteEmail.trim(), role: inviteRole }),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      setError(data.error || "Invite failed");
      return;
    }
    onProjectUpdated(data);
    setInviteEmail("");
    setActivityKey((k) => k + 1);
    setMessage("Team member updated.");
  }

  async function handleRemoveMember(memberId) {
    setError("");
    setMessage("");
    const res = await fetch(`/api/projects/${project._id}/members/${memberId}`, {
      method: "DELETE",
      headers: authHeaders(),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      setError(data.error || "Failed to remove member");
      return;
    }
    onProjectUpdated(data);
    setActivityKey((k) => k + 1);
    setMessage("Member removed.");
  }

  async function handleRotateKey() {
    setError("");
    setMessage("");
    const res = await fetch(`/api/projects/${project._id}/rotate-key`, {
      method: "POST",
      headers: authHeaders(),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      setError(data.error || "Failed to rotate CI key");
      return;
    }
    onProjectUpdated(data);
    setActivityKey((k) => k + 1);
    setMessage("CI API key rotated.");
  }

  async function handleDeleteProject() {
    if (!window.confirm(`Permanently delete "${project.name}" and all its scans & findings?`)) return;
    setError("");
    const res = await fetch(`/api/projects/${project._id}`, {
      method: "DELETE",
      headers: authHeaders(),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      setError(data.error || "Failed to delete project");
      return;
    }
    onProjectDeleted(project._id);
  }

  return (
    <div className="settings-grid">
      <section className="card">
        <h3>Project Details &amp; Policy</h3>
        {error && <div className="alert alert-error">{error}</div>}
        {message && <div className="alert alert-success">{message}</div>}

        <form onSubmit={savePolicy} className="stack-form">
          <label className="field">
            <span>Project Name</span>
            <input value={name} onChange={(e) => setName(e.target.value)} disabled={!isAdmin} />
          </label>
          <label className="field">
            <span>Description</span>
            <textarea rows={2} value={description} onChange={(e) => setDescription(e.target.value)} disabled={!isAdmin} />
          </label>
          <label className="field">
            <span>Allowed SPDX Licenses (comma-separated)</span>
            <input value={policyText} onChange={(e) => setPolicyText(e.target.value)} disabled={!isAdmin} />
          </label>
          <label className="field">
            <span>Slack / Discord Webhook URL (HTTPS only)</span>
            <input
              value={webhookUrl}
              onChange={(e) => setWebhookUrl(e.target.value)}
              placeholder="https://hooks.slack.com/services/..."
              disabled={!isAdmin}
            />
          </label>
          <label className="checkbox-row">
            <input
              type="checkbox"
              checked={autoMonitor}
              onChange={(e) => setAutoMonitor(e.target.checked)}
              disabled={!isAdmin}
            />
            <span>Enable scheduled background monitoring</span>
          </label>
          {isAdmin && (
            <button type="submit" className="btn-primary" disabled={saving}>
              {saving ? "Saving..." : "Save Settings"}
            </button>
          )}
        </form>

        {isAdmin && project.ciApiKey && (
          <div className="ci-box">
            <h4>CI/CD Gate API Key</h4>
            <code className="ci-key">{project.ciApiKey}</code>
            <button type="button" className="btn-outline" onClick={handleRotateKey}>
              Rotate Key
            </button>
          </div>
        )}

        {isOwner && (
          <div className="danger-zone">
            <h4>Danger Zone</h4>
            <p className="muted small">Deleting this project permanently removes all scans, findings, and logs.</p>
            <button type="button" className="btn-danger" onClick={handleDeleteProject}>
              Delete Project
            </button>
          </div>
        )}
      </section>

      <section className="card">
        <h3>Team Members ({(project.members || []).length})</h3>
        {isAdmin && (
          <form onSubmit={handleInvite} className="inline-form">
            <input
              type="email"
              placeholder="Registered user email"
              value={inviteEmail}
              onChange={(e) => setInviteEmail(e.target.value)}
            />
            <select value={inviteRole} onChange={(e) => setInviteRole(e.target.value)}>
              <option value="developer">developer</option>
              <option value="security_lead">security_lead</option>
            </select>
            <button type="submit" className="btn-primary">Invite</button>
          </form>
        )}

        <ul className="member-list">
          {(project.members || []).map((m) => (
            <li key={m.userId} className="member-row">
              <div>
                <strong>{m.name}</strong> <span className="muted small">({m.email})</span>
              </div>
              <div className="member-actions">
                <span className="badge">{m.role}</span>
                {isAdmin && (
                  <button className="btn-outline btn-sm" onClick={() => handleRemoveMember(m.userId)}>
                    Remove
                  </button>
                )}
              </div>
            </li>
          ))}
          {(project.members || []).length === 0 && (
            <li className="muted small">No invited collaborators yet.</li>
          )}
        </ul>

        {isAdmin && (
          <div style={{ marginTop: 18 }}>
            <Activity projectId={project._id} headers={authHeaders()} refreshKey={activityKey} />
          </div>
        )}
      </section>
    </div>
  );
}
