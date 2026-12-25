import { useEffect, useState } from "react";
import Activity from "../Activity.jsx";
import { api } from "../api.js";
import { useAuth } from "../context/AuthContext.jsx";
import { EmptyState } from "./LoadingState.jsx";

export default function SettingsPanel({ project, onProjectUpdated, onProjectDeleted }) {
  const { user } = useAuth();
  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const [policyText, setPolicyText] = useState("");
  const [webhookUrl, setWebhookUrl] = useState("");
  const [autoMonitor, setAutoMonitor] = useState(false);
  const [gate, setGate] = useState({ failOnCritical: true, failOnHigh: false, failOnKev: true, failOnLicense: true });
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
    setGate((g) => ({ ...g, ...(project.gatePolicy || {}) }));
  }, [project]);

  // Messages are cleared only when another project is chosen, not when this one is saved
  useEffect(() => {
    setMessage("");
    setError("");
  }, [project?._id]);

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

  async function run(request, okMessage, onData) {
    setError("");
    setMessage("");
    const r = await request();
    if (!r.ok) {
      setError(r.data?.error || "Request failed");
      return null;
    }
    if (onData) onData(r.data);
    setActivityKey((k) => k + 1);
    if (okMessage) setMessage(okMessage);
    return r.data;
  }

  async function savePolicy(e) {
    e.preventDefault();
    setSaving(true);
    const allowedLicenses = policyText.split(",").map((s) => s.trim()).filter(Boolean);
    await run(
      () => api(`/projects/${project._id}`, { method: "PUT", body: { name, description, allowedLicenses, webhookUrl, autoMonitor, gatePolicy: gate } }),
      "Project settings updated.",
      onProjectUpdated
    );
    setSaving(false);
  }

  async function handleInvite(e) {
    e.preventDefault();
    if (!inviteEmail.trim()) {
      setError("Please enter an email address to invite.");
      return;
    }
    const data = await run(
      () => api(`/projects/${project._id}/members`, { method: "POST", body: { email: inviteEmail.trim(), role: inviteRole } }),
      "Team member updated.",
      onProjectUpdated
    );
    if (data) setInviteEmail("");
  }

  const handleRemoveMember = (memberId) =>
    run(() => api(`/projects/${project._id}/members/${memberId}`, { method: "DELETE" }), "Member removed.", onProjectUpdated);

  const handleRotateKey = () => {
    if (!window.confirm("Rotate the CI key? Pipelines using the old key will stop working.")) return;
    return run(() => api(`/projects/${project._id}/rotate-key`, { method: "POST" }), "CI API key rotated. Copy the new key now: it is shown only once.", onProjectUpdated);
  };

  async function handleDeleteProject() {
    if (!window.confirm(`Permanently delete "${project.name}" and all its scans & findings?`)) return;
    const data = await run(() => api(`/projects/${project._id}`, { method: "DELETE" }));
    if (data) onProjectDeleted(project._id);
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
          <fieldset className="gate-box" disabled={!isAdmin}>
            <legend>CI/CD gate: block the build when a scan finds…</legend>
            {[
              ["failOnCritical", "Critical vulnerabilities"],
              ["failOnHigh", "High vulnerabilities"],
              ["failOnKev", "Known-exploited vulnerabilities (CISA KEV)"],
              ["failOnLicense", "High-risk licenses"],
            ].map(([key, label]) => (
              <label key={key} className="checkbox-row">
                <input type="checkbox" checked={gate[key]} onChange={(e) => setGate({ ...gate, [key]: e.target.checked })} />
                <span>{label}</span>
              </label>
            ))}
          </fieldset>
          {isAdmin && (
            <button type="submit" className="btn-primary" disabled={saving}>
              {saving ? "Saving..." : "Save Settings"}
            </button>
          )}
        </form>

        {isAdmin && project.ciKeyPrefix && (
          <div className="ci-box">
            <h4>CI/CD Gate API Key</h4>
            <code className="ci-key">{project.ciKeyPrefix}••••••••••••••••••••</code>
            <p className="muted small">The full key is shown only when created or rotated. It is stored as a hash, so it cannot be recovered.</p>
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
            <Activity projectId={project._id} refreshKey={activityKey} />
          </div>
        )}
      </section>
    </div>
  );
}
