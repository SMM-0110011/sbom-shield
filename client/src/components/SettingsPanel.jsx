import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { api } from "../api/client.js";
import { useAuth } from "../context/AuthContext.jsx";
import { useWorkspace } from "../context/WorkspaceContext.jsx";
import { EmptyState } from "./LoadingState.jsx";

const GATES = [
  ["critical", "Fail on Critical"],
  ["high", "Fail on High or above"],
  ["medium", "Fail on Medium or above"],
  ["low", "Fail on any vulnerability"],
  ["none", "Never fail (report only)"],
];

function CiKeyBox({ project, issuedKey, onRotate }) {
  const [copied, setCopied] = useState(false);
  const fresh = issuedKey && issuedKey.projectId === project._id ? issuedKey.key : "";
  function copy() {
    navigator.clipboard.writeText(fresh).then(() => setCopied(true)).catch(() => setCopied(false));
  }
  return (
    <div className="ci-box">
      <h4>CI/CD Gate API Key</h4>
      {fresh ? (
        <div className="key-once">
          <p className="small"><strong>Copy this key now.</strong> It is stored only as a hash, so it cannot be shown again.</p>
          <div className="key-copy-row">
            <code className="ci-key">{fresh}</code>
            <button type="button" className="btn-outline btn-sm copy-btn" onClick={copy}>{copied ? "Copied" : "Copy"}</button>
          </div>
        </div>
      ) : (
        <p className="small">
          Key starting <code>{project.ciApiKeyPrefix || "????"}…</code> is active. Rotate it to get a new one.
        </p>
      )}
      <button type="button" className="btn-outline" onClick={onRotate}>Rotate Key</button>
    </div>
  );
}

export default function SettingsPanel({ project, onProjectUpdated, onProjectDeleted }) {
  const { user } = useAuth();
  const { issuedKey } = useWorkspace();
  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const [policyText, setPolicyText] = useState("");
  const [webhookUrl, setWebhookUrl] = useState("");
  const [autoMonitor, setAutoMonitor] = useState(false);
  const [gateSeverity, setGateSeverity] = useState("critical");
  const [gateIgnoreAccepted, setGateIgnoreAccepted] = useState(true);
  const [gateFailOnKev, setGateFailOnKev] = useState(true);
  const [gateFailOnLicense, setGateFailOnLicense] = useState(true);
  const [inviteEmail, setInviteEmail] = useState("");
  const [inviteRole, setInviteRole] = useState("developer");
  const [message, setMessage] = useState("");
  const [error, setError] = useState("");
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    if (!project) return;
    setName(project.name || "");
    setDescription(project.description || "");
    setPolicyText((project.allowedLicenses || []).join(", "));
    setWebhookUrl(project.webhookUrl || "");
    setAutoMonitor(Boolean(project.autoMonitor));
    setGateSeverity(project.gateSeverity || "critical");
    setGateIgnoreAccepted(project.gateIgnoreAccepted !== false);
    setGateFailOnKev(project.gateFailOnKev !== false);
    setGateFailOnLicense(project.gateFailOnLicense !== false);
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

  // runs an API call, then shows its result or its error
  async function run(action, success) {
    setError("");
    setMessage("");
    try {
      const result = await action();
      setMessage(success);
      return result;
    } catch (err) {
      setError(err.message);
      return null;
    }
  }

  async function savePolicy(e) {
    e.preventDefault();
    setSaving(true);
    const allowedLicenses = policyText.split(",").map((s) => s.trim()).filter(Boolean);
    const data = await run(
      () => api(`/projects/${project._id}`, { method: "PUT", body: { name, description, allowedLicenses, webhookUrl, autoMonitor, gateSeverity, gateIgnoreAccepted, gateFailOnKev, gateFailOnLicense } }),
      "Project settings updated."
    );
    if (data) onProjectUpdated(data);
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
      "Invitation processed. If that email belongs to a registered user, they now appear in the team list."
    );
    if (data) {
      onProjectUpdated(data);
      setInviteEmail("");
    }
  }

  async function handleRemoveMember(memberId) {
    const data = await run(() => api(`/projects/${project._id}/members/${memberId}`, { method: "DELETE" }), "Member removed.");
    if (data) onProjectUpdated(data);
  }

  async function handleRotateKey() {
    if (!window.confirm("Rotate the CI key? Pipelines using the old key will stop working.")) return;
    const data = await run(() => api(`/projects/${project._id}/rotate-key`, { method: "POST" }), "CI API key rotated. Copy the new key below.");
    if (data) onProjectUpdated(data);
  }

  async function handleDeleteProject() {
    if (!window.confirm(`Permanently delete "${project.name}" and all its scans & findings?`)) return;
    try {
      await api(`/projects/${project._id}`, { method: "DELETE" });
      onProjectDeleted(project._id);
    } catch (err) {
      setError(err.message);
    }
  }

  return (
    <div className="settings-grid">
      <section className="card">
        <h3>Project Details &amp; Policy</h3>
        {error && <div className="alert alert-error" role="alert">{error}</div>}
        {message && <div className="alert alert-success" role="status">{message}</div>}

        <form onSubmit={savePolicy} className="stack-form">
          <label className="field">
            <span>Project Name</span>
            <input value={name} onChange={(e) => setName(e.target.value)} disabled={!isAdmin} maxLength={80} />
          </label>
          <label className="field">
            <span>Description</span>
            <textarea rows={2} value={description} onChange={(e) => setDescription(e.target.value)} disabled={!isAdmin} maxLength={400} />
          </label>
          <label className="field">
            <span>Allowed SPDX Licenses (comma-separated)</span>
            <input value={policyText} onChange={(e) => setPolicyText(e.target.value)} disabled={!isAdmin} />
          </label>
          <label className="field">
            <span>CI gate: when should a pipeline fail?</span>
            <select value={gateSeverity} onChange={(e) => setGateSeverity(e.target.value)} disabled={!isAdmin}>
              {GATES.map(([v, label]) => <option key={v} value={v}>{label}</option>)}
            </select>
          </label>
          <label className="checkbox-row">
            <input type="checkbox" checked={gateFailOnKev} onChange={(e) => setGateFailOnKev(e.target.checked)} disabled={!isAdmin} />
            <span>Fail the gate on known-exploited (CISA KEV) findings</span>
          </label>
          <label className="checkbox-row">
            <input type="checkbox" checked={gateFailOnLicense} onChange={(e) => setGateFailOnLicense(e.target.checked)} disabled={!isAdmin} />
            <span>Fail the gate on high-risk licenses</span>
          </label>
          <label className="checkbox-row">
            <input type="checkbox" checked={gateIgnoreAccepted} onChange={(e) => setGateIgnoreAccepted(e.target.checked)} disabled={!isAdmin} />
            <span>Ignore findings marked Accepted Risk or Patched in the gate</span>
          </label>
          <label className="field">
            <span>Slack / Discord Webhook URL (HTTPS only)</span>
            <input
              value={webhookUrl}
              onChange={(e) => setWebhookUrl(e.target.value)}
              placeholder={project.webhookConfigured ? "Configured (visible to admins only)" : "https://hooks.slack.com/services/..."}
              disabled={!isAdmin}
            />
          </label>
          <label className="checkbox-row">
            <input type="checkbox" checked={autoMonitor} onChange={(e) => setAutoMonitor(e.target.checked)} disabled={!isAdmin} />
            <span>Enable scheduled background monitoring</span>
          </label>
          {isAdmin && (
            <button type="submit" className="btn-primary" disabled={saving}>
              {saving ? "Saving..." : "Save Settings"}
            </button>
          )}
        </form>

        {isAdmin && <CiKeyBox project={project} issuedKey={issuedKey} onRotate={handleRotateKey} />}

        {isOwner && (
          <div className="danger-zone">
            <h4>Danger Zone</h4>
            <p className="muted small">Deleting this project permanently removes all scans, findings, and logs.</p>
            <button type="button" className="btn-danger" onClick={handleDeleteProject}>Delete Project</button>
          </div>
        )}
      </section>

      <section className="card">
        <h3>Team Members ({(project.members || []).length})</h3>
        {isAdmin && (
          <form onSubmit={handleInvite} className="inline-form">
            <input type="email" aria-label="Invite by email" placeholder="Registered user email" value={inviteEmail} onChange={(e) => setInviteEmail(e.target.value)} />
            <select aria-label="Role" value={inviteRole} onChange={(e) => setInviteRole(e.target.value)}>
              <option value="developer">developer</option>
              <option value="security_lead">security_lead</option>
            </select>
            <button type="submit" className="btn-primary">Invite</button>
          </form>
        )}

        <ul className="member-list">
          {(project.members || []).map((m) => (
            <li key={m.userId} className="member-row">
              <div><strong>{m.name}</strong> <span className="muted small">({m.email})</span></div>
              <div className="member-actions">
                <span className="badge">{m.role}</span>
                {isAdmin && <button className="btn-outline btn-sm" onClick={() => handleRemoveMember(m.userId)}>Remove</button>}
              </div>
            </li>
          ))}
          {(project.members || []).length === 0 && <li className="muted small">No invited collaborators yet.</li>}
        </ul>

        <p className="small" style={{ marginTop: 18 }}>
          See who did what in the <Link to="/history">project history</Link>.
        </p>
      </section>
    </div>
  );
}
