import { useEffect, useState } from "react";
import Activity from "./Activity.jsx";
import {
  BarChart,
  Bar,
  XAxis,
  YAxis,
  Tooltip,
  ResponsiveContainer,
  LineChart,
  Line,
  CartesianGrid,
} from "recharts";

import Help, { FixSteps } from "./Help.jsx";
import ThemeToggle from "./ThemeToggle.jsx";

export default function App() {
  const [token, setToken] = useState(localStorage.getItem("sbom_token") || "");
  const [user, setUser] = useState(() => {
    const raw = localStorage.getItem("sbom_user");
    return raw ? JSON.parse(raw) : null;
  });
  const [authMode, setAuthMode] = useState("login");
  const [authForm, setAuthForm] = useState({ name: "", email: "", password: "", role: "security_lead" });
  const [authError, setAuthError] = useState("");

  const [projects, setProjects] = useState([]);
  const [selectedProject, setSelectedProject] = useState("");
  const [newProjectName, setNewProjectName] = useState("");
  const [githubUrl, setGithubUrl] = useState("");
  const [scans, setScans] = useState([]);
  const [selectedScanId, setSelectedScanId] = useState("");
  const [scanData, setScanData] = useState(null);
  const [loading, setLoading] = useState(false);
  const [bannerMsg, setBannerMsg] = useState("");

  const [severityFilter, setSeverityFilter] = useState("all");
  const [searchQuery, setSearchQuery] = useState("");
  const [showHelp, setShowHelp] = useState(false);
  const [activityKey, setActivityKey] = useState(0);
  const [activeFinding, setActiveFinding] = useState(null);
  const [drawerNote, setDrawerNote] = useState("");
  const [drawerStatus, setDrawerStatus] = useState("open");
  const [drawerError, setDrawerError] = useState("");
  const [prForm, setPrForm] = useState({ repoUrl: "", githubToken: "" });

  const [settingsOpen, setSettingsOpen] = useState(false);
  const [policyText, setPolicyText] = useState("");
  const [webhookUrl, setWebhookUrl] = useState("");
  const [autoMonitor, setAutoMonitor] = useState(false);
  const [inviteEmail, setInviteEmail] = useState("");
  const [inviteRole, setInviteRole] = useState("developer");

  function authHeaders(extra = {}) {
    return { Authorization: `Bearer ${token}`, ...extra };
  }

  useEffect(() => {
    if (!token) return;
    fetch("/api/projects", { headers: authHeaders() })
      .then((r) => (r.status === 401 ? logout() : r.json()))
      .then((list) => {
        if (Array.isArray(list)) {
          setProjects(list);
          if (list.length > 0) setSelectedProject(list[0]._id);
        }
      });
  }, [token]);

  useEffect(() => {
    if (!token || !selectedProject) return;
    const proj = projects.find((p) => p._id === selectedProject);
    if (proj) {
      setPolicyText((proj.allowedLicenses || []).join(", "));
      setWebhookUrl(proj.webhookUrl || "");
      setAutoMonitor(Boolean(proj.autoMonitor));
    }

    fetch(`/api/projects/${selectedProject}/scans`, { headers: authHeaders() })
      .then((r) => r.json())
      .then((list) => {
        if (Array.isArray(list)) {
          setScans(list);
          if (list.length > 0) setSelectedScanId(list[0]._id);
          else {
            setSelectedScanId("");
            setScanData(null);
          }
        }
      });
  }, [selectedProject, token]);

  useEffect(() => {
    if (!token || !selectedScanId) return;
    fetch(`/api/scans/${selectedScanId}`, { headers: authHeaders() })
      .then((r) => r.json())
      .then((data) => setScanData(data));
  }, [selectedScanId, token]);

  function logout() {
    localStorage.removeItem("sbom_token");
    localStorage.removeItem("sbom_user");
    setToken("");
    setUser(null);
    setProjects([]);
    setScanData(null);
  }

  async function handleAuth(e) {
    e.preventDefault();
    setAuthError("");
    const endpoint = authMode === "login" ? "/api/auth/login" : "/api/auth/register";
    const res = await fetch(endpoint, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(authForm),
    });
    const data = await res.json();
    if (!res.ok) {
      setAuthError(data.error || "Authentication failed");
      return;
    }
    localStorage.setItem("sbom_token", data.token);
    localStorage.setItem("sbom_user", JSON.stringify(data.user));
    setToken(data.token);
    setUser(data.user);
  }

  async function handleCreateProject(e) {
    e.preventDefault();
    if (!newProjectName.trim()) return;
    const res = await fetch("/api/projects", {
      method: "POST",
      headers: authHeaders({ "Content-Type": "application/json" }),
      body: JSON.stringify({ name: newProjectName.trim() }),
    });
    const created = await res.json();
    setProjects([created, ...projects]);
    setSelectedProject(created._id);
    setNewProjectName("");
  }

  async function handleSaveSettings(e) {
    e.preventDefault();
    const allowedLicenses = policyText.split(",").map((s) => s.trim()).filter(Boolean);
    const res = await fetch(`/api/projects/${selectedProject}`, {
      method: "PATCH",
      headers: authHeaders({ "Content-Type": "application/json" }),
      body: JSON.stringify({ allowedLicenses, autoMonitor, webhookUrl }),
    });
    const updated = await res.json();
    setProjects((prev) => prev.map((p) => (p._id === updated._id ? updated : p)));
    setSettingsOpen(false);
  }

  async function handleRotateKey() {
    const res = await fetch(`/api/projects/${selectedProject}/rotate-key`, { method: "POST", headers: authHeaders() });
    const data = await res.json();
    if (!res.ok) return setBannerMsg(data.error || "Could not rotate key");
    setProjects((prev) => prev.map((p) => (p._id === data._id ? data : p)));
    setActivityKey((k) => k + 1);
  }

  async function handleInviteMember(e) {
    e.preventDefault();
    if (!inviteEmail.trim()) return;
    const res = await fetch(`/api/projects/${selectedProject}/members`, {
      method: "POST",
      headers: authHeaders({ "Content-Type": "application/json" }),
      body: JSON.stringify({ email: inviteEmail.trim(), role: inviteRole }),
    });
    const data = await res.json();
    if (!res.ok) {
      setBannerMsg(data.error || "Invite failed");
      return;
    }
    setProjects((prev) => prev.map((p) => (p._id === data._id ? data : p)));
    setInviteEmail("");
  }

  async function handleUploadFile(e) {
    const file = e.target.files?.[0];
    if (!file || !selectedProject) return;
    setLoading(true);
    setBannerMsg("");
    try {
      const form = new FormData();
      form.append("lockfile", file);
      const res = await fetch(`/api/scans/${selectedProject}`, {
        method: "POST",
        headers: authHeaders(),
        body: form,
      });
      const data = await res.json();
      if (!res.ok) setBannerMsg(data.error || "Scan failed");
      else if (data.scan?._id) {
        setScans((prev) => [data.scan, ...prev]);
        setSelectedScanId(data.scan._id);
      }
    } finally {
      setLoading(false);
      e.target.value = "";
    }
  }

  async function handleGithubScan(e) {
    e.preventDefault();
    if (!githubUrl.trim() || !selectedProject) return;
    setLoading(true);
    setBannerMsg("");
    try {
      const res = await fetch(`/api/scans/${selectedProject}/github`, {
        method: "POST",
        headers: authHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify({ repoUrl: githubUrl.trim() }),
      });
      const data = await res.json();
      if (!res.ok) setBannerMsg(data.error || "GitHub scan failed");
      else if (data.scans?.length) {
        setScans((prev) => [...data.scans, ...prev]);
        setSelectedScanId(data.scans[0]._id);
        setBannerMsg(data.warnings.join("; "));
        setGithubUrl("");
      }
    } finally {
      setLoading(false);
    }
  }

  function openDrawer(finding) {
    setActiveFinding(finding);
    setDrawerStatus(finding.status);
    setDrawerNote(finding.remediationNote || "");
    setDrawerError("");
  }

  async function saveDrawer(e) {
    e.preventDefault();
    if (!activeFinding) return;
    setDrawerError("");
    const res = await fetch(`/api/findings/${activeFinding._id}`, {
      method: "PATCH",
      headers: authHeaders({ "Content-Type": "application/json" }),
      body: JSON.stringify({ status: drawerStatus, remediationNote: drawerNote }),
    });
    const data = await res.json();
    if (!res.ok) {
      setDrawerError(data.error || "Update failed");
      return;
    }
    setScanData((prev) => ({
      ...prev,
      findings: prev.findings.map((f) => (f._id === data._id ? data : f)),
    }));
    setActiveFinding(null);
  }

  async function handleCreatePr(e) {
    e.preventDefault();
    if (!activeFinding) return;
    setDrawerError("");
    const res = await fetch(`/api/findings/${activeFinding._id}/create-pr`, {
      method: "POST",
      headers: authHeaders({ "Content-Type": "application/json" }),
      body: JSON.stringify(prForm),
    });
    const data = await res.json();
    if (!res.ok) {
      setDrawerError(data.error || "Failed to create PR");
      return;
    }
    setScanData((prev) => ({
      ...prev,
      findings: prev.findings.map((f) => (f._id === data.finding._id ? data.finding : f)),
    }));
    setActiveFinding(data.finding);
  }

  async function handleExport(format) {
    if (!selectedScanId) return;
    const res = await fetch(`/api/scans/${selectedScanId}/export?format=${format}`, {
      headers: authHeaders(),
    });
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = format === "cyclonedx" ? "sbomshield.cdx.json" : `sbomshield-report.${format}`;
    a.click();
    URL.revokeObjectURL(url);
  }

  if (!token) {
    return (
      <div className="auth-shell">
        <div className="theme-float">
          <ThemeToggle />
        </div>
        <div className="auth-intro">
          <h1>Know which vulnerable dependency to fix first</h1>
          <ul>
            <li>Flags vulnerabilities already being exploited</li>
            <li>Ranks findings by severity and likelihood of attack</li>
            <li>Tracks each fix across your team</li>
          </ul>
        </div>
        <form className="auth-card" onSubmit={handleAuth}>
          <h2>{authMode === "login" ? "Sign in to SBOMShield" : "Create your account"}</h2>
          {authError && <div className="error-banner">{authError}</div>}
          {authMode === "register" && (
            <>
              <label>Full name
<input
                type="text"
                value={authForm.name}
                onChange={(e) => setAuthForm({ ...authForm, name: e.target.value })}
                required
              />
</label>
              <label>Role
<select
                value={authForm.role}
                onChange={(e) => setAuthForm({ ...authForm, role: e.target.value })}
              >
                <option value="security_lead">Security Lead</option>
                <option value="developer">Developer</option>
              </select>
</label>
            </>
          )}
          <label>Email
<input
            type="email"
            value={authForm.email}
            onChange={(e) => setAuthForm({ ...authForm, email: e.target.value })}
            required
          />
</label>
          <label>Password
<input
            type="password"
            value={authForm.password}
            onChange={(e) => setAuthForm({ ...authForm, password: e.target.value })}
            required
          />
</label>
          <button type="submit">{authMode === "login" ? "Sign In" : "Create Account"}</button>
          <button
            type="button"
            className="link-btn"
            onClick={() => setAuthMode(authMode === "login" ? "register" : "login")}
          >
            {authMode === "login" ? "Need an account? Register" : "Have an account? Sign In"}
          </button>
        </form>
      </div>
    );
  }

  const currentProject = projects.find((p) => p._id === selectedProject);
  const myRole = !currentProject
    ? ""
    : String(currentProject.ownerId) === String(user?.id)
      ? user?.role
      : currentProject.members.find((m) => String(m.userId) === String(user?.id))?.role || user?.role;
  const allFindings = scanData?.findings || [];
  const findings = allFindings.filter((f) => {
    const sevMatch = severityFilter === "all" || f.severity === severityFilter;
    const qMatch =
      !searchQuery.trim() ||
      f.packageName.toLowerCase().includes(searchQuery.toLowerCase()) ||
      (f.cveId || "").toLowerCase().includes(searchQuery.toLowerCase());
    return sevMatch && qMatch;
  });

  const resolvedCount = allFindings.filter(
    (f) => f.status === "patched" || f.status === "accepted_risk"
  ).length;
  const resolvedPct = allFindings.length
    ? Math.round((resolvedCount / allFindings.length) * 100)
    : 100;

  const sevChartData = scanData
    ? [
        { name: "Critical", count: scanData.scan.severityCounts.critical },
        { name: "High", count: scanData.scan.severityCounts.high },
        { name: "Medium", count: scanData.scan.severityCounts.medium },
        { name: "Low", count: scanData.scan.severityCounts.low },
      ]
    : [];

  const trendData = [...scans]
    .reverse()
    .map((s, idx) => ({
      scan: `#${idx + 1}`,
      cves: s.severityCounts.critical + s.severityCounts.high + s.severityCounts.medium,
      licenses: s.licenseRiskCount,
    }));


  return (
    <div className="container">
      <header className="header">
        <div>
          <h1>SBOMShield Enterprise</h1>
          <p className="muted">
            Signed in as <strong>{user?.name}</strong> ({user?.role})
          </p>
        </div>
        <div className="header-actions">
          <form className="inline-form" onSubmit={handleCreateProject}>
            <input
              placeholder="New project name..."
              value={newProjectName}
              onChange={(e) => setNewProjectName(e.target.value)}
            />
            <button type="submit">+ Project</button>
          </form>
          <ThemeToggle />
          <button className="secondary-btn" aria-pressed={showHelp} onClick={() => setShowHelp(!showHelp)}>
            {showHelp ? "Close help" : "Help"}
          </button>
          <button className="secondary-btn" onClick={logout}>
            Logout
          </button>
        </div>
      </header>

      {showHelp && <Help />}

      <section className="toolbar">
        <select value={selectedProject} onChange={(e) => setSelectedProject(e.target.value)}>
          <option value="">Select Project</option>
          {projects.map((p) => (
            <option key={p._id} value={p._id}>
              {p.name}
            </option>
          ))}
        </select>

        {scans.length > 0 && (
          <select value={selectedScanId} onChange={(e) => setSelectedScanId(e.target.value)}>
            {scans.map((s) => (
              <option key={s._id} value={s._id}>
                [{s.ecosystem}/{s.sourceType}] {new Date(s.scannedAt).toLocaleString()} {s.fileName} ({s.totalPackages} pkgs)
              </option>
            ))}
          </select>
        )}

        <label className="upload-btn">
          {loading ? "Scanning..." : "Upload Manifest (npm / PyPI / Go / Maven / CDX)"}
          <input
            type="file"
            accept=".json,.txt,.xml,.mod,.lock"
            onChange={handleUploadFile}
            disabled={!selectedProject || loading}
            hidden
          />
        </label>

        <form className="inline-form" onSubmit={handleGithubScan}>
          <input
            placeholder="https://github.com/owner/repo"
            value={githubUrl}
            onChange={(e) => setGithubUrl(e.target.value)}
            disabled={!selectedProject || loading}
          />
          <button type="submit" disabled={!selectedProject || loading}>
            Scan GitHub
          </button>
        </form>

        {selectedProject && (
          <button className="secondary-btn" onClick={() => setSettingsOpen(!settingsOpen)}>
            Policy, Team &amp; CI
          </button>
        )}

        {selectedScanId && (
          <>
            <button className="secondary-btn" onClick={() => handleExport("csv")}>
              Export CSV
            </button>
            <button className="secondary-btn" onClick={() => handleExport("cyclonedx")}>
              Export CycloneDX
            </button>
          </>
        )}
      </section>

      {bannerMsg && <div className="error-banner" style={{ marginBottom: 14 }}>{bannerMsg}</div>}

      {settingsOpen && currentProject && (
        <div className="policy-box">
          <form onSubmit={handleSaveSettings} style={{ display: "flex", flexDirection: "column", gap: 8 }}>
            <label>Allowed SPDX Licenses (comma-separated):</label>
            <input value={policyText} onChange={(e) => setPolicyText(e.target.value)} />
            <label>Slack/Discord Alert Webhook URL (optional):</label>
            <input
              placeholder="https://hooks.slack.com/services/..."
              value={webhookUrl}
              onChange={(e) => setWebhookUrl(e.target.value)}
            />
            <label className="inline-form">
              <input
                type="checkbox"
                checked={autoMonitor}
                onChange={(e) => setAutoMonitor(e.target.checked)}
              />
              Enable 6-hour scheduled continuous monitoring
            </label>
            <div>
              <button type="submit">Save Workspace Settings</button>
            </div>
          </form>
          <hr />
          <form onSubmit={handleInviteMember} className="inline-form">
            <input
              type="email"
              placeholder="Invite teammate email..."
              value={inviteEmail}
              onChange={(e) => setInviteEmail(e.target.value)}
            />
            <select value={inviteRole} onChange={(e) => setInviteRole(e.target.value)}>
              <option value="developer">Developer</option>
              <option value="security_lead">Security Lead</option>
            </select>
            <button type="submit">Invite Member</button>
          </form>
          <p className="muted" style={{ fontSize: "0.85rem" }}>
            CI/CD Key (<code>x-api-key</code>): <code>{currentProject.ciApiKey}</code>
          </p>
          {myRole === "security_lead" && (
            <>
              <button type="button" className="secondary-btn" onClick={handleRotateKey}>
                Rotate CI key
              </button>
              <Activity projectId={selectedProject} headers={authHeaders()} refreshKey={activityKey} />
            </>
          )}
        </div>
      )}

      {!scanData && !loading && (
        <div className="empty">
          <h2>{selectedProject ? "No scans yet" : "Create a project to start"}</h2>
          <p className="muted">
            {selectedProject
              ? "Upload a manifest or paste a GitHub repository URL above."
              : "Type a name in the header and select + Project."}
          </p>
        </div>
      )}

      {scanData && (
        <>
          <section className="kpi-grid">
            <div className="kpi-card">
              <span>Total Packages ({scanData.scan.ecosystem})</span>
              <strong>{scanData.scan.totalPackages}</strong>
            </div>
            <div className="kpi-card">
              <span>Critical / High CVEs</span>
              <strong>
                {scanData.scan.severityCounts.critical + scanData.scan.severityCounts.high}
              </strong>
            </div>
            <div className="kpi-card">
              <span>CISA KEV Exploited</span>
              <strong>{scanData.scan.kevCount || 0}</strong>
            </div>
            <div className="kpi-card">
              <span>Remediated</span>
              <strong>{resolvedPct}%</strong>
            </div>
          </section>

          <section className="charts-grid">
            <div className="chart-card">
              <h3>CVE Severity Breakdown</h3>
              <ResponsiveContainer width="100%" height={200}>
                <BarChart data={sevChartData}>
                  <XAxis dataKey="name" />
                  <YAxis allowDecimals={false} />
                  <Tooltip />
                  <Bar dataKey="count" fill="var(--chart-a)" radius={[6, 6, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
            <div className="chart-card">
              <h3>Scan-over-Scan Risk Trend</h3>
              <ResponsiveContainer width="100%" height={200}>
                <LineChart data={trendData}>
                  <CartesianGrid strokeDasharray="3 3" />
                  <XAxis dataKey="scan" />
                  <YAxis allowDecimals={false} />
                  <Tooltip />
                  <Line type="monotone" dataKey="cves" stroke="var(--crit)" strokeWidth={2} />
                  <Line type="monotone" dataKey="licenses" stroke="var(--action)" strokeWidth={2} />
                </LineChart>
              </ResponsiveContainer>
            </div>
          </section>

          <section className="table-wrap">
            <div className="table-header">
              <h2>Findings ({findings.length})</h2>
              <div className="inline-form">
                <input
                  placeholder="Search package or CVE..."
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                />
                <select value={severityFilter} onChange={(e) => setSeverityFilter(e.target.value)}>
                  <option value="all">All Severities</option>
                  <option value="critical">Critical</option>
                  <option value="high">High</option>
                  <option value="medium">Medium</option>
                  <option value="low">Low</option>
                  <option value="none">License Only</option>
                </select>
              </div>
            </div>

            <table>
              <thead>
                <tr>
                  <th>Package</th>
                  <th>Vulnerability</th>
                  <th>Severity</th>
                  <th>Fix and license</th>
                  <th>Status</th>
                  <th aria-label="Actions"></th>
                </tr>
              </thead>
              <tbody>
                {findings.map((f) => (
                  <tr key={f._id} className={`row-${f.severity}`}>
                    <td>
                      <strong className="pkg">{f.packageName}</strong> {f.installedVersion}
                      <span className="sub">
                        {f.dependencyType}
                        {f.parentPackage ? ` via ${f.parentPackage}` : ""}
                      </span>
                    </td>
                    <td>
                      {f.cveId || "License policy"}{" "}
                      {f.isKev && <span className="badge sev-critical">Exploited (KEV)</span>}
                      {f.epssScore > 0 && <span className="sub">EPSS {f.epssScore}%</span>}
                    </td>
                    <td>
                      <span className={`badge sev-${f.severity}`}>
                        {f.severity === "none" ? "license" : f.severity}
                      </span>
                    </td>
                    <td>
                      {f.fixedVersion ? `Upgrade to ${f.fixedVersion}` : "No fix listed"}
                      <span className="sub">
                        {f.license}, {f.licenseRisk} risk
                      </span>
                    </td>
                    <td>
                      <span className={`status-pill st-${f.status}`}>{f.status.replace("_", " ")}</span>
                    </td>
                    <td>
                      <button className="secondary-btn" onClick={() => openDrawer(f)}>
                        Inspect
                      </button>
                    </td>
                  </tr>
                ))}
                {findings.length === 0 && (
                  <tr>
                    <td colSpan={6}>
                      {allFindings.length ? "No findings match your search or filter." : "This scan has no findings."}
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </section>
        </>
      )}

      {activeFinding && (
        <div className="drawer-backdrop" onClick={() => setActiveFinding(null)}>
          <div className="drawer" onClick={(e) => e.stopPropagation()}>
            <h2>
              {activeFinding.packageName}@{activeFinding.installedVersion}
            </h2>
            <p className="muted">
              {activeFinding.cveId || "License Policy Finding"} •{" "}
              <strong>{activeFinding.severity.toUpperCase()}</strong>
              {activeFinding.isKev ? " • CISA KEV Exploited" : ""}
              {activeFinding.epssScore > 0 ? ` • EPSS ${activeFinding.epssScore}%` : ""}
            </p>
            {activeFinding.parentPackage && (
              <p className="muted">
                Pulled in transitively by <strong>{activeFinding.parentPackage}</strong>
              </p>
            )}
            <div className="summary-box">{activeFinding.advisorySummary}</div>

            {activeFinding.cveId && <FixSteps key={activeFinding._id} finding={activeFinding} />}

            {activeFinding.fixedVersion && activeFinding.ecosystem === "npm" && (
              <form className="fix-box" onSubmit={handleCreatePr}>
                <strong>Auto-Create GitHub Fix PR</strong>
                <input
                  placeholder="https://github.com/owner/repo"
                  value={prForm.repoUrl}
                  onChange={(e) => setPrForm({ ...prForm, repoUrl: e.target.value })}
                />
                <input
                  type="password"
                  placeholder="GitHub PAT (repo scope)"
                  value={prForm.githubToken}
                  onChange={(e) => setPrForm({ ...prForm, githubToken: e.target.value })}
                />
                <button type="submit">Open Fix Pull Request</button>
                {activeFinding.prUrl && (
                  <a href={activeFinding.prUrl} target="_blank" rel="noreferrer">
                    View Open PR
                  </a>
                )}
              </form>
            )}

            {drawerError && <div className="error-banner">{drawerError}</div>}

            <form onSubmit={saveDrawer} style={{ display: "flex", flexDirection: "column", gap: 10 }}>
              <label>Remediation Status</label>
              <select value={drawerStatus} onChange={(e) => setDrawerStatus(e.target.value)}>
                <option value="open">Open</option>
                <option value="in_progress">In Progress</option>
                <option value="patched">Patched</option>
                <option value="accepted_risk">Accepted Risk (Security Lead for High/Crit)</option>
              </select>

              <label>Justification / Remediation Notes</label>
              <textarea
                rows={3}
                value={drawerNote}
                onChange={(e) => setDrawerNote(e.target.value)}
                placeholder="e.g., Upgraded to fixed version..."
              />

              {activeFinding.updatedByName && (
                <p className="muted" style={{ fontSize: "0.8rem" }}>
                  Last updated by {activeFinding.updatedByName} ({activeFinding.updatedByRole})
                </p>
              )}

              <div className="inline-form">
                <button type="submit">Save Update</button>
                <button
                  type="button"
                  className="secondary-btn"
                  onClick={() => setActiveFinding(null)}
                >
                  Cancel
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
