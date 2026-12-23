import { useEffect, useState, useCallback } from "react";
import {
  BarChart,
  Bar,
  XAxis,
  YAxis,
  Tooltip,
  ResponsiveContainer,
  CartesianGrid,
} from "recharts";
import Help from "./Help.jsx";
import { AuthProvider, useAuth } from "./context/AuthContext.jsx";
import { Router, ProtectedRoute, useRouter } from "./components/Router.jsx";
import Navbar from "./components/Navbar.jsx";
import AuthPage from "./components/AuthPage.jsx";
import FindingsTable from "./components/FindingsTable.jsx";
import FindingDrawer from "./components/FindingDrawer.jsx";
import SettingsPanel from "./components/SettingsPanel.jsx";
import { LoadingState, EmptyState } from "./components/LoadingState.jsx";

function WorkspaceApp() {
  const { authHeaders, isAuthenticated, logout } = useAuth();
  const { path, navigate } = useRouter();

  const [projects, setProjects] = useState([]);
  const [projectsLoading, setProjectsLoading] = useState(true);
  const [selectedProjectId, setSelectedProjectId] = useState("");
  const [newProjectName, setNewProjectName] = useState("");
  const [githubUrl, setGithubUrl] = useState("");

  const [scans, setScans] = useState([]);
  const [selectedScanId, setSelectedScanId] = useState("");
  const [scanData, setScanData] = useState(null);
  const [scanLoading, setScanLoading] = useState(false);

  const [busyAction, setBusyAction] = useState(false);
  const [banner, setBanner] = useState({ type: "", text: "" });

  const [severityFilter, setSeverityFilter] = useState("all");
  const [statusFilter, setStatusFilter] = useState("all");
  const [searchQuery, setSearchQuery] = useState("");
  const [activeFinding, setActiveFinding] = useState(null);

  const activeProject = projects.find((p) => p._id === selectedProjectId) || null;

  const loadProjects = useCallback(async () => {
    setProjectsLoading(true);
    try {
      const res = await fetch("/api/projects", { headers: authHeaders() });
      if (res.status === 401) {
        logout();
        navigate("/login", { replace: true });
        return;
      }
      const list = await res.json();
      if (Array.isArray(list)) {
        setProjects(list);
        setSelectedProjectId((prev) =>
          prev && list.some((p) => p._id === prev) ? prev : list[0]?._id || ""
        );
      }
    } catch {
      setBanner({ type: "error", text: "Failed to load projects from the server." });
    } finally {
      setProjectsLoading(false);
    }
  }, [authHeaders, logout, navigate]);

  useEffect(() => {
    if (isAuthenticated) loadProjects();
  }, [isAuthenticated, loadProjects]);

  useEffect(() => {
    if (!isAuthenticated || !selectedProjectId) {
      setScans([]);
      setSelectedScanId("");
      setScanData(null);
      return;
    }
    let cancelled = false;
    fetch(`/api/projects/${selectedProjectId}/scans`, { headers: authHeaders() })
      .then((r) => r.json())
      .then((list) => {
        if (cancelled) return;
        if (Array.isArray(list)) {
          setScans(list);
          setSelectedScanId(list[0]?._id || "");
          if (list.length === 0) setScanData(null);
        }
      })
      .catch(() => {
        if (!cancelled) setBanner({ type: "error", text: "Failed to fetch scan history." });
      });
    return () => {
      cancelled = true;
    };
  }, [selectedProjectId, isAuthenticated, authHeaders]);

  useEffect(() => {
    if (!isAuthenticated || !selectedScanId) return;
    let cancelled = false;
    setScanLoading(true);
    fetch(`/api/scans/${selectedScanId}`, { headers: authHeaders() })
      .then((r) => r.json())
      .then((data) => {
        if (!cancelled && data?.scan) setScanData(data);
      })
      .catch(() => {
        if (!cancelled) setBanner({ type: "error", text: "Failed to load scan findings." });
      })
      .finally(() => {
        if (!cancelled) setScanLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [selectedScanId, isAuthenticated, authHeaders]);

  async function handleCreateProject(e) {
    e.preventDefault();
    if (newProjectName.trim().length < 2) {
      setBanner({ type: "error", text: "Project name must be at least 2 characters." });
      return;
    }
    setBusyAction(true);
    setBanner({ type: "", text: "" });
    try {
      const res = await fetch("/api/projects", {
        method: "POST",
        headers: authHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify({ name: newProjectName.trim() }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        setBanner({ type: "error", text: data.error || "Could not create project." });
        return;
      }
      setProjects((prev) => [data, ...prev]);
      setSelectedProjectId(data._id);
      setNewProjectName("");
      setBanner({ type: "success", text: `Project "${data.name}" created.` });
    } finally {
      setBusyAction(false);
    }
  }

  async function handleUploadLockfile(e) {
    const file = e.target.files?.[0];
    e.target.value = "";
    if (!file || !selectedProjectId) return;
    setBusyAction(true);
    setBanner({ type: "", text: "" });
    try {
      const formData = new FormData();
      formData.append("lockfile", file);
      const res = await fetch(`/api/scans/${selectedProjectId}`, {
        method: "POST",
        headers: authHeaders(),
        body: formData,
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        setBanner({ type: "error", text: data.error || "Scan failed." });
        return;
      }
      setScans((prev) => [data.scan, ...prev]);
      setSelectedScanId(data.scan._id);
      setScanData({ scan: data.scan, findings: data.findings || [] });
      setBanner({ type: "success", text: `Scanned ${file.name} (${data.scan.totalPackages} packages).` });
    } catch {
      setBanner({ type: "error", text: "Network error during scan upload." });
    } finally {
      setBusyAction(false);
    }
  }

  async function handleGithubScan(e) {
    e.preventDefault();
    if (!githubUrl.trim() || !selectedProjectId) {
      setBanner({ type: "error", text: "Select a project and enter a valid GitHub repository URL." });
      return;
    }
    setBusyAction(true);
    setBanner({ type: "", text: "" });
    try {
      const res = await fetch(`/api/scans/${selectedProjectId}/github`, {
        method: "POST",
        headers: authHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify({ repoUrl: githubUrl.trim() }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        setBanner({ type: "error", text: data.error || "GitHub scan failed." });
        return;
      }
      if (Array.isArray(data.scans) && data.scans.length > 0) {
        setScans((prev) => [...data.scans, ...prev]);
        setSelectedScanId(data.scans[0]._id);
        setGithubUrl("");
        setBanner({ type: "success", text: `Scanned ${data.scans.length} manifest(s) from GitHub.` });
      }
    } finally {
      setBusyAction(false);
    }
  }

  async function handleDeleteScan() {
    if (!selectedScanId) return;
    if (!window.confirm("Delete this scan and all its findings?")) return;
    const res = await fetch(`/api/scans/${selectedScanId}`, {
      method: "DELETE",
      headers: authHeaders(),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      setBanner({ type: "error", text: data.error || "Could not delete scan." });
      return;
    }
    const nextScans = scans.filter((s) => s._id !== selectedScanId);
    setScans(nextScans);
    setSelectedScanId(nextScans[0]?._id || "");
    if (nextScans.length === 0) setScanData(null);
    setBanner({ type: "success", text: "Scan deleted." });
  }

  async function handleExport(format) {
    if (!selectedScanId) return;
    const res = await fetch(`/api/scans/${selectedScanId}/export?format=${format}`, {
      headers: authHeaders(),
    });
    if (!res.ok) {
      setBanner({ type: "error", text: "Export failed." });
      return;
    }
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `sbomshield-${selectedScanId}.${format === "cyclonedx" ? "cdx.json" : "csv"}`;
    a.click();
    URL.revokeObjectURL(url);
  }

  const sevCounts = scanData?.scan?.severityCounts || { critical: 0, high: 0, medium: 0, low: 0 };
  const chartData = [
    { name: "Critical", count: sevCounts.critical || 0 },
    { name: "High", count: sevCounts.high || 0 },
    { name: "Medium", count: sevCounts.medium || 0 },
    { name: "Low", count: sevCounts.low || 0 },
  ];

  return (
    <div className="app-shell">
      <Navbar />

      <main className="page-container">
        {banner.text && (
          <div className={`alert ${banner.type === "error" ? "alert-error" : "alert-success"}`}>
            <span>{banner.text}</span>
            <button className="banner-close" onClick={() => setBanner({ type: "", text: "" })}>×</button>
          </div>
        )}

        <section className="toolbar-card">
          <div className="project-select-wrap">
            <select
              value={selectedProjectId}
              onChange={(e) => setSelectedProjectId(e.target.value)}
              disabled={projects.length === 0}
            >
              {projects.length === 0 && <option value="">No projects yet</option>}
              {projects.map((p) => (
                <option key={p._id} value={p._id}>{p.name}</option>
              ))}
            </select>
          </div>

          <form onSubmit={handleCreateProject} className="inline-form">
            <input
              type="text"
              placeholder="New project name..."
              value={newProjectName}
              onChange={(e) => setNewProjectName(e.target.value)}
            />
            <button type="submit" className="btn-primary" disabled={busyAction}>+ Project</button>
          </form>
        </section>

        {path === "/help" ? (
          <section className="card">
            <Help onClose={() => navigate("/dashboard")} />
          </section>
        ) : path === "/settings" ? (
          <SettingsPanel
            project={activeProject}
            onProjectUpdated={(updated) =>
              setProjects((prev) => prev.map((p) => (p._id === updated._id ? updated : p)))
            }
            onProjectDeleted={(deletedId) => {
              const remaining = projects.filter((p) => p._id !== deletedId);
              setProjects(remaining);
              setSelectedProjectId(remaining[0]?._id || "");
              setBanner({ type: "success", text: "Project deleted." });
              navigate("/dashboard");
            }}
          />
        ) : projectsLoading ? (
          <LoadingState message="Loading your projects..." />
        ) : projects.length === 0 ? (
          <EmptyState
            title="Welcome to SBOMShield"
            description="Create your first project above, then upload a lockfile (npm, Bun, pip, Go, Maven, CycloneDX) or scan a GitHub repository."
          />
        ) : (
          <>
            <section className="scan-controls card">
              <label className="btn-primary file-btn">
                {busyAction ? "Scanning..." : "Upload Manifest"}
                <input
                  type="file"
                  hidden
                  accept=".json,.txt,.lock,.mod,.xml,.cdx"
                  onChange={handleUploadLockfile}
                  disabled={busyAction}
                />
              </label>

              <form onSubmit={handleGithubScan} className="inline-form grow">
                <input
                  type="url"
                  placeholder="https://github.com/owner/repo"
                  value={githubUrl}
                  onChange={(e) => setGithubUrl(e.target.value)}
                />
                <button type="submit" className="btn-outline" disabled={busyAction}>
                  Scan GitHub
                </button>
              </form>

              {scans.length > 0 && (
                <div className="scan-actions">
                  <select value={selectedScanId} onChange={(e) => setSelectedScanId(e.target.value)}>
                    {scans.map((s) => (
                      <option key={s._id} value={s._id}>
                        {s.fileName} ({new Date(s.scannedAt).toLocaleDateString()})
                      </option>
                    ))}
                  </select>
                  <button className="btn-outline" onClick={() => handleExport("csv")}>CSV</button>
                  <button className="btn-outline" onClick={() => handleExport("cyclonedx")}>CycloneDX</button>
                  <button className="btn-danger btn-sm" onClick={handleDeleteScan}>Delete Scan</button>
                </div>
              )}
            </section>

            {!scanData ? (
              <EmptyState
                title="No scans in this project yet"
                description="Upload a dependency lockfile or paste a GitHub repository URL to analyze vulnerabilities and license risks."
              />
            ) : (
              <>
                <section className="kpi-grid">
                  <div className="kpi-card">
                    <span className="muted small">Total Packages</span>
                    <strong>{scanData.scan.totalPackages}</strong>
                  </div>
                  <div className="kpi-card critical">
                    <span className="muted small">Critical CVEs</span>
                    <strong>{sevCounts.critical || 0}</strong>
                  </div>
                  <div className="kpi-card high">
                    <span className="muted small">High CVEs</span>
                    <strong>{sevCounts.high || 0}</strong>
                  </div>
                  <div className="kpi-card kev">
                    <span className="muted small">CISA KEV</span>
                    <strong>{scanData.scan.kevCount || 0}</strong>
                  </div>
                  <div className="kpi-card">
                    <span className="muted small">License Risks</span>
                    <strong>{scanData.scan.licenseRiskCount || 0}</strong>
                  </div>
                </section>

                <section className="card chart-card">
                  <h3>Vulnerability Breakdown</h3>
                  <div style={{ width: "100%", height: 220 }}>
                    <ResponsiveContainer>
                      <BarChart data={chartData}>
                        <CartesianGrid strokeDasharray="3 3" opacity={0.25} />
                        <XAxis dataKey="name" />
                        <YAxis allowDecimals={false} />
                        <Tooltip />
                        <Bar dataKey="count" fill="var(--accent)" radius={[6, 6, 0, 0]} />
                      </BarChart>
                    </ResponsiveContainer>
                  </div>
                </section>

                <FindingsTable
                  findings={scanData.findings}
                  loading={scanLoading}
                  severityFilter={severityFilter}
                  setSeverityFilter={setSeverityFilter}
                  statusFilter={statusFilter}
                  setStatusFilter={setStatusFilter}
                  searchQuery={searchQuery}
                  setSearchQuery={setSearchQuery}
                  onSelectFinding={setActiveFinding}
                />
              </>
            )}
          </>
        )}
      </main>

      <FindingDrawer
        finding={activeFinding}
        onClose={() => setActiveFinding(null)}
        onUpdated={(updated) => {
          setActiveFinding(updated);
          setScanData((prev) =>
            prev
              ? {
                  ...prev,
                  findings: prev.findings.map((f) => (f._id === updated._id ? updated : f)),
                }
              : prev
          );
        }}
      />
    </div>
  );
}

function AppRoutes() {
  const { path, navigate } = useRouter();
  const { isAuthenticated, checkingSession } = useAuth();

  useEffect(() => {
    if (!checkingSession && isAuthenticated && path === "/login") {
      navigate("/dashboard", { replace: true });
    }
  }, [checkingSession, isAuthenticated, path, navigate]);

  if (path === "/login") {
    return <AuthPage />;
  }

  return (
    <ProtectedRoute>
      <WorkspaceApp />
    </ProtectedRoute>
  );
}

export default function App() {
  return (
    <AuthProvider>
      <Router>
        <AppRoutes />
      </Router>
    </AuthProvider>
  );
}
