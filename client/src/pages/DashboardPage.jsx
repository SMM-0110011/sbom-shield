import { Suspense, lazy, useCallback, useEffect, useState } from "react";
import { api } from "../api/client.js";
import { useWorkspace } from "../context/WorkspaceContext.jsx";
import ProjectBar from "../components/ProjectBar.jsx";
import KpiCards from "../components/KpiCards.jsx";
import ScanSummary from "../components/ScanSummary.jsx";
import FindingsTable from "../components/FindingsTable.jsx";
import ScanComparePanel from "../components/ScanComparePanel.jsx";
import FindingDrawer from "../components/FindingDrawer.jsx";
import { EmptyState, LoadingState } from "../components/LoadingState.jsx";

// The chart library is the heaviest part of the app, so it is downloaded only when a scan is on screen
const SeverityChart = lazy(() => import("../components/SeverityChart.jsx"));
const TrendChart = lazy(() => import("../components/TrendChart.jsx"));

const PAGE_SIZE = 25;
const NO_BANNER = { type: "", text: "" };
const EXPORTS = [
  ["csv", "CSV", "csv"],
  ["cyclonedx", "CycloneDX", "cdx.json"],
  ["spdx", "SPDX", "spdx.json"],
  ["vex", "VEX", "vex.json"],
];

export default function DashboardPage() {
  const { projects, loading: projectsLoading, loadError, selectedId } = useWorkspace();
  const [githubUrl, setGithubUrl] = useState("");
  const [scans, setScans] = useState([]);
  const [selectedScanId, setSelectedScanId] = useState("");
  const [scan, setScan] = useState(null);
  const [findings, setFindings] = useState([]);
  const [pagination, setPagination] = useState({ total: 0, page: 1, totalPages: 1 });
  const [filters, setFilters] = useState({ severity: "all", status: "all", q: "" });
  const [page, setPage] = useState(1);
  const [findingsLoading, setFindingsLoading] = useState(false);
  const [busy, setBusy] = useState(false);
  const [banner, setBanner] = useState(NO_BANNER);
  const [activeFinding, setActiveFinding] = useState(null);
  const [reloadKey, setReloadKey] = useState(0);

  // scan history for the selected project
  useEffect(() => {
    let cancelled = false;
    setScans([]);
    setSelectedScanId("");
    setScan(null);
    setFindings([]);
    if (!selectedId) return undefined;
    api(`/projects/${selectedId}/scans`)
      .then((list) => {
        if (cancelled) return;
        setScans(list);
        setSelectedScanId(list[0]?._id || "");
      })
      .catch((err) => !cancelled && setBanner({ type: "error", text: err.message }));
    return () => {
      cancelled = true;
    };
  }, [selectedId]);

  // findings for the selected scan, filtered and paged by the server
  useEffect(() => {
    if (!selectedScanId) return undefined;
    let cancelled = false;
    setFindingsLoading(true);
    const params = new URLSearchParams({ page: String(page), limit: String(PAGE_SIZE) });
    if (filters.severity !== "all") params.set("severity", filters.severity);
    if (filters.status !== "all") params.set("status", filters.status);
    if (filters.q.trim()) params.set("q", filters.q.trim());
    api(`/scans/${selectedScanId}?${params}`)
      .then((data) => {
        if (cancelled) return;
        setScan(data.scan);
        setFindings(data.findings);
        setPagination(data.pagination);
      })
      .catch((err) => !cancelled && setBanner({ type: "error", text: err.message }))
      .finally(() => !cancelled && setFindingsLoading(false));
    return () => {
      cancelled = true;
    };
  }, [selectedScanId, page, filters, reloadKey]);

  const changeFilters = useCallback((next) => {
    setFilters(next);
    setPage(1);
  }, []);

  function afterNewScan(newScans) {
    setScans((prev) => [...newScans, ...prev]);
    setPage(1);
    setSelectedScanId(newScans[0]._id);
  }

  async function handleUpload(e) {
    const file = e.target.files?.[0];
    e.target.value = "";
    if (!file || !selectedId) return;
    setBusy(true);
    setBanner(NO_BANNER);
    try {
      const form = new FormData();
      form.append("lockfile", file);
      const data = await api(`/scans/${selectedId}`, { method: "POST", form });
      afterNewScan([data.scan]);
      setBanner({ type: "success", text: `Scanned ${file.name} (${data.scan.totalPackages} packages).` });
    } catch (err) {
      setBanner({ type: "error", text: err.message });
    } finally {
      setBusy(false);
    }
  }

  async function handleGithub(e) {
    e.preventDefault();
    if (!githubUrl.trim() || !selectedId) {
      setBanner({ type: "error", text: "Select a project and enter a GitHub repository URL." });
      return;
    }
    setBusy(true);
    setBanner(NO_BANNER);
    try {
      const data = await api(`/scans/${selectedId}/github`, { method: "POST", body: { repoUrl: githubUrl.trim() } });
      if (data.scans?.length) {
        afterNewScan(data.scans);
        setGithubUrl("");
        setBanner({ type: "success", text: `Scanned ${data.scans.length} manifest(s) from GitHub.` });
      }
    } catch (err) {
      setBanner({ type: "error", text: err.message });
    } finally {
      setBusy(false);
    }
  }

  async function handleDeleteScan() {
    if (!selectedScanId || !window.confirm("Delete this scan and all its findings?")) return;
    try {
      await api(`/scans/${selectedScanId}`, { method: "DELETE" });
      const rest = scans.filter((s) => s._id !== selectedScanId);
      setScans(rest);
      setSelectedScanId(rest[0]?._id || "");
      if (rest.length === 0) {
        setScan(null);
        setFindings([]);
      }
      setBanner({ type: "success", text: "Scan deleted." });
    } catch (err) {
      setBanner({ type: "error", text: err.message });
    }
  }

  async function handleExport([format, , ext]) {
    try {
      const res = await api(`/scans/${selectedScanId}/export?format=${format}`, { raw: true });
      const url = URL.createObjectURL(await res.blob());
      const a = document.createElement("a");
      a.href = url;
      a.download = `sbomshield-${selectedScanId}.${ext}`;
      a.click();
      URL.revokeObjectURL(url);
    } catch (err) {
      setBanner({ type: "error", text: err.message });
    }
  }

  function handleFindingUpdated(updated) {
    setActiveFinding(updated);
    setFindings((prev) => prev.map((f) => (f._id === updated._id ? updated : f)));
  }

  return (
    <>
      {banner.text && (
        <div className={`alert ${banner.type === "error" ? "alert-error" : "alert-success"}`} role="status">
          <span>{banner.text}</span>
          <button className="banner-close" aria-label="Dismiss" onClick={() => setBanner(NO_BANNER)}>×</button>
        </div>
      )}
      {loadError && <div className="alert alert-error" role="alert">{loadError}</div>}

      <ProjectBar onMessage={setBanner} />

      {projectsLoading ? (
        <LoadingState message="Loading your projects..." />
      ) : projects.length === 0 ? (
        <EmptyState
          title="Welcome to SBOMShield"
          description="Create your first project above, then upload a lockfile (npm, Yarn, Bun, Poetry, Pipenv, pip, Go, Maven, CycloneDX) or scan a GitHub repository."
        />
      ) : (
        <>
          <section className="scan-controls card">
            <label className="btn-primary file-btn">
              {busy ? "Scanning..." : "Upload Manifest"}
              <input type="file" hidden accept=".json,.txt,.lock,.mod,.xml,.cdx,.toml" onChange={handleUpload} disabled={busy} />
            </label>

            <form onSubmit={handleGithub} className="inline-form grow">
              <input type="url" aria-label="GitHub repository URL" placeholder="https://github.com/owner/repo" value={githubUrl} onChange={(e) => setGithubUrl(e.target.value)} />
              <button type="submit" className="btn-outline" disabled={busy}>Scan GitHub</button>
            </form>

            {scans.length > 0 && (
              <div className="scan-actions">
                <select aria-label="Scan" value={selectedScanId} onChange={(e) => { setPage(1); setSelectedScanId(e.target.value); }}>
                  {scans.map((s) => (
                    <option key={s._id} value={s._id}>{s.fileName} ({new Date(s.scannedAt).toLocaleDateString()})</option>
                  ))}
                </select>
                {EXPORTS.map((x) => (
                  <button key={x[0]} className="btn-outline" onClick={() => handleExport(x)}>{x[1]}</button>
                ))}
                <button className="btn-danger btn-sm" onClick={handleDeleteScan}>Delete Scan</button>
              </div>
            )}
          </section>

          {!scan ? (
            scans.length === 0 ? (
              <EmptyState title="No scans in this project yet" description="Upload a dependency lockfile or paste a GitHub repository URL to analyze vulnerabilities and license risks." />
            ) : (
              <LoadingState message="Loading scan..." />
            )
          ) : (
            <>
              <ScanSummary scan={scan} />
              <KpiCards scan={scan} />
              <Suspense fallback={<LoadingState message="Loading charts..." />}>
                <div className="chart-row">
                  <SeverityChart counts={scan.severityCounts} noRisk={scan.noRiskCount} />
                  <TrendChart projectId={selectedId} fileName={scan.fileName} refreshKey={scans.length} />
                </div>
              </Suspense>
              <ScanComparePanel scans={scans} currentId={selectedScanId} />
              <FindingsTable
                scanId={selectedScanId}
                onBulkDone={() => setReloadKey((k) => k + 1)}
                findings={findings}
                total={pagination.total}
                loading={findingsLoading}
                filters={filters}
                setFilters={changeFilters}
                pagination={pagination}
                onPage={setPage}
                onSelectFinding={setActiveFinding}
              />
            </>
          )}
        </>
      )}

      <FindingDrawer finding={activeFinding} onClose={() => setActiveFinding(null)} onUpdated={handleFindingUpdated} />
    </>
  );
}
