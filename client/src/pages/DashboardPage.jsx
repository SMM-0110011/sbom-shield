import { lazy, Suspense, useCallback, useEffect, useState } from "react";
import { api } from "../api.js";
import { useProjects } from "../context/ProjectContext.jsx";
import ProjectBar from "../components/ProjectBar.jsx";
import KeyBanner from "../components/KeyBanner.jsx";
import ScanControls from "../components/ScanControls.jsx";
// The chart library is large, so it loads only when a scan is shown
const ScanSummary = lazy(() => import("../components/ScanSummary.jsx"));
import FindingsTable from "../components/FindingsTable.jsx";
import ScanChanges from "../components/ScanChanges.jsx";
import FindingDrawer from "../components/FindingDrawer.jsx";
import { LoadingState, EmptyState } from "../components/LoadingState.jsx";

const PAGE_SIZE = 25;
const NO_FILTERS = { severity: "all", status: "all", q: "" };

export default function DashboardPage() {
  const { projects, loading: projectsLoading, loadError, selectedProjectId } = useProjects();

  const [scans, setScans] = useState([]);
  const [selectedScanId, setSelectedScanId] = useState("");
  const [scanData, setScanData] = useState(null);
  const [scanLoading, setScanLoading] = useState(false);
  const [busy, setBusy] = useState(false);
  const [banner, setBanner] = useState({ type: "", text: "" });
  const [filters, setFilters] = useState(NO_FILTERS);
  const [debouncedQ, setDebouncedQ] = useState("");
  const [page, setPage] = useState(1);
  const [activeFinding, setActiveFinding] = useState(null);
  const [selected, setSelected] = useState(() => new Set());
  const [bulkBusy, setBulkBusy] = useState(false);
  const [reloadKey, setReloadKey] = useState(0);

  // Wait until the user stops typing before asking the server to search
  useEffect(() => {
    const t = setTimeout(() => setDebouncedQ(filters.q.trim()), 300);
    return () => clearTimeout(t);
  }, [filters.q]);

  const loadScans = useCallback(
    async (preferId) => {
      if (!selectedProjectId) {
        setScans([]);
        setSelectedScanId("");
        setScanData(null);
        return;
      }
      const r = await api(`/projects/${selectedProjectId}/scans`);
      if (!r.ok) {
        setBanner({ type: "error", text: r.data?.error || "Failed to fetch scan history." });
        return;
      }
      setScans(r.data);
      setSelectedScanId((prev) => preferId || (r.data.some((s) => s._id === prev) ? prev : r.data[0]?._id || ""));
      if (r.data.length === 0) setScanData(null);
    },
    [selectedProjectId]
  );

  useEffect(() => {
    setFilters(NO_FILTERS);
    setPage(1);
    loadScans();
  }, [loadScans]);

  // Findings for the chosen scan: the server filters, sorts and pages
  useEffect(() => {
    if (!selectedScanId) return;
    setSelected(new Set());
    let cancelled = false;
    setScanLoading(true);
    const params = new URLSearchParams({ page: String(page), limit: String(PAGE_SIZE) });
    if (filters.severity !== "all") params.set("severity", filters.severity);
    if (filters.status !== "all") params.set("status", filters.status);
    if (debouncedQ) params.set("q", debouncedQ);
    api(`/scans/${selectedScanId}?${params}`).then((r) => {
      if (cancelled) return;
      setScanLoading(false);
      if (r.ok && r.data?.scan) setScanData(r.data);
      else setBanner({ type: "error", text: r.data?.error || "Failed to load scan findings." });
    });
    return () => {
      cancelled = true;
    };
  }, [selectedScanId, page, filters.severity, filters.status, debouncedQ, reloadKey]);

  function changeFilters(patch) {
    setFilters((f) => ({ ...f, ...patch }));
    setPage(1);
  }

  function selectScan(id) {
    setSelectedScanId(id);
    setPage(1);
  }

  function toggleOne(id) {
    setSelected((prev) => {
      const next = new Set(prev);
      next.has(id) ? next.delete(id) : next.add(id);
      return next;
    });
  }

  function toggleAll(on) {
    setSelected(on ? new Set(scanData.findings.map((f) => f._id)) : new Set());
  }

  async function handleBulk(status) {
    setBulkBusy(true);
    const r = await api(`/scans/${selectedScanId}/findings`, { method: "PATCH", body: { ids: [...selected], status } });
    setBulkBusy(false);
    if (!r.ok) {
      setBanner({ type: "error", text: r.data?.error || "Bulk update failed." });
      return;
    }
    const { updated, skippedForRole } = r.data;
    const skipped = skippedForRole ? ` ${skippedForRole} Critical/High finding(s) were skipped: only a security lead can accept that risk.` : "";
    setBanner({ type: skipped ? "error" : "success", text: `${updated} finding(s) updated.${skipped}` });
    setSelected(new Set());
    setReloadKey((k) => k + 1); // fetch the page again so every row shows what the server really saved
  }

  async function handleUpload(e) {
    const file = e.target.files?.[0];
    e.target.value = "";
    if (!file || !selectedProjectId) return;
    setBusy(true);
    setBanner({ type: "", text: "" });
    const form = new FormData();
    form.append("lockfile", file);
    const r = await api(`/scans/${selectedProjectId}`, { method: "POST", form });
    setBusy(false);
    if (!r.ok) {
      setBanner({ type: "error", text: r.data?.error || "Scan failed." });
      return;
    }
    setPage(1);
    await loadScans(r.data.scan._id);
    setBanner({ type: "success", text: `Scanned ${file.name} (${r.data.scan.totalPackages} packages).` });
  }

  async function handleGithub(repoUrl) {
    setBusy(true);
    setBanner({ type: "", text: "" });
    const r = await api(`/scans/${selectedProjectId}/github`, { method: "POST", body: { repoUrl } });
    setBusy(false);
    if (!r.ok) {
      setBanner({ type: "error", text: r.data?.error || "GitHub scan failed." });
      return false;
    }
    setPage(1);
    await loadScans(r.data.scans[0]._id);
    const warn = r.data.warnings?.length ? ` Notes: ${r.data.warnings.join("; ")}` : "";
    setBanner({ type: "success", text: `Scanned ${r.data.scans.length} manifest(s) from GitHub.${warn}` });
    return true;
  }

  async function handleDeleteScan() {
    if (!selectedScanId || !window.confirm("Delete this scan and all its findings?")) return;
    const r = await api(`/scans/${selectedScanId}`, { method: "DELETE" });
    if (!r.ok) {
      setBanner({ type: "error", text: r.data?.error || "Could not delete scan." });
      return;
    }
    setScanData(null);
    setSelectedScanId("");
    await loadScans();
    setBanner({ type: "success", text: "Scan deleted." });
  }

  async function handleExport(format) {
    const r = await api(`/scans/${selectedScanId}/export?format=${format}`, { raw: true });
    if (!r.ok) {
      setBanner({ type: "error", text: "Export failed." });
      return;
    }
    const url = URL.createObjectURL(await r.res.blob());
    const a = document.createElement("a");
    a.href = url;
    a.download = `sbomshield-${selectedScanId}.${format === "cyclonedx" ? "cdx.json" : "csv"}`;
    a.click();
    URL.revokeObjectURL(url);
  }

  function handleFindingUpdated(updated) {
    setActiveFinding(updated);
    setScanData((prev) => (prev ? { ...prev, findings: prev.findings.map((f) => (f._id === updated._id ? updated : f)) } : prev));
  }

  return (
    <>
      {banner.text && (
        <div className={`alert ${banner.type === "error" ? "alert-error" : "alert-success"}`} role={banner.type === "error" ? "alert" : "status"}>
          <span>{banner.text}</span>
          <button className="banner-close" aria-label="Dismiss" onClick={() => setBanner({ type: "", text: "" })}>×</button>
        </div>
      )}
      <KeyBanner />
      <ProjectBar onMessage={setBanner} />

      {projectsLoading ? (
        <LoadingState message="Loading your projects..." />
      ) : loadError ? (
        <div className="alert alert-error" role="alert">{loadError}</div>
      ) : projects.length === 0 ? (
        <EmptyState
          title="Welcome to SBOMShield"
          description="Create your first project above, then upload a lockfile (npm, Bun, pip, Go, Maven, CycloneDX) or scan a GitHub repository."
        />
      ) : (
        <>
          <ScanControls
            busy={busy}
            scans={scans}
            selectedScanId={selectedScanId}
            onSelectScan={selectScan}
            onUpload={handleUpload}
            onGithub={handleGithub}
            onExport={handleExport}
            onDelete={handleDeleteScan}
          />
          {!scanData ? (
            scanLoading ? (
              <LoadingState message="Loading scan..." />
            ) : (
              <EmptyState
                title="No scans in this project yet"
                description="Upload a dependency lockfile or paste a GitHub repository URL to analyze vulnerabilities and license risks."
              />
            )
          ) : (
            <>
              <Suspense fallback={<LoadingState message="Loading charts..." />}>
                <ScanSummary scan={scanData.scan} scans={scans} />
              </Suspense>
              <ScanChanges scans={scans} selectedScanId={selectedScanId} />
              <FindingsTable
                findings={scanData.findings}
                pagination={scanData.pagination}
                loading={scanLoading}
                filters={filters}
                onFilterChange={changeFilters}
                onPageChange={setPage}
                onSelectFinding={setActiveFinding}
                selected={selected}
                onToggle={toggleOne}
                onToggleAll={toggleAll}
                onBulk={handleBulk}
                bulkBusy={bulkBusy}
              />
            </>
          )}
        </>
      )}

      <FindingDrawer finding={activeFinding} onClose={() => setActiveFinding(null)} onUpdated={handleFindingUpdated} />
    </>
  );
}
