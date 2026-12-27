import { Fragment, useCallback, useEffect, useState } from "react";
import { api } from "../api/client.js";
import { EmptyState, LoadingState } from "../components/LoadingState.jsx";

const PAGE_SIZE = 30;
const CHIPS = [
  ["all", "All"],
  ["kev", "CISA KEV"],
  ["critical", "Critical"],
  ["high", "High"],
  ["license", "License risks"],
  ["fixable", "Fix available"],
];

// Every package from the latest scan of every manifest file, across all projects the user can open
export default function PackagesPage() {
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [open, setOpen] = useState("");
  const [q, setQ] = useState("");
  const [debouncedQ, setDebouncedQ] = useState("");
  const [ecosystem, setEcosystem] = useState("all");
  const [projectId, setProjectId] = useState("all");
  const [chip, setChip] = useState("all");
  const [sort, setSort] = useState("risk");
  const [page, setPage] = useState(1);

  useEffect(() => {
    const t = setTimeout(() => {
      setDebouncedQ(q.trim());
      setPage(1);
    }, 300);
    return () => clearTimeout(t);
  }, [q]);

  const params = useCallback((paging) => {
    const p = new URLSearchParams({ sort });
    if (debouncedQ) p.set("q", debouncedQ);
    if (ecosystem !== "all") p.set("ecosystem", ecosystem);
    if (projectId !== "all") p.set("projectId", projectId);
    if (chip === "kev") p.set("kevOnly", "true");
    if (chip === "critical" || chip === "high") p.set("severity", chip);
    if (chip === "license") p.set("licenseRisk", "high");
    if (chip === "fixable") p.set("fixableOnly", "true");
    if (paging) {
      p.set("page", String(page));
      p.set("limit", String(PAGE_SIZE));
    }
    return p;
  }, [debouncedQ, ecosystem, projectId, chip, sort, page]);

  useEffect(() => {
    let cancelled = false;
    setLoading(true);
    setError("");
    api(`/packages?${params(true)}`)
      .then((d) => !cancelled && setData(d))
      .catch((err) => !cancelled && setError(err.message))
      .finally(() => !cancelled && setLoading(false));
    return () => {
      cancelled = true;
    };
  }, [params]);

  async function exportCsv() {
    try {
      const res = await api(`/packages/export?${params(false)}`, { raw: true });
      const url = URL.createObjectURL(await res.blob());
      const a = document.createElement("a");
      a.href = url;
      a.download = "sbomshield-all-packages.csv";
      a.click();
      URL.revokeObjectURL(url);
    } catch (err) {
      setError(err.message);
    }
  }

  const s = data?.summary;
  const pg = data?.pagination || { total: 0, page: 1, totalPages: 1 };
  const reset = (fn) => (e) => { fn(e.target.value); setPage(1); };

  return (
    <>
      <section className="card hero-banner">
        <div>
          <h2 style={{ margin: "0 0 4px" }}>All packages</h2>
          <p className="muted" style={{ margin: 0 }}>
            Latest scan of every file, across {s?.totalProjects ?? 0} project(s), without switching projects.
          </p>
        </div>
        <div className="hero-actions">
          {s && (
            <div className={`posture-pill grade-${s.posture.grade}`} title="Deterministic score from severity, KEV and license counts">
              <span className="posture-grade">{s.posture.grade}</span>
              <div><strong>{s.posture.score}/100</strong><br /><span className="small muted">Security score</span></div>
            </div>
          )}
          <button className="btn-outline" onClick={exportCsv} disabled={!data || data.packages.length === 0}>Export CSV</button>
        </div>
      </section>

      {error && <div className="alert alert-error" role="alert">{error}</div>}
      {data?.truncated && <div className="alert alert-warn">Very large portfolio: only the first 50,000 findings were read.</div>}

      {s && (
        <section className="kpi-grid">
          <div className="kpi-card"><span className="muted small">Unique packages</span><strong>{s.totalPackages}</strong></div>
          <div className="kpi-card critical"><span className="muted small">Critical</span><strong>{s.criticalCount}</strong></div>
          <div className="kpi-card high"><span className="muted small">High</span><strong>{s.highCount}</strong></div>
          <div className="kpi-card kev"><span className="muted small">CISA KEV</span><strong>{s.kevCount}</strong></div>
          <div className="kpi-card"><span className="muted small">Fix available</span><strong>{s.fixableCount}</strong></div>
        </section>
      )}

      <section className="card">
        <div className="chip-row" role="group" aria-label="Quick filters">
          {CHIPS.map(([id, label]) => (
            <button key={id} className={`chip ${chip === id ? "active" : ""}`} aria-pressed={chip === id} onClick={() => { setChip(id); setPage(1); }}>{label}</button>
          ))}
        </div>
        <div className="filter-row" style={{ margin: "10px 0" }}>
          <input className="search-input" aria-label="Search packages" placeholder="Search package, CVE, license, project..." value={q} onChange={(e) => setQ(e.target.value)} />
          <select aria-label="Project" value={projectId} onChange={reset(setProjectId)}>
            <option value="all">All projects</option>
            {(data?.projects || []).map((p) => <option key={p._id} value={p._id}>{p.name}</option>)}
          </select>
          <select aria-label="Ecosystem" value={ecosystem} onChange={reset(setEcosystem)}>
            <option value="all">All ecosystems</option>
            {(data?.ecosystems || []).map((e) => <option key={e} value={e}>{e}</option>)}
          </select>
          <select aria-label="Sort" value={sort} onChange={reset(setSort)}>
            <option value="risk">Sort: risk</option>
            <option value="epss">Sort: EPSS</option>
            <option value="projects">Sort: most projects</option>
            <option value="name">Sort: name</option>
          </select>
        </div>

        {loading && !data ? (
          <LoadingState message="Loading packages..." />
        ) : !data || data.packages.length === 0 ? (
          <EmptyState title="No packages found" description="Scan a project first, or clear the filters." />
        ) : (
          <>
            <div className="table-wrap">
              <table className="findings-table">
                <thead><tr><th>Package</th><th>Version</th><th>Severity</th><th>Intel</th><th>License</th><th>Fix</th><th>Projects</th></tr></thead>
                <tbody>
                  {data.packages.map((p) => (
                    <Fragment key={p.key}>
                      <tr className="clickable-row" onClick={() => setOpen(open === p.key ? "" : p.key)}>
                        <td><div className="pkg-name">{p.packageName}</div><div className="muted small">{p.ecosystem} · {p.dependencyType}</div></td>
                        <td><code>{p.installedVersion}</code></td>
                        <td><span className={`badge sev-${p.worstSeverity}`}>{p.worstSeverity}</span></td>
                        <td>
                          {p.isKev && <span className="badge badge-kev">CISA KEV</span>}
                          {p.maxEpss > 0 && <span className="badge badge-epss">EPSS {Number(p.maxEpss).toFixed(1)}%</span>}
                        </td>
                        <td><span className={`badge lic-${p.licenseRisk}`}>{p.license}</span></td>
                        <td>{p.fixedVersion ? <code>{p.fixedVersion}</code> : <span className="muted">—</span>}</td>
                        <td>{p.projects.length}</td>
                      </tr>
                      {open === p.key && (
                        <tr className="detail-row">
                          <td colSpan={7}>
                            <div className="small"><strong>CVEs:</strong> {p.cveIds.length ? p.cveIds.join(", ") : "none"}</div>
                            <div className="small"><strong>Found in:</strong> {p.sources.map((x) => `${x.projectName} / ${x.fileName}`).join("; ")}</div>
                            <div className="small"><strong>Open findings:</strong> {p.openCount}</div>
                          </td>
                        </tr>
                      )}
                    </Fragment>
                  ))}
                </tbody>
              </table>
            </div>
            <div className="pager">
              <button className="btn-outline btn-sm" disabled={page <= 1} onClick={() => setPage(page - 1)}>Previous</button>
              <span className="muted small">Page {pg.page} of {pg.totalPages} ({pg.total} packages)</span>
              <button className="btn-outline btn-sm" disabled={page >= pg.totalPages} onClick={() => setPage(page + 1)}>Next</button>
            </div>
          </>
        )}
      </section>
    </>
  );
}
