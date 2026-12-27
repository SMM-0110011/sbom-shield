import { useEffect, useState } from "react";
import { EmptyState, LoadingState } from "./LoadingState.jsx";
import BulkBar from "./BulkBar.jsx";

// Filtering, searching and paging all happen on the server, so large scans stay fast.
export default function FindingsTable({ scanId, findings, total, loading, filters, setFilters, pagination, onPage, onSelectFinding, onBulkDone }) {
  const [searchText, setSearchText] = useState(filters.q);
  const [picked, setPicked] = useState([]);

  // a selection only makes sense for the rows currently shown
  useEffect(() => {
    setPicked([]);
  }, [findings]);
  const allPicked = findings.length > 0 && picked.length === findings.length;
  const toggle = (id) => setPicked((p) => (p.includes(id) ? p.filter((x) => x !== id) : [...p, id]));

  // wait for a short pause in typing before asking the server
  useEffect(() => {
    const t = setTimeout(() => {
      if (searchText !== filters.q) setFilters({ ...filters, q: searchText });
    }, 350);
    return () => clearTimeout(t);
  }, [searchText, filters, setFilters]);

  return (
    <section className="card">
      <div className="table-toolbar">
        <h3>Findings ({total})</h3>
        <div className="filter-row">
          <input
            type="text"
            aria-label="Search findings"
            placeholder="Search package, CVE, license..."
            value={searchText}
            onChange={(e) => setSearchText(e.target.value)}
            className="search-input"
          />
          <select aria-label="Severity" value={filters.severity} onChange={(e) => setFilters({ ...filters, severity: e.target.value })}>
            <option value="all">All Severities</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
            <option value="none">None / License</option>
          </select>
          <select aria-label="Status" value={filters.status} onChange={(e) => setFilters({ ...filters, status: e.target.value })}>
            <option value="all">All Statuses</option>
            <option value="open">Open</option>
            <option value="in_progress">In Progress</option>
            <option value="patched">Patched</option>
            <option value="accepted_risk">Accepted Risk</option>
          </select>
        </div>
      </div>

      {picked.length > 0 && (
        <BulkBar scanId={scanId} ids={picked} onClear={() => setPicked([])} onDone={() => { setPicked([]); onBulkDone(); }} />
      )}

      {loading ? (
        <LoadingState message="Loading findings..." />
      ) : findings.length === 0 ? (
        <EmptyState title="No matching findings" description="Try clearing your filters or run a new dependency scan above." />
      ) : (
        <>
          <div className="table-wrap">
            <table className="findings-table">
              <thead>
                <tr>
                  <th className="check-col"><input type="checkbox" aria-label="Select all rows" checked={allPicked} onChange={() => setPicked(allPicked ? [] : findings.map((f) => f._id))} /></th>
                  <th>Package</th><th>Version</th><th>CVE / Intel</th><th>Severity</th><th>License</th><th>Fix</th><th>Status</th>
                </tr>
              </thead>
              <tbody>
                {findings.map((f) => (
                  <tr key={f._id} onClick={() => onSelectFinding(f)} className="clickable-row">
                    <td className="check-col" onClick={(e) => e.stopPropagation()}>
                      <input type="checkbox" aria-label={`Select ${f.packageName}`} checked={picked.includes(f._id)} onChange={() => toggle(f._id)} />
                    </td>
                    <td>
                      <div className="pkg-name">{f.packageName}</div>
                      <div className="muted small">{f.dependencyType}{f.parentPackage ? ` via ${f.parentPackage}` : ""}</div>
                    </td>
                    <td><code>{f.installedVersion}</code></td>
                    <td>
                      <div>{f.cveId || <span className="muted">—</span>}</div>
                      <div className="intel-tags">
                        {f.isKev && <span className="badge badge-kev">CISA KEV</span>}
                        {f.epssScore > 0 && <span className="badge badge-epss">EPSS {Number(f.epssScore).toFixed(1)}%</span>}
                      </div>
                    </td>
                    <td><span className={`badge sev-${f.severity}`}>{f.severity}</span></td>
                    <td><span className={`badge lic-${f.licenseRisk}`}>{f.license}</span></td>
                    <td>{f.fixedVersion ? <code>{f.fixedVersion}</code> : <span className="muted">—</span>}</td>
                    <td><span className={`badge status-${f.status}`}>{f.status.replace("_", " ")}</span></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <div className="pager">
            <button className="btn-outline btn-sm" disabled={pagination.page <= 1} onClick={() => onPage(pagination.page - 1)}>Previous</button>
            <span className="muted small">Page {pagination.page} of {pagination.totalPages}</span>
            <button className="btn-outline btn-sm" disabled={pagination.page >= pagination.totalPages} onClick={() => onPage(pagination.page + 1)}>Next</button>
          </div>
        </>
      )}
    </section>
  );
}
