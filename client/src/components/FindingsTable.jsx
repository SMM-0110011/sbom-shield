import { EmptyState, LoadingState } from "./LoadingState.jsx";

// Filtering, sorting and paging are done by MongoDB (see GET /api/scans/:id); this component only shows the result
export default function FindingsTable({
  findings,
  pagination,
  loading,
  filters,
  onFilterChange,
  onPageChange,
  onSelectFinding,
  selected,
  onToggle,
  onToggleAll,
  onBulk,
  bulkBusy,
}) {
  const total = pagination?.total ?? findings.length;
  const page = pagination?.page ?? 1;
  const totalPages = pagination?.totalPages ?? 1;

  return (
    <section className="card">
      <div className="table-toolbar">
        <h3>Findings ({total})</h3>
        <div className="filter-row">
          <input
            type="search"
            placeholder="Search package, CVE, license..."
            value={filters.q}
            onChange={(e) => onFilterChange({ q: e.target.value })}
            className="search-input"
            aria-label="Search findings"
          />
          <select value={filters.severity} onChange={(e) => onFilterChange({ severity: e.target.value })} aria-label="Severity filter">
            <option value="all">All Severities</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
            <option value="none">None / License</option>
          </select>
          <select value={filters.status} onChange={(e) => onFilterChange({ status: e.target.value })} aria-label="Status filter">
            <option value="all">All Statuses</option>
            <option value="open">Open</option>
            <option value="in_progress">In Progress</option>
            <option value="patched">Patched</option>
            <option value="accepted_risk">Accepted Risk</option>
          </select>
        </div>
      </div>

      {selected.size > 0 && (
        <div className="bulk-bar" role="region" aria-label="Bulk actions">
          <strong>{selected.size} selected</strong>
          <select defaultValue="" onChange={(e) => { if (e.target.value) { onBulk(e.target.value); e.target.value = ""; } }} disabled={bulkBusy} aria-label="Set status for selected">
            <option value="">Set status…</option>
            <option value="open">Open</option>
            <option value="in_progress">In Progress</option>
            <option value="patched">Patched</option>
            <option value="accepted_risk">Accepted Risk</option>
          </select>
          <button className="btn-outline btn-sm" onClick={() => onToggleAll(false)}>Clear</button>
        </div>
      )}

      {loading ? (
        <LoadingState message="Loading findings..." />
      ) : findings.length === 0 ? (
        <EmptyState
          title="No matching findings"
          description="Try clearing your filters or run a new dependency scan above."
        />
      ) : (
        <div className="table-wrap">
          <table className="findings-table">
            <thead>
              <tr>
                <th className="check-col">
                  <input type="checkbox" aria-label="Select all on this page" checked={findings.length > 0 && findings.every((f) => selected.has(f._id))} onChange={(e) => onToggleAll(e.target.checked)} />
                </th>
                <th>Package</th>
                <th>Version</th>
                <th>CVE / Intel</th>
                <th>Severity</th>
                <th>License</th>
                <th>Fix</th>
                <th>Status</th>
              </tr>
            </thead>
            <tbody>
              {findings.map((f) => (
                <tr key={f._id} onClick={() => onSelectFinding(f)} className="clickable-row">
                  <td className="check-col" onClick={(e) => e.stopPropagation()}>
                    <input type="checkbox" aria-label={`Select ${f.packageName}`} checked={selected.has(f._id)} onChange={() => onToggle(f._id)} />
                  </td>
                  <td>
                    <div className="pkg-name">{f.packageName}</div>
                    <div className="muted small">
                      {f.dependencyType}
                      {f.parentPackage ? ` via ${f.parentPackage}` : ""}
                    </div>
                  </td>
                  <td><code>{f.installedVersion}</code></td>
                  <td>
                    <div>{f.cveId || <span className="muted">—</span>}</div>
                    <div className="intel-tags">
                      {f.isKev && <span className="badge badge-kev">CISA KEV</span>}
                      {f.epssScore > 0 && <span className="badge badge-epss">EPSS {Number(f.epssScore).toFixed(1)}%</span>}
                    </div>
                  </td>
                  <td>
                    <span className={`badge sev-${f.severity}`}>{f.severity}</span>
                  </td>
                  <td>
                    <span className={`badge lic-${f.licenseRisk}`}>{f.license}</span>
                  </td>
                  <td>{f.fixedVersion ? <code>{f.fixedVersion}</code> : <span className="muted">—</span>}</td>
                  <td>
                    <span className={`badge status-${f.status}`}>{f.status.replace("_", " ")}</span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          <div className="pager">
            <button className="btn-outline btn-sm" disabled={page <= 1} onClick={() => onPageChange(page - 1)}>Previous</button>
            <span className="muted small">Page {page} of {totalPages}</span>
            <button className="btn-outline btn-sm" disabled={page >= totalPages} onClick={() => onPageChange(page + 1)}>Next</button>
          </div>
        </div>
      )}
    </section>
  );
}
