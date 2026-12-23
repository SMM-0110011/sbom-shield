import { EmptyState, LoadingState } from "./LoadingState.jsx";

export default function FindingsTable({
  findings,
  loading,
  severityFilter,
  setSeverityFilter,
  statusFilter,
  setStatusFilter,
  searchQuery,
  setSearchQuery,
  onSelectFinding,
}) {
  const filtered = (findings || []).filter((f) => {
    if (severityFilter !== "all" && f.severity !== severityFilter) return false;
    if (statusFilter !== "all" && f.status !== statusFilter) return false;
    if (searchQuery.trim()) {
      const q = searchQuery.toLowerCase();
      const hay = `${f.packageName} ${f.cveId || ""} ${f.license || ""} ${f.parentPackage || ""}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });

  return (
    <section className="card">
      <div className="table-toolbar">
        <h3>Findings ({filtered.length})</h3>
        <div className="filter-row">
          <input
            type="text"
            placeholder="Search package, CVE, license..."
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            className="search-input"
          />
          <select value={severityFilter} onChange={(e) => setSeverityFilter(e.target.value)}>
            <option value="all">All Severities</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
            <option value="none">None / License</option>
          </select>
          <select value={statusFilter} onChange={(e) => setStatusFilter(e.target.value)}>
            <option value="all">All Statuses</option>
            <option value="open">Open</option>
            <option value="in_progress">In Progress</option>
            <option value="patched">Patched</option>
            <option value="accepted_risk">Accepted Risk</option>
          </select>
        </div>
      </div>

      {loading ? (
        <LoadingState message="Loading findings..." />
      ) : filtered.length === 0 ? (
        <EmptyState
          title="No matching findings"
          description="Try clearing your filters or run a new dependency scan above."
        />
      ) : (
        <div className="table-wrap">
          <table className="findings-table">
            <thead>
              <tr>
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
              {filtered.map((f) => (
                <tr key={f._id} onClick={() => onSelectFinding(f)} className="clickable-row">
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
        </div>
      )}
    </section>
  );
}
