import { useEffect, useState } from "react";
import { api } from "../api/client.js";
import { EmptyState, LoadingState } from "../components/LoadingState.jsx";

const TYPE_LABELS = {
  scan: "Scans",
  finding: "Findings",
  project: "Project",
  settings: "Settings",
  team: "Team",
  security: "Security",
  automation: "Automatic",
  deletion: "Deletions",
  package: "Package changes",
};
const ROLE_LABELS = { developer: "Developer", security_lead: "Security lead", ci: "CI pipeline", system: "System" };

const when = (iso) => new Date(iso).toLocaleString([], { dateStyle: "medium", timeStyle: "short" });

function PackageList({ title, names }) {
  if (!names?.length) return null;
  return (
    <details className="pkg-detail">
      <summary>{title} ({names.length})</summary>
      <ul>{names.map((n) => <li key={n}><code>{n}</code></li>)}</ul>
    </details>
  );
}

// Complete history across every project the signed-in user owns or belongs to, including deleted ones
export default function HistoryPage() {
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [projectId, setProjectId] = useState("all");
  const [person, setPerson] = useState("all");
  const [type, setType] = useState("all");
  const [q, setQ] = useState("");
  const [search, setSearch] = useState("");
  const [page, setPage] = useState(1);

  useEffect(() => {
    const id = setTimeout(() => { setSearch(q.trim()); setPage(1); }, 350);
    return () => clearTimeout(id);
  }, [q]);

  useEffect(() => {
    let cancelled = false;
    setLoading(true);
    setError("");
    const params = new URLSearchParams({ projectId, page: String(page), limit: "25" });
    if (person !== "all") params.set("user", person);
    if (type !== "all") params.set("type", type);
    if (search) params.set("q", search);
    api(`/history?${params}`)
      .then((d) => !cancelled && setData(d))
      .catch((err) => !cancelled && setError(err.message))
      .finally(() => !cancelled && setLoading(false));
    return () => { cancelled = true; };
  }, [projectId, person, type, search, page]);

  const items = data?.items || [];
  const projects = data?.projects || [];
  const pagination = data?.pagination || { total: 0, page: 1, totalPages: 1 };
  const live = projects.filter((p) => !p.deleted);
  const gone = projects.filter((p) => p.deleted);
  const reset = (fn) => (e) => { fn(e.target.value); setPage(1); };

  return (
    <section className="card">
      <div className="table-toolbar">
        <div>
          <h3 style={{ margin: 0 }}>History</h3>
          <p className="muted small" style={{ margin: "2px 0 0" }}>
            Who did what and when, newest first. Deleted scans and projects stay listed, with the packages that were removed.
          </p>
        </div>
        <div className="filter-row">
          <select aria-label="Project" value={projectId} onChange={(e) => { setProjectId(e.target.value); setPerson("all"); setPage(1); }}>
            <option value="all">All projects</option>
            {live.map((p) => <option key={p._id} value={p._id}>{p.name}</option>)}
            {gone.length > 0 && (
              <optgroup label="Deleted projects">
                {gone.map((p) => <option key={p._id} value={p._id}>{p.name} (deleted)</option>)}
              </optgroup>
            )}
          </select>
          <select aria-label="Person" value={person} onChange={reset(setPerson)}>
            <option value="all">Everyone</option>
            {(data?.people || []).map((n) => <option key={n} value={n}>{n}</option>)}
          </select>
          <select aria-label="Type of action" value={type} onChange={reset(setType)}>
            <option value="all">All actions</option>
            {Object.entries(TYPE_LABELS).map(([v, l]) => <option key={v} value={v}>{l}</option>)}
          </select>
          <input type="search" aria-label="Search history" placeholder="Search text or package..." value={q} onChange={(e) => setQ(e.target.value)} />
        </div>
      </div>

      {error && <div className="alert alert-error" role="alert">{error}</div>}
      {loading && !data ? (
        <LoadingState message="Loading history..." />
      ) : items.length === 0 ? (
        <EmptyState title="Nothing recorded" description="No entries match these filters. Scans, deletions, finding updates, team and settings changes appear here as they happen." />
      ) : (
        <>
          <ol className="timeline">
            {items.map((a) => (
              <li key={a._id} className={`timeline-item ${a.type === "deletion" ? "is-deletion" : ""}`}>
                <div className="timeline-head">
                  <strong>{a.userName}</strong>
                  <span className={`badge role-${a.role}`}>{ROLE_LABELS[a.role] || a.role || "Member"}</span>
                  <span>{a.action}</span>
                  {a.projectName && <span className="badge">{a.projectName}</span>}
                  {a.projectDeleted && <span className="badge badge-deleted">project deleted</span>}
                </div>
                {a.detail && <div className="muted small">{a.detail}</div>}
                <PackageList title="Packages removed" names={a.meta?.removed} />
                <PackageList title="Packages added" names={a.meta?.added} />
                <div className="muted small">{when(a.createdAt)} · {TYPE_LABELS[a.type] || "Project"}</div>
              </li>
            ))}
          </ol>
          <div className="pager">
            <button className="btn-outline btn-sm" disabled={page <= 1} onClick={() => setPage(page - 1)}>Previous</button>
            <span className="muted small">Page {pagination.page} of {pagination.totalPages} ({pagination.total} entries)</span>
            <button className="btn-outline btn-sm" disabled={page >= pagination.totalPages} onClick={() => setPage(page + 1)}>Next</button>
          </div>
        </>
      )}
    </section>
  );
}
