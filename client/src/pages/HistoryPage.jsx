import { useEffect, useState } from "react";
import { api } from "../api/client.js";
import { useWorkspace } from "../context/WorkspaceContext.jsx";
import ProjectBar from "../components/ProjectBar.jsx";
import { EmptyState, LoadingState } from "../components/LoadingState.jsx";

const TYPE_LABELS = {
  scan: "Scans",
  finding: "Findings",
  project: "Project",
  settings: "Settings",
  team: "Team",
  security: "Security",
  automation: "Automatic",
};

const ROLE_LABELS = { developer: "Developer", security_lead: "Security lead", ci: "CI pipeline", system: "System" };

function when(iso) {
  const d = new Date(iso);
  return d.toLocaleString([], { dateStyle: "medium", timeStyle: "short" });
}

// Project history: who did what and when. Every member of the project can read it.
export default function HistoryPage() {
  const { selectedId, activeProject } = useWorkspace();
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [person, setPerson] = useState("all");
  const [type, setType] = useState("all");
  const [page, setPage] = useState(1);

  useEffect(() => {
    setPerson("all");
    setType("all");
    setPage(1);
  }, [selectedId]);

  useEffect(() => {
    if (!selectedId) return undefined;
    let cancelled = false;
    setLoading(true);
    setError("");
    const params = new URLSearchParams({ page: String(page), limit: "25" });
    if (person !== "all") params.set("user", person);
    if (type !== "all") params.set("type", type);
    api(`/projects/${selectedId}/activity?${params}`)
      .then((d) => !cancelled && setData(d))
      .catch((err) => !cancelled && setError(err.message))
      .finally(() => !cancelled && setLoading(false));
    return () => {
      cancelled = true;
    };
  }, [selectedId, person, type, page]);

  const items = data?.items || [];
  const pagination = data?.pagination || { total: 0, page: 1, totalPages: 1 };

  return (
    <>
      <ProjectBar />
      <section className="card">
        <div className="table-toolbar">
          <div>
            <h3 style={{ margin: 0 }}>History{activeProject ? `: ${activeProject.name}` : ""}</h3>
            <p className="muted small" style={{ margin: "2px 0 0" }}>Who did what in this project, newest first.</p>
          </div>
          <div className="filter-row">
            <select aria-label="Person" value={person} onChange={(e) => { setPerson(e.target.value); setPage(1); }}>
              <option value="all">Everyone</option>
              {(data?.people || []).map((n) => <option key={n} value={n}>{n}</option>)}
            </select>
            <select aria-label="Type of action" value={type} onChange={(e) => { setType(e.target.value); setPage(1); }}>
              <option value="all">All actions</option>
              {Object.entries(TYPE_LABELS).map(([v, l]) => <option key={v} value={v}>{l}</option>)}
            </select>
          </div>
        </div>

        {error && <div className="alert alert-error" role="alert">{error}</div>}
        {!selectedId ? (
          <EmptyState title="No project selected" description="Create or select a project to see its history." />
        ) : loading && !data ? (
          <LoadingState message="Loading history..." />
        ) : items.length === 0 ? (
          <EmptyState title="Nothing recorded yet" description="Scans, finding updates, team changes and settings changes appear here as they happen." />
        ) : (
          <>
            <ol className="timeline">
              {items.map((a) => (
                <li key={a._id} className="timeline-item">
                  <div className="timeline-head">
                    <strong>{a.userName}</strong>
                    <span className={`badge role-${a.role}`}>{ROLE_LABELS[a.role] || a.role || "Member"}</span>
                    <span>{a.action}</span>
                  </div>
                  {a.detail && <div className="muted small">{a.detail}</div>}
                  <div className="muted small">
                    {when(a.createdAt)} · {TYPE_LABELS[a.type] || "Project"}
                  </div>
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
    </>
  );
}
