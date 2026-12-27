import { useState } from "react";
import { useWorkspace } from "../context/WorkspaceContext.jsx";

// Project picker and "new project" form, shown at the top of Dashboard and Settings
export default function ProjectBar({ onMessage }) {
  const { projects, selectedId, setSelectedId, createProject } = useWorkspace();
  const [name, setName] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  async function handleCreate(e) {
    e.preventDefault();
    if (name.trim().length < 2) {
      setError("Project name must be at least 2 characters.");
      return;
    }
    setBusy(true);
    setError("");
    try {
      const p = await createProject(name.trim());
      setName("");
      onMessage?.({ type: "success", text: `Project "${p.name}" created. Copy its CI key from Policy & Team now; it is shown only once.` });
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <>
      {error && <div className="alert alert-error" role="alert">{error}</div>}
      <section className="toolbar-card">
        <div className="project-select-wrap">
          <select aria-label="Project" value={selectedId} onChange={(e) => setSelectedId(e.target.value)} disabled={projects.length === 0}>
            {projects.length === 0 && <option value="">No projects yet</option>}
            {projects.map((p) => (
              <option key={p._id} value={p._id}>{p.name}</option>
            ))}
          </select>
        </div>
        <form onSubmit={handleCreate} className="inline-form">
          <input type="text" aria-label="New project name" placeholder="New project name..." value={name} onChange={(e) => setName(e.target.value)} maxLength={80} />
          <button type="submit" className="btn-primary" disabled={busy}>+ Project</button>
        </form>
      </section>
    </>
  );
}
