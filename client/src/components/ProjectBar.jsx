import { useState } from "react";
import { api } from "../api.js";
import { useProjects } from "../context/ProjectContext.jsx";

export default function ProjectBar({ onMessage }) {
  const { projects, selectedProjectId, setSelectedProjectId, upsertProject } = useProjects();
  const [name, setName] = useState("");
  const [busy, setBusy] = useState(false);

  async function handleCreate(e) {
    e.preventDefault();
    if (name.trim().length < 2) {
      onMessage({ type: "error", text: "Project name must be at least 2 characters." });
      return;
    }
    setBusy(true);
    const r = await api("/projects", { method: "POST", body: { name: name.trim() } });
    setBusy(false);
    if (!r.ok) {
      onMessage({ type: "error", text: r.data?.error || "Could not create project." });
      return;
    }
    upsertProject(r.data);
    setSelectedProjectId(r.data._id);
    setName("");
    onMessage({ type: "success", text: `Project "${r.data.name}" created.` });
  }

  return (
    <section className="toolbar-card">
      <div className="project-select-wrap">
        <select
          value={selectedProjectId}
          onChange={(e) => setSelectedProjectId(e.target.value)}
          disabled={projects.length === 0}
          aria-label="Select project"
        >
          {projects.length === 0 && <option value="">No projects yet</option>}
          {projects.map((p) => (
            <option key={p._id} value={p._id}>{p.name}</option>
          ))}
        </select>
      </div>
      <form onSubmit={handleCreate} className="inline-form">
        <input type="text" placeholder="New project name..." value={name} maxLength={80} onChange={(e) => setName(e.target.value)} aria-label="New project name" />
        <button type="submit" className="btn-primary" disabled={busy}>+ Project</button>
      </form>
    </section>
  );
}
