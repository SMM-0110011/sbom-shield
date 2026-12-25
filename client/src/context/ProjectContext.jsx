import { createContext, useCallback, useContext, useEffect, useMemo, useState } from "react";
import { api } from "../api.js";
import { useAuth } from "./AuthContext.jsx";

const ProjectContext = createContext(null);

export function ProjectProvider({ children }) {
  const { isAuthenticated } = useAuth();
  const [projects, setProjects] = useState([]);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState("");
  const [selectedProjectId, setSelectedProjectId] = useState("");
  // A CI key is only returned by the server when it is created or rotated; keep it here until the user dismisses it
  const [revealedKey, setRevealedKey] = useState(null);

  const loadProjects = useCallback(async () => {
    setLoading(true);
    setLoadError("");
    const r = await api("/projects");
    if (r.ok && Array.isArray(r.data)) {
      setProjects(r.data);
      setSelectedProjectId((prev) => (prev && r.data.some((p) => p._id === prev) ? prev : r.data[0]?._id || ""));
    } else if (r.status !== 401) {
      setLoadError(r.data?.error || "Failed to load projects from the server.");
    }
    setLoading(false);
  }, []);

  useEffect(() => {
    if (isAuthenticated) loadProjects();
  }, [isAuthenticated, loadProjects]);

  const upsertProject = useCallback((project) => {
    const { ciApiKey, ...rest } = project;
    if (ciApiKey) setRevealedKey({ projectId: project._id, name: project.name, key: ciApiKey });
    setProjects((prev) => (prev.some((p) => p._id === rest._id) ? prev.map((p) => (p._id === rest._id ? rest : p)) : [rest, ...prev]));
  }, []);

  const removeProject = useCallback((id) => {
    setProjects((prev) => {
      const remaining = prev.filter((p) => p._id !== id);
      setSelectedProjectId((cur) => (cur === id ? remaining[0]?._id || "" : cur));
      return remaining;
    });
  }, []);

  const value = useMemo(
    () => ({
      projects,
      loading,
      loadError,
      reload: loadProjects,
      selectedProjectId,
      setSelectedProjectId,
      activeProject: projects.find((p) => p._id === selectedProjectId) || null,
      upsertProject,
      removeProject,
      revealedKey,
      dismissKey: () => setRevealedKey(null),
    }),
    [projects, loading, loadError, loadProjects, selectedProjectId, upsertProject, removeProject, revealedKey]
  );
  return <ProjectContext.Provider value={value}>{children}</ProjectContext.Provider>;
}

export function useProjects() {
  const ctx = useContext(ProjectContext);
  if (!ctx) throw new Error("useProjects must be used inside <ProjectProvider>");
  return ctx;
}
