import { createContext, useCallback, useContext, useEffect, useMemo, useState } from "react";
import { api } from "../api/client.js";

const WorkspaceContext = createContext(null);

function readSaved() {
  try {
    return sessionStorage.getItem("sbom_project") || "";
  } catch {
    return "";
  }
}

// Shared by the Dashboard and Settings pages: the project list, which project is selected,
// and the one-time CI key shown right after it is created or rotated.
export function WorkspaceProvider({ children }) {
  const [projects, setProjects] = useState([]);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState("");
  const [selectedId, setSelectedIdState] = useState(readSaved);
  const [issuedKey, setIssuedKey] = useState(null); // { projectId, key }

  const setSelectedId = useCallback((id) => {
    setSelectedIdState(id);
    try {
      sessionStorage.setItem("sbom_project", id);
    } catch {
      // storage can be blocked; the selection just is not remembered
    }
  }, []);

  const refresh = useCallback(async () => {
    setLoading(true);
    setLoadError("");
    try {
      const list = await api("/projects");
      setProjects(list);
      setSelectedIdState((prev) => (prev && list.some((p) => p._id === prev) ? prev : list[0]?._id || ""));
    } catch (err) {
      setLoadError(err.message);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    refresh();
  }, [refresh]);

  const createProject = useCallback(async (name) => {
    const created = await api("/projects", { method: "POST", body: { name } });
    const { ciApiKeyPlain, ...project } = created;
    setProjects((prev) => [project, ...prev]);
    setSelectedId(project._id);
    if (ciApiKeyPlain) setIssuedKey({ projectId: project._id, key: ciApiKeyPlain });
    return project;
  }, [setSelectedId]);

  const replaceProject = useCallback((updated) => {
    const { ciApiKeyPlain, ...project } = updated;
    setProjects((prev) => prev.map((p) => (p._id === project._id ? project : p)));
    if (ciApiKeyPlain) setIssuedKey({ projectId: project._id, key: ciApiKeyPlain });
  }, []);

  const removeProject = useCallback((id) => {
    setProjects((prev) => {
      const rest = prev.filter((p) => p._id !== id);
      setSelectedIdState((cur) => (cur === id ? rest[0]?._id || "" : cur));
      return rest;
    });
  }, []);

  const value = useMemo(
    () => ({
      projects,
      loading,
      loadError,
      selectedId,
      setSelectedId,
      activeProject: projects.find((p) => p._id === selectedId) || null,
      issuedKey,
      createProject,
      replaceProject,
      removeProject,
      refresh,
    }),
    [projects, loading, loadError, selectedId, setSelectedId, issuedKey, createProject, replaceProject, removeProject, refresh]
  );
  return <WorkspaceContext.Provider value={value}>{children}</WorkspaceContext.Provider>;
}

export function useWorkspace() {
  const ctx = useContext(WorkspaceContext);
  if (!ctx) throw new Error("useWorkspace must be used inside <WorkspaceProvider>");
  return ctx;
}
