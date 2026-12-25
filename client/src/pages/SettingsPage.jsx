import { useNavigate } from "react-router-dom";
import { useProjects } from "../context/ProjectContext.jsx";
import ProjectBar from "../components/ProjectBar.jsx";
import KeyBanner from "../components/KeyBanner.jsx";
import SettingsPanel from "../components/SettingsPanel.jsx";
import { LoadingState } from "../components/LoadingState.jsx";
import { useState } from "react";

export default function SettingsPage() {
  const { activeProject, loading, upsertProject, removeProject } = useProjects();
  const navigate = useNavigate();
  const [banner, setBanner] = useState({ type: "", text: "" });

  return (
    <>
      {banner.text && <div className={`alert ${banner.type === "error" ? "alert-error" : "alert-success"}`}>{banner.text}</div>}
      <KeyBanner />
      <ProjectBar onMessage={setBanner} />
      {loading ? (
        <LoadingState message="Loading your projects..." />
      ) : (
        <SettingsPanel
          project={activeProject}
          onProjectUpdated={upsertProject}
          onProjectDeleted={(id) => {
            removeProject(id);
            navigate("/dashboard");
          }}
        />
      )}
    </>
  );
}
