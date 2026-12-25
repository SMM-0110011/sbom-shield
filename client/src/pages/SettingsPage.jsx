import { useNavigate } from "react-router-dom";
import SettingsPanel from "../components/SettingsPanel.jsx";
import ProjectBar from "../components/ProjectBar.jsx";
import { useWorkspace } from "../context/WorkspaceContext.jsx";

export default function SettingsPage() {
  const { activeProject, replaceProject, removeProject } = useWorkspace();
  const navigate = useNavigate();
  return (
    <>
      <ProjectBar />
      <SettingsPanel
        project={activeProject}
        onProjectUpdated={replaceProject}
        onProjectDeleted={(id) => {
          removeProject(id);
          navigate("/dashboard");
        }}
      />
    </>
  );
}
