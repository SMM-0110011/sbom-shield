import { Outlet } from "react-router-dom";
import Navbar from "./Navbar.jsx";
import { ProjectProvider } from "../context/ProjectContext.jsx";

export default function Layout() {
  return (
    <ProjectProvider>
      <div className="app-shell">
        <Navbar />
        <main className="page-container">
          <Outlet />
        </main>
      </div>
    </ProjectProvider>
  );
}
