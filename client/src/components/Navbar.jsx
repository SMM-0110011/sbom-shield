import ThemeToggle from "../ThemeToggle.jsx";
import { useAuth } from "../context/AuthContext.jsx";
import { useRouter } from "./Router.jsx";

export default function Navbar() {
  const { user, logout } = useAuth();
  const { path, navigate } = useRouter();

  function handleLogout() {
    logout();
    navigate("/login", { replace: true });
  }

  return (
    <header className="topbar">
      <div className="brand-group" onClick={() => navigate("/dashboard")} style={{ cursor: "pointer" }}>
        <img src="/favicon.svg" alt="SBOMShield logo" className="brand-logo" />
        <div>
          <h1 className="brand-title">SBOMShield <span className="version-pill">v2.5</span></h1>
          <div className="muted small">
            Signed in as <strong>{user?.name}</strong> ({user?.role})
          </div>
        </div>
      </div>

      <nav className="nav-links">
        <button
          className={`nav-btn ${path === "/dashboard" || path === "/" ? "active" : ""}`}
          onClick={() => navigate("/dashboard")}
        >
          Dashboard
        </button>
        <button
          className={`nav-btn ${path === "/settings" ? "active" : ""}`}
          onClick={() => navigate("/settings")}
        >
          Policy &amp; Team
        </button>
        <button
          className={`nav-btn ${path === "/help" ? "active" : ""}`}
          onClick={() => navigate("/help")}
        >
          Help
        </button>
        <ThemeToggle />
        <button className="btn-outline" onClick={handleLogout}>
          Logout
        </button>
      </nav>
    </header>
  );
}
