import { NavLink, useNavigate } from "react-router-dom";
import ThemeToggle from "../ThemeToggle.jsx";
import { useAuth } from "../context/AuthContext.jsx";

const VERSION = "2.8";

export default function Navbar() {
  const { user, logout } = useAuth();
  const navigate = useNavigate();

  async function handleLogout() {
    await logout();
    navigate("/login", { replace: true });
  }

  return (
    <header className="topbar">
      <div className="brand-group">
        <img src="/favicon.svg" alt="SBOMShield logo" className="brand-logo" />
        <div>
          <h1 className="brand-title">SBOMShield <span className="version-pill">v{VERSION}</span></h1>
          <div className="muted small">Signed in as <strong>{user?.name}</strong></div>
        </div>
      </div>

      <nav className="nav-links" aria-label="Main">
        <NavLink to="/dashboard" className={({ isActive }) => `nav-btn ${isActive ? "active" : ""}`}>Dashboard</NavLink>
        <NavLink to="/packages" className={({ isActive }) => `nav-btn ${isActive ? "active" : ""}`}>Packages</NavLink>
        <NavLink to="/history" className={({ isActive }) => `nav-btn ${isActive ? "active" : ""}`}>History</NavLink>
        <NavLink to="/settings" className={({ isActive }) => `nav-btn ${isActive ? "active" : ""}`}>Policy &amp; Team</NavLink>
        <NavLink to="/account" className={({ isActive }) => `nav-btn ${isActive ? "active" : ""}`}>Account</NavLink>
        <NavLink to="/help" className={({ isActive }) => `nav-btn ${isActive ? "active" : ""}`}>Help</NavLink>
        <ThemeToggle />
        <button className="btn-outline" onClick={handleLogout}>Logout</button>
      </nav>
    </header>
  );
}
