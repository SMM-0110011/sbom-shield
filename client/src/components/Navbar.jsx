import { NavLink, useNavigate } from "react-router-dom";
import ThemeToggle from "../ThemeToggle.jsx";
import { useAuth } from "../context/AuthContext.jsx";
import BrandMark, { SUBTITLE } from "./BrandMark.jsx";


export default function Navbar() {
  const { user, logout } = useAuth();
  const navigate = useNavigate();

  async function handleLogout() {
    await logout();
    navigate("/login", { replace: true });
  }

  return (
    <header className="topbar">
      <BrandMark>
        <div className="muted small">{SUBTITLE} · signed in as <strong>{user?.name}</strong></div>
      </BrandMark>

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
