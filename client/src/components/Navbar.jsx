import { NavLink, useNavigate } from "react-router-dom";
import ThemeToggle from "../ThemeToggle.jsx";
import { useAuth } from "../context/AuthContext.jsx";

const links = [
  { to: "/dashboard", label: "Dashboard" },
  { to: "/settings", label: "Policy & Team" },
  { to: "/account", label: "Account" },
  { to: "/help", label: "Help" },
];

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
          <h1 className="brand-title">SBOMShield <span className="version-pill">v2.6.3</span></h1>
          <div className="muted small">
            Signed in as <strong>{user?.name}</strong> ({user?.role})
          </div>
        </div>
      </div>

      <nav className="nav-links" aria-label="Main">
        {links.map((l) => (
          <NavLink key={l.to} to={l.to} className={({ isActive }) => `nav-btn ${isActive ? "active" : ""}`}>
            {l.label}
          </NavLink>
        ))}
        <ThemeToggle />
        <button className="btn-outline" onClick={handleLogout}>Logout</button>
      </nav>
    </header>
  );
}
