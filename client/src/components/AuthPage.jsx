import { useState } from "react";
import ThemeToggle from "../ThemeToggle.jsx";
import { useAuth } from "../context/AuthContext.jsx";
import { useLocation, useNavigate } from "react-router-dom";

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;

export default function AuthPage() {
  const { login, register } = useAuth();
  const navigate = useNavigate();
  const location = useLocation();
  const [mode, setMode] = useState("login");
  const [form, setForm] = useState({ name: "", email: "", password: "" });
  const [error, setError] = useState("");
  const [submitting, setSubmitting] = useState(false);

  function validate() {
    if (mode === "register" && form.name.trim().length < 2) {
      return "Please enter your full name (at least 2 characters).";
    }
    if (!EMAIL_RE.test(form.email.trim())) {
      return "Please enter a valid email address.";
    }
    if (!form.password) {
      return "Password is required.";
    }
    if (mode === "register" && (form.password.length < 8 || !/[A-Za-z]/.test(form.password) || !/\d/.test(form.password))) {
      return "Password must be at least 8 characters and include a letter and a number.";
    }
    return "";
  }

  async function handleSubmit(e) {
    e.preventDefault();
    const validationErr = validate();
    if (validationErr) {
      setError(validationErr);
      return;
    }

    setError("");
    setSubmitting(true);
    const r =
      mode === "login"
        ? await login(form.email.trim(), form.password)
        : await register(form.name.trim(), form.email.trim(), form.password);
    if (!r.ok) {
      setError(r.data?.error || "Authentication failed. Please try again.");
      setSubmitting(false);
      return;
    }
    navigate(location.state?.from || "/dashboard", { replace: true });
  }

  return (
    <div className="auth-shell">
      <div className="auth-card">
        <div className="auth-header">
          <div className="brand-group">
            <img src="/favicon.svg" alt="SBOMShield logo" className="brand-logo" />
            <div>
              <h1 className="brand-title">SBOMShield <span className="version-pill">v2.6.3</span></h1>
              <p className="muted small">Software Supply-Chain Security &amp; SBOM Governance</p>
            </div>
          </div>
          <ThemeToggle />
        </div>

        <div className="tab-row">
          <button
            type="button"
            className={`tab-btn ${mode === "login" ? "active" : ""}`}
            onClick={() => { setMode("login"); setError(""); }}
          >
            Log in
          </button>
          <button
            type="button"
            className={`tab-btn ${mode === "register" ? "active" : ""}`}
            onClick={() => { setMode("register"); setError(""); }}
          >
            Create account
          </button>
        </div>

        {error && <div className="alert alert-error" role="alert">{error}</div>}

        <form onSubmit={handleSubmit} noValidate className="auth-form">
          {mode === "register" && (
            <label className="field">
              <span>Full Name</span>
              <input
                type="text"
                placeholder="e.g., Priya Sharma"
                value={form.name}
                onChange={(e) => setForm({ ...form, name: e.target.value })}
                autoComplete="name"
              />
            </label>
          )}
          <label className="field">
            <span>Email Address</span>
            <input
              type="email"
              placeholder="you@company.com"
              value={form.email}
              onChange={(e) => setForm({ ...form, email: e.target.value })}
              autoComplete="email"
            />
          </label>
          <label className="field">
            <span>Password</span>
            <input
              type="password"
              placeholder={mode === "register" ? "8+ characters, letters and numbers" : "Enter your password"}
              value={form.password}
              onChange={(e) => setForm({ ...form, password: e.target.value })}
              autoComplete={mode === "login" ? "current-password" : "new-password"}
            />
          </label>

          {mode === "register" && (
            <p className="muted small">
              New accounts start as <strong>developer</strong>. Project owners or security leads can elevate roles inside a project.
            </p>
          )}

          <button type="submit" className="btn-primary full-width" disabled={submitting}>
            {submitting ? "Please wait..." : mode === "login" ? "Log in" : "Sign up"}
          </button>
        </form>
      </div>
    </div>
  );
}
