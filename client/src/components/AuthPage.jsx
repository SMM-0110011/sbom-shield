import { useState } from "react";
import { Navigate, useLocation, useNavigate } from "react-router-dom";
import ThemeToggle from "../ThemeToggle.jsx";
import { useAuth } from "../context/AuthContext.jsx";

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;

// Same rules as the server, so people get the message before they submit
function passwordProblem(pw) {
  if (pw.length < 8) return "Password must be at least 8 characters long.";
  if (!/[A-Za-z]/.test(pw) || !/\d/.test(pw)) return "Password must contain at least one letter and one number.";
  return "";
}

export default function AuthPage() {
  const { login, register, isAuthenticated, checkingSession } = useAuth();
  const navigate = useNavigate();
  const location = useLocation();
  const [mode, setMode] = useState("login");
  const [form, setForm] = useState({ name: "", email: "", password: "", confirm: "" });
  const [error, setError] = useState("");
  const [submitting, setSubmitting] = useState(false);

  if (!checkingSession && isAuthenticated) return <Navigate to="/dashboard" replace />;

  function validate() {
    if (mode === "register" && form.name.trim().length < 2) return "Please enter your full name (at least 2 characters).";
    if (!EMAIL_RE.test(form.email.trim())) return "Please enter a valid email address.";
    if (!form.password) return "Password is required.";
    if (mode === "register") {
      const problem = passwordProblem(form.password);
      if (problem) return problem;
      if (form.password !== form.confirm) return "The two passwords do not match.";
    }
    return "";
  }

  async function handleSubmit(e) {
    e.preventDefault();
    const problem = validate();
    if (problem) {
      setError(problem);
      return;
    }
    setError("");
    setSubmitting(true);
    try {
      if (mode === "login") await login(form.email.trim(), form.password);
      else await register(form.name.trim(), form.email.trim(), form.password);
      navigate(location.state?.from || "/dashboard", { replace: true });
    } catch (err) {
      setError(err.message);
    } finally {
      setSubmitting(false);
    }
  }

  const field = (key) => ({ value: form[key], onChange: (e) => setForm({ ...form, [key]: e.target.value }) });
  const switchMode = (next) => {
    setMode(next);
    setError("");
  };

  return (
    <div className="auth-shell">
      <div className="auth-card">
        <div className="auth-header">
          <div className="brand-group">
            <img src="/favicon.svg" alt="SBOMShield logo" className="brand-logo" />
            <div>
              <h1 className="brand-title">SBOMShield <span className="version-pill">v2.6</span></h1>
              <p className="muted small">Software Supply-Chain Security &amp; SBOM Governance</p>
            </div>
          </div>
          <ThemeToggle />
        </div>

        <div className="tab-row" role="tablist">
          <button type="button" role="tab" aria-selected={mode === "login"} className={`tab-btn ${mode === "login" ? "active" : ""}`} onClick={() => switchMode("login")}>Log in</button>
          <button type="button" role="tab" aria-selected={mode === "register"} className={`tab-btn ${mode === "register" ? "active" : ""}`} onClick={() => switchMode("register")}>Create account</button>
        </div>

        {error && <div className="alert alert-error" role="alert">{error}</div>}

        <form onSubmit={handleSubmit} noValidate className="auth-form">
          {mode === "register" && (
            <label className="field">
              <span>Full Name</span>
              <input type="text" placeholder="e.g., Priya Sharma" autoComplete="name" {...field("name")} />
            </label>
          )}
          <label className="field">
            <span>Email Address</span>
            <input type="email" placeholder="you@company.com" autoComplete="email" {...field("email")} />
          </label>
          <label className="field">
            <span>Password</span>
            <input
              type="password"
              placeholder={mode === "register" ? "8+ characters, a letter and a number" : "Enter your password"}
              autoComplete={mode === "login" ? "current-password" : "new-password"}
              {...field("password")}
            />
          </label>
          {mode === "register" && (
            <label className="field">
              <span>Confirm Password</span>
              <input type="password" placeholder="Repeat the password" autoComplete="new-password" {...field("confirm")} />
            </label>
          )}
          {mode === "register" && (
            <p className="muted small">
              New accounts start as <strong>developer</strong>. Project owners and security leads can raise roles inside a project.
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
