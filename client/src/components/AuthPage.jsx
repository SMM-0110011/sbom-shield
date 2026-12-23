import { useState } from "react";
import ThemeToggle from "../ThemeToggle.jsx";
import { useAuth } from "../context/AuthContext.jsx";
import { useRouter } from "./Router.jsx";

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;

export default function AuthPage() {
  const { persistSession } = useAuth();
  const { navigate } = useRouter();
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
    if (mode === "register" && form.password.length < 6) {
      return "Password must be at least 6 characters long.";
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
    try {
      const endpoint = mode === "login" ? "/api/auth/login" : "/api/auth/register";
      const payload =
        mode === "login"
          ? { email: form.email.trim(), password: form.password }
          : { name: form.name.trim(), email: form.email.trim(), password: form.password };

      const res = await fetch(endpoint, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        setError(data.error || "Authentication failed. Please try again.");
        return;
      }
      persistSession(data.token, data.user);
      navigate("/dashboard", { replace: true });
    } catch {
      setError("Unable to reach the server. Please check that the backend is running.");
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="auth-shell">
      <div className="auth-card">
        <div className="auth-header">
          <div className="brand-group">
            <img src="/favicon.svg" alt="SBOMShield logo" className="brand-logo" />
            <div>
              <h1 className="brand-title">SBOMShield <span className="version-pill">v2.5</span></h1>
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
              placeholder={mode === "register" ? "At least 6 characters" : "Enter your password"}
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
