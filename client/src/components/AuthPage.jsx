import { useState } from "react";
import { Link, Navigate, useLocation, useNavigate } from "react-router-dom";
import ThemeToggle from "../ThemeToggle.jsx";
import { useAuth } from "../context/AuthContext.jsx";
import { api } from "../api/client.js";
import BrandMark from "./BrandMark.jsx";

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;

// Same rules as the server, so people get the message before they submit
function passwordProblem(pw) {
  if (pw.length < 8) return "Password must be at least 8 characters long.";
  if (!/[A-Za-z]/.test(pw) || !/\d/.test(pw)) return "Password must contain at least one letter and one number.";
  return "";
}

export default function AuthPage() {
  const { login, register, verifyTwoFactor, isAuthenticated, checkingSession } = useAuth();
  const navigate = useNavigate();
  const location = useLocation();
  const [mode, setMode] = useState("login");
  const [form, setForm] = useState({ name: "", email: "", password: "", confirm: "" });
  const [error, setError] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [challenge, setChallenge] = useState("");
  const [code, setCode] = useState("");
  const [useRecovery, setUseRecovery] = useState(false);
  const [notice, setNotice] = useState("");
  const [unverified, setUnverified] = useState(false);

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

  async function resend() {
    try {
      await api("/auth/resend-verification", { method: "POST", body: { email: form.email.trim() } });
      setError("");
      setNotice("If that account exists and is unverified, a new link is on its way.");
    } catch (err) {
      setError(err.message);
    }
  }

  async function handleSubmit(e) {
    e.preventDefault();
    const problem = challenge ? (code.trim() ? "" : "Enter the code from your authenticator app.") : validate();
    if (problem) {
      setError(problem);
      return;
    }
    setError("");
    setSubmitting(true);
    try {
      if (challenge) {
        await verifyTwoFactor(challenge, useRecovery ? { recoveryCode: code.trim() } : { code: code.trim() });
      } else if (mode === "login") {
        const r = await login(form.email.trim(), form.password);
        if (r.twoFactor) { setChallenge(r.challenge); setCode(""); return; }
      } else {
        const r = await register(form.name.trim(), form.email.trim(), form.password);
        if (r.verificationRequired) {
          setNotice("Account created. Check your email and open the verification link, then log in.");
          setMode("login");
          return;
        }
      }
      navigate(location.state?.from || "/dashboard", { replace: true });
    } catch (err) {
      setUnverified(err.status === 403 && err.data?.code === "EMAIL_NOT_VERIFIED");
      if (challenge && /expired|sign in again/i.test(err.message)) setChallenge("");
      setError(err.message);
    } finally {
      setSubmitting(false);
    }
  }

  const field = (key) => ({ value: form[key], onChange: (e) => setForm({ ...form, [key]: e.target.value }) });
  const switchMode = (next) => {
    setMode(next);
    setNotice("");
    setUnverified(false);
    setError("");
  };

  return (
    <div className="auth-shell">
      <div className="auth-card">
        <div className="auth-header">
          <BrandMark large />
          <ThemeToggle />
        </div>

        {!challenge && <div className="tab-row" role="tablist">
          <button type="button" role="tab" aria-selected={mode === "login"} className={`tab-btn ${mode === "login" ? "active" : ""}`} onClick={() => switchMode("login")}>Log in</button>
          <button type="button" role="tab" aria-selected={mode === "register"} className={`tab-btn ${mode === "register" ? "active" : ""}`} onClick={() => switchMode("register")}>Create account</button>
        </div>}
        {notice && <div className="alert alert-success" role="status">{notice}</div>}

        {error && <div className="alert alert-error" role="alert">{error}{unverified && <> <button type="button" className="link-btn" onClick={resend}>Send the link again</button></>}</div>}

        {challenge ? (
        <form onSubmit={handleSubmit} noValidate className="auth-form">
          <p><strong>Two-factor check.</strong> {useRecovery ? "Enter one of your recovery codes." : "Enter the 6-digit code from your authenticator app."}</p>
          <label className="field">
            <span>{useRecovery ? "Recovery code" : "Code"}</span>
            <input type="text" inputMode={useRecovery ? "text" : "numeric"} autoComplete="one-time-code" autoFocus value={code} onChange={(e) => setCode(e.target.value)} placeholder={useRecovery ? "xxxxx-xxxxx" : "123456"} />
          </label>
          <button type="submit" className="btn-primary full-width" disabled={submitting}>{submitting ? "Checking..." : "Verify and log in"}</button>
          <div className="auth-links">
            <button type="button" className="link-btn" onClick={() => { setUseRecovery(!useRecovery); setCode(""); setError(""); }}>{useRecovery ? "Use the app code" : "Lost your phone? Use a recovery code"}</button>
            <button type="button" className="link-btn" onClick={() => { setChallenge(""); setError(""); }}>Back</button>
          </div>
        </form>
        ) : (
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
          {mode === "login" && <div className="auth-links"><Link to="/forgot-password">Forgot password?</Link></div>}
        </form>
        )}
      </div>
    </div>
  );
}
