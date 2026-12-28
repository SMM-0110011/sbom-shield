import { useEffect, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { api } from "../api/client.js";
import BrandMark from "../components/BrandMark.jsx";
import ThemeToggle from "../ThemeToggle.jsx";

function Shell({ title, children }) {
  return (
    <div className="auth-shell">
      <div className="auth-card">
        <div className="auth-header"><BrandMark large /><ThemeToggle /></div>
        <h3>{title}</h3>
        {children}
        <div className="auth-links"><Link to="/login">Back to log in</Link></div>
      </div>
    </div>
  );
}

export function ForgotPasswordPage() {
  const [email, setEmail] = useState("");
  const [sent, setSent] = useState(false);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  async function submit(e) {
    e.preventDefault();
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email.trim())) return setError("Please enter a valid email address.");
    setBusy(true); setError("");
    try { await api("/auth/forgot-password", { method: "POST", body: { email: email.trim() } }); setSent(true); }
    catch (err) { setError(err.message); } finally { setBusy(false); }
  }
  return (
    <Shell title="Forgot your password?">
      {sent ? (
        <div className="alert alert-success" role="status">If an account exists for that address, a reset link has been sent. It works once and expires in 30 minutes.</div>
      ) : (
        <form onSubmit={submit} noValidate className="auth-form">
          {error && <div className="alert alert-error" role="alert">{error}</div>}
          <label className="field"><span>Email Address</span><input type="email" autoComplete="email" value={email} onChange={(e) => setEmail(e.target.value)} placeholder="you@company.com" /></label>
          <button className="btn-primary full-width" disabled={busy}>{busy ? "Sending..." : "Send reset link"}</button>
        </form>
      )}
    </Shell>
  );
}

export function ResetPasswordPage() {
  const [params] = useSearchParams();
  const token = params.get("token") || "";
  const [pw, setPw] = useState("");
  const [confirm, setConfirm] = useState("");
  const [done, setDone] = useState(false);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  async function submit(e) {
    e.preventDefault();
    if (pw.length < 8 || !/[A-Za-z]/.test(pw) || !/\d/.test(pw)) return setError("Password needs 8+ characters with a letter and a number.");
    if (pw !== confirm) return setError("The two passwords do not match.");
    setBusy(true); setError("");
    try { await api("/auth/reset-password", { method: "POST", body: { token, password: pw } }); setDone(true); }
    catch (err) { setError(err.message); } finally { setBusy(false); }
  }
  return (
    <Shell title="Choose a new password">
      {!token ? <div className="alert alert-error">This link is incomplete. Request a new one from the login page.</div>
        : done ? <div className="alert alert-success" role="status">Password changed. All other sessions were signed out. You can log in now.</div>
        : (
          <form onSubmit={submit} noValidate className="auth-form">
            {error && <div className="alert alert-error" role="alert">{error} <Link to="/forgot-password">Request a new link</Link></div>}
            <label className="field"><span>New password</span><input type="password" autoComplete="new-password" value={pw} onChange={(e) => setPw(e.target.value)} /></label>
            <label className="field"><span>Confirm password</span><input type="password" autoComplete="new-password" value={confirm} onChange={(e) => setConfirm(e.target.value)} /></label>
            <button className="btn-primary full-width" disabled={busy}>{busy ? "Saving..." : "Set new password"}</button>
          </form>
        )}
    </Shell>
  );
}

export function VerifyEmailPage() {
  const [params] = useSearchParams();
  const token = params.get("token") || "";
  const [state, setState] = useState({ status: token ? "working" : "bad", message: token ? "" : "This link is incomplete." });
  useEffect(() => {
    if (!token) return undefined;
    let cancelled = false;
    api("/auth/verify-email", { method: "POST", body: { token } })
      .then(() => !cancelled && setState({ status: "ok", message: "" }))
      .catch((err) => !cancelled && setState({ status: "bad", message: err.message }));
    return () => { cancelled = true; };
  }, [token]);
  return (
    <Shell title="Email verification">
      {state.status === "working" && <p role="status">Checking your link...</p>}
      {state.status === "ok" && <div className="alert alert-success" role="status">Your email is verified. You can log in.</div>}
      {state.status === "bad" && <div className="alert alert-error" role="alert">{state.message || "This link is invalid or has expired."} Log in and choose "Send the link again".</div>}
    </Shell>
  );
}
