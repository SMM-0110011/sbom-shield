import { useState } from "react";
import { useNavigate } from "react-router-dom";
import { api } from "../api.js";
import { useAuth } from "../context/AuthContext.jsx";

export default function AccountPage() {
  const { user, logout } = useAuth();
  const navigate = useNavigate();
  const [form, setForm] = useState({ currentPassword: "", newPassword: "" });
  const [error, setError] = useState("");
  const [message, setMessage] = useState("");
  const [busy, setBusy] = useState(false);

  async function submit(e) {
    e.preventDefault();
    setError("");
    setMessage("");
    if (!form.currentPassword) return setError("Enter your current password.");
    if (form.newPassword.length < 8 || !/[A-Za-z]/.test(form.newPassword) || !/\d/.test(form.newPassword)) {
      return setError("New password must be at least 8 characters and include a letter and a number.");
    }
    setBusy(true);
    const r = await api("/auth/change-password", { method: "POST", body: form });
    setBusy(false);
    if (!r.ok) return setError(r.data?.error || "Could not change password.");
    setForm({ currentPassword: "", newPassword: "" });
    setMessage(r.data.message);
  }

  async function signOutEverywhere() {
    if (!window.confirm("Sign out of every browser and device, including this one?")) return;
    const r = await api("/auth/logout-all", { method: "POST" });
    if (!r.ok) return setError(r.data?.error || "Could not sign out everywhere.");
    await logout();
    navigate("/login", { replace: true });
  }

  return (
    <section className="card account-card">
      <h3>My account</h3>
      <p className="muted">
        {user?.name} · {user?.email} · role: <strong>{user?.role}</strong>
      </p>
      <h4>Change password</h4>
      {error && <div className="alert alert-error" role="alert">{error}</div>}
      {message && <div className="alert alert-success" role="status">{message}</div>}
      <form onSubmit={submit} className="stack-form" noValidate>
        <label className="field">
          <span>Current password</span>
          <input type="password" autoComplete="current-password" value={form.currentPassword} onChange={(e) => setForm({ ...form, currentPassword: e.target.value })} />
        </label>
        <label className="field">
          <span>New password</span>
          <input type="password" autoComplete="new-password" value={form.newPassword} onChange={(e) => setForm({ ...form, newPassword: e.target.value })} />
        </label>
        <button type="submit" className="btn-primary" disabled={busy}>{busy ? "Saving..." : "Change password"}</button>
        <p className="muted small">Changing your password signs you out of every other browser or device.</p>
      </form>
      <h4>Sessions</h4>
      <p className="muted small">Lost a laptop or used a shared computer? End every session at once.</p>
      <button type="button" className="btn-outline" onClick={signOutEverywhere}>Sign out everywhere</button>
    </section>
  );
}
