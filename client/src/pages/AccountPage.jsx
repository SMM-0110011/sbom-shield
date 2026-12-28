import { useState } from "react";
import { useNavigate } from "react-router-dom";
import { api } from "../api/client.js";
import { useAuth } from "../context/AuthContext.jsx";
import TwoFactorCard from "../components/TwoFactorCard.jsx";

export default function AccountPage() {
  const { user, logout } = useAuth();
  const navigate = useNavigate();
  const [form, setForm] = useState({ currentPassword: "", newPassword: "", confirm: "" });
  const [message, setMessage] = useState({ type: "", text: "" });
  const [busy, setBusy] = useState(false);

  async function changePassword(e) {
    e.preventDefault();
    if (form.newPassword !== form.confirm) {
      setMessage({ type: "error", text: "The two new passwords do not match." });
      return;
    }
    if (form.newPassword.length < 8 || !/[A-Za-z]/.test(form.newPassword) || !/\d/.test(form.newPassword)) {
      setMessage({ type: "error", text: "New password needs 8+ characters with a letter and a number." });
      return;
    }
    setBusy(true);
    try {
      await api("/auth/password", { method: "POST", body: { currentPassword: form.currentPassword, newPassword: form.newPassword } });
      setForm({ currentPassword: "", newPassword: "", confirm: "" });
      setMessage({ type: "success", text: "Password changed. Your other sessions were signed out." });
    } catch (err) {
      setMessage({ type: "error", text: err.message });
    } finally {
      setBusy(false);
    }
  }

  async function signOutEverywhere() {
    if (!window.confirm("Sign out on every device, including this one?")) return;
    try {
      await api("/auth/logout-all", { method: "POST" });
    } catch (err) {
      setMessage({ type: "error", text: err.message });
      return;
    }
    await logout().catch(() => {});
    navigate("/login", { replace: true });
  }

  const bind = (key) => ({ value: form[key], onChange: (e) => setForm({ ...form, [key]: e.target.value }) });
  return (
    <div className="settings-grid">
      <section className="card">
        <h3>Account</h3>
        <p><strong>{user?.name}</strong><br /><span className="muted">{user?.email}</span></p>
        {message.text && <div className={`alert ${message.type === "error" ? "alert-error" : "alert-success"}`} role="status">{message.text}</div>}
        <form onSubmit={changePassword} className="stack-form">
          <label className="field"><span>Current password</span><input type="password" autoComplete="current-password" {...bind("currentPassword")} /></label>
          <label className="field"><span>New password</span><input type="password" autoComplete="new-password" placeholder="8+ characters, a letter and a number" {...bind("newPassword")} /></label>
          <label className="field"><span>Confirm new password</span><input type="password" autoComplete="new-password" {...bind("confirm")} /></label>
          <button type="submit" className="btn-primary" disabled={busy}>{busy ? "Saving..." : "Change password"}</button>
        </form>
      </section>
      <TwoFactorCard />
      <section className="card">
        <h3>Sessions</h3>
        <p className="muted small">If you used a shared computer or think someone has your login, sign out everywhere. Every browser and token issued before now stops working.</p>
        <button className="btn-danger" onClick={signOutEverywhere}>Sign out everywhere</button>
      </section>
    </div>
  );
}
