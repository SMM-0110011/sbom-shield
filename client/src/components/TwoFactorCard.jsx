import { useState } from "react";
import { useNavigate } from "react-router-dom";
import { api } from "../api/client.js";
import { useAuth } from "../context/AuthContext.jsx";

// Two-factor login: scan the QR (or type the key) into any authenticator app, confirm one code, save recovery codes.
export default function TwoFactorCard() {
  const { user, refreshUser, logout } = useAuth();
  const navigate = useNavigate();
  const [setup, setSetup] = useState(null); // { secret, otpauthUrl, qr }
  const [code, setCode] = useState("");
  const [password, setPassword] = useState("");
  const [codes, setCodes] = useState(null);
  const [msg, setMsg] = useState({ type: "", text: "" });
  const [busy, setBusy] = useState(false);
  const fail = (err) => setMsg({ type: "error", text: err.message });

  async function start() {
    setBusy(true); setMsg({ type: "", text: "" });
    try {
      const d = await api("/auth/2fa/setup", { method: "POST" });
      let qr = "";
      try {
        const QR = await import("qrcode");
        qr = await QR.toDataURL(d.otpauthUrl, { margin: 1, width: 192 });
      } catch { /* the typed key still works */ }
      setSetup({ ...d, qr });
    } catch (err) { fail(err); } finally { setBusy(false); }
  }

  async function enable(e) {
    e.preventDefault(); setBusy(true);
    try {
      const d = await api("/auth/2fa/enable", { method: "POST", body: { code: code.trim() } });
      setCodes(d.recoveryCodes); setSetup(null); setCode("");
      await refreshUser();
      setMsg({ type: "success", text: "Two-factor login is on." });
    } catch (err) { fail(err); } finally { setBusy(false); }
  }

  async function disable(e) {
    e.preventDefault(); setBusy(true);
    try {
      await api("/auth/2fa/disable", { method: "POST", body: { password, code: code.trim() } });
      await logout().catch(() => {});
      navigate("/login", { replace: true });
    } catch (err) { fail(err); setBusy(false); }
  }

  async function newCodes() {
    setBusy(true);
    try {
      const d = await api("/auth/2fa/recovery-codes", { method: "POST", body: { password, code: code.trim() } });
      setCodes(d.recoveryCodes); setCode(""); setPassword("");
    } catch (err) { fail(err); } finally { setBusy(false); }
  }

  return (
    <section className="card">
      <h3>Two-factor login</h3>
      <p className="muted small">
        Status: <strong>{user?.twoFactorEnabled ? "On" : "Off"}</strong> · Email: <strong>{user?.emailVerified ? "verified" : "not verified"}</strong>
      </p>
      {msg.text && <div className={`alert ${msg.type === "error" ? "alert-error" : "alert-success"}`} role="status">{msg.text}</div>}

      {codes && (
        <div>
          <p className="small"><strong>Save these recovery codes now.</strong> Each works once if you lose your phone. They will not be shown again.</p>
          <div className="recovery-codes">{codes.map((c) => <div key={c}>{c}</div>)}</div>
          <button type="button" className="btn-outline btn-sm" style={{ marginTop: 8 }} onClick={() => setCodes(null)}>I saved them</button>
        </div>
      )}

      {!user?.twoFactorEnabled && !setup && <button type="button" className="btn-primary" onClick={start} disabled={busy}>Set up two-factor</button>}

      {setup && (
        <form onSubmit={enable} className="stack-form">
          <p className="small">1. Scan this with an authenticator app (Google Authenticator, Microsoft Authenticator, Authy, 1Password).</p>
          {setup.qr && <div className="qr-box"><img src={setup.qr} alt="QR code for your authenticator app" width={192} height={192} /></div>}
          <p className="small">Or type this key: <code>{setup.secret}</code></p>
          <label className="field"><span>2. Enter the 6-digit code</span><input inputMode="numeric" autoComplete="one-time-code" value={code} onChange={(e) => setCode(e.target.value)} /></label>
          <button className="btn-primary" disabled={busy}>Turn on</button>
        </form>
      )}

      {user?.twoFactorEnabled && !setup && (
        <form onSubmit={disable} className="stack-form">
          <p className="small">To turn it off or make new recovery codes, confirm with your password and a current code.</p>
          <label className="field"><span>Password</span><input type="password" autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} /></label>
          <label className="field"><span>Authenticator code</span><input inputMode="numeric" autoComplete="one-time-code" value={code} onChange={(e) => setCode(e.target.value)} /></label>
          <div className="filter-row">
            <button type="button" className="btn-outline" onClick={newCodes} disabled={busy}>New recovery codes</button>
            <button className="btn-danger" disabled={busy}>Turn off (signs you out)</button>
          </div>
        </form>
      )}
    </section>
  );
}
