import { useEffect, useState } from "react";
import { api } from "../api/client.js";

const label = (s) => `${s.fileName} (${new Date(s.scannedAt).toLocaleString()})`;

function Block({ title, rows, render }) {
  if (!rows?.length) return null;
  return (
    <div className="compare-block">
      <h4>{title} ({rows.length})</h4>
      <ul>{rows.map((r, i) => <li key={i}>{render(r)}</li>)}</ul>
    </div>
  );
}

// Compare any two scans of the user's projects: packages added, removed or upgraded, and vulnerabilities new or fixed
export default function ScanComparePanel({ scans, currentId }) {
  const [base, setBase] = useState("");
  const [target, setTarget] = useState(currentId || "");
  const [result, setResult] = useState(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    setTarget(currentId || "");
    setResult(null);
    const older = scans.filter((s) => s._id !== currentId);
    setBase(older[0]?._id || "");
  }, [currentId, scans]);

  async function run() {
    setBusy(true);
    setError("");
    try {
      setResult(await api(`/scans/compare?base=${base}&target=${target}`));
    } catch (err) {
      setResult(null);
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  if (scans.length < 2) return null;
  const d = result?.diff;
  return (
    <details className="card compare-panel">
      <summary><strong>Compare two scans</strong></summary>
      <div className="compare-controls">
        <label className="field"><span>Older scan (base)</span>
          <select value={base} onChange={(e) => setBase(e.target.value)}>
            {scans.map((s) => <option key={s._id} value={s._id}>{label(s)}</option>)}
          </select>
        </label>
        <label className="field"><span>Newer scan (target)</span>
          <select value={target} onChange={(e) => setTarget(e.target.value)}>
            {scans.map((s) => <option key={s._id} value={s._id}>{label(s)}</option>)}
          </select>
        </label>
        <button className="btn-primary" onClick={run} disabled={busy || !base || !target}>{busy ? "Comparing..." : "Compare"}</button>
      </div>
      {error && <div className="alert alert-error" role="alert">{error}</div>}
      {d && (
        <>
          <p className="small">
            <strong>{d.summary.addedPackages}</strong> packages added, <strong>{d.summary.removedPackages}</strong> removed,{" "}
            <strong>{d.summary.upgradedPackages}</strong> upgraded; <strong>{d.summary.addedVulns}</strong> new and{" "}
            <strong>{d.summary.resolvedVulns}</strong> resolved vulnerabilities.
            {d.truncated && " (long lists are shortened)"}
          </p>
          <Block title="New vulnerabilities" rows={d.addedVulns} render={(v) => <><span className={`badge sev-${v.severity}`}>{v.severity}</span> {v.packageName}@{v.installedVersion} {v.cveId}{v.isKev ? " (KEV)" : ""}</>} />
          <Block title="Resolved vulnerabilities" rows={d.resolvedVulns} render={(v) => <>{v.packageName}@{v.installedVersion} {v.cveId}</>} />
          <Block title="Upgraded packages" rows={d.upgradedPackages} render={(p) => <>{p.packageName}: {p.fromVersion} → {p.toVersion}</>} />
          <Block title="Added packages" rows={d.addedPackages} render={(p) => <>{p.packageName}@{p.version}</>} />
          <Block title="Removed packages" rows={d.removedPackages} render={(p) => <>{p.packageName}@{p.version}</>} />
        </>
      )}
    </details>
  );
}
