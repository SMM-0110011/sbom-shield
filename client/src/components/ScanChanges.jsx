import { useEffect, useState } from "react";
import { api } from "../api.js";

const Item = ({ f }) => (
  <li>
    <strong>{f.packageName}</strong> {f.installedVersion} · {f.cveId || `license ${f.license}`}{" "}
    <span className={`badge sev-${f.severity}`}>{f.severity}</span>
    {f.isKev && <span className="badge badge-kev">KEV</span>}
  </li>
);

// "What changed since the last time this file was scanned?" Compares the chosen scan with the previous scan of the same file.
export default function ScanChanges({ scans, selectedScanId }) {
  const [diff, setDiff] = useState(null);
  const [failed, setFailed] = useState(false);

  const current = scans.find((s) => s._id === selectedScanId);
  const previous = current
    ? scans
        .filter((s) => s.fileName === current.fileName && new Date(s.scannedAt) < new Date(current.scannedAt))
        .sort((a, b) => new Date(b.scannedAt) - new Date(a.scannedAt))[0]
    : null;

  useEffect(() => {
    setDiff(null);
    setFailed(false);
    if (!current || !previous) return;
    let cancelled = false;
    api(`/scans/${current._id}/compare/${previous._id}`).then((r) => {
      if (cancelled) return;
      if (r.ok) setDiff(r.data);
      else setFailed(true);
    });
    return () => {
      cancelled = true;
    };
  }, [current?._id, previous?._id]);

  if (!previous) return null;
  return (
    <section className="card">
      <h3>Changes since the previous scan</h3>
      <p className="muted small">
        Compared with {new Date(previous.scannedAt).toLocaleString()} ({previous.fileName})
      </p>
      {failed && <div className="alert alert-error" role="alert">Could not compare these scans.</div>}
      {!diff && !failed && <p className="muted">Comparing…</p>}
      {diff && (
        <>
          <div>
            <span className="change-chip new">{diff.summary.added} new</span>
            <span className="change-chip fixed">{diff.summary.resolved} fixed</span>
            <span className="change-chip same">{diff.summary.unchanged} unchanged</span>
          </div>
          <div className="changes-grid">
            <div>
              <h4>New findings</h4>
              {diff.added.length === 0 ? <p className="muted small">None.</p> : <ul className="change-list">{diff.added.map((f, i) => <Item key={i} f={f} />)}</ul>}
            </div>
            <div>
              <h4>Fixed since then</h4>
              {diff.resolved.length === 0 ? <p className="muted small">None.</p> : <ul className="change-list">{diff.resolved.map((f, i) => <Item key={i} f={f} />)}</ul>}
            </div>
          </div>
        </>
      )}
    </section>
  );
}
