// Gate result, what changed since the previous scan, and any warnings from the scan engine
export default function ScanSummary({ scan }) {
  if (!scan) return null;
  const diff = scan.diff && scan.diff.newCount !== undefined ? scan.diff : null;
  const gate = scan.gate && scan.gate.passed !== undefined ? scan.gate : null;
  const warnings = scan.warnings || [];
  return (
    <>
      <section className="card summary-bar">
        {gate && (
          <span className={`gate-pill ${gate.passed ? "pass" : "fail"}`} title={(gate.reasons || []).join("; ")}>
            CI gate: {gate.passed ? "PASS" : "FAIL"}
          </span>
        )}
        {diff ? (
          <div className="diff-row">
            <span><strong>{diff.newCount ?? 0}</strong> new</span>
            <span><strong>{diff.resolvedCount ?? 0}</strong> resolved</span>
            <span className="muted small">since the previous scan of this file</span>
          </div>
        ) : (
          <span className="muted small">First scan of this file, nothing to compare with yet.</span>
        )}
      </section>
      {warnings.map((w, i) => (
        <div key={i} className="alert alert-warn" role="status">{w}</div>
      ))}
    </>
  );
}
