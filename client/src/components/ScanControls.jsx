import { useState } from "react";

export default function ScanControls({ busy, scans, selectedScanId, onSelectScan, onUpload, onGithub, onExport, onDelete }) {
  const [githubUrl, setGithubUrl] = useState("");

  function submitGithub(e) {
    e.preventDefault();
    if (!githubUrl.trim()) return;
    onGithub(githubUrl.trim()).then((ok) => ok && setGithubUrl(""));
  }

  return (
    <section className="scan-controls card">
      <label className="btn-primary file-btn">
        {busy ? "Scanning..." : "Upload Manifest"}
        <input type="file" hidden accept=".json,.txt,.lock,.mod,.xml,.cdx" onChange={onUpload} disabled={busy} />
      </label>

      <form onSubmit={submitGithub} className="inline-form grow">
        <input type="url" placeholder="https://github.com/owner/repo" value={githubUrl} onChange={(e) => setGithubUrl(e.target.value)} aria-label="GitHub repository URL" />
        <button type="submit" className="btn-outline" disabled={busy}>Scan GitHub</button>
      </form>

      {scans.length > 0 && (
        <div className="scan-actions">
          <select value={selectedScanId} onChange={(e) => onSelectScan(e.target.value)} aria-label="Select scan">
            {scans.map((s) => (
              <option key={s._id} value={s._id}>
                {s.fileName} ({new Date(s.scannedAt).toLocaleDateString()}{s.scannedBy?.name ? ` · ${s.scannedBy.name}` : ""})
              </option>
            ))}
          </select>
          <button className="btn-outline" onClick={() => onExport("csv")}>CSV</button>
          <button className="btn-outline" onClick={() => onExport("cyclonedx")}>CycloneDX</button>
          <button className="btn-danger btn-sm" onClick={onDelete}>Delete Scan</button>
        </div>
      )}
    </section>
  );
}
