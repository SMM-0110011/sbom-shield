import { useState } from "react";
import { useProjects } from "../context/ProjectContext.jsx";

// Shown once after a CI key is created or rotated: the server keeps only a hash, so this is the only chance to copy it
export default function KeyBanner() {
  const { revealedKey, dismissKey } = useProjects();
  const [copied, setCopied] = useState(false);
  if (!revealedKey) return null;

  async function copy() {
    try {
      await navigator.clipboard.writeText(revealedKey.key);
      setCopied(true);
    } catch {
      setCopied(false);
    }
  }

  return (
    <div className="alert alert-success key-banner" role="status">
      <div>
        <strong>CI/CD key for “{revealedKey.name}” — copy it now, it will not be shown again.</strong>
        <div><code className="ci-key">{revealedKey.key}</code></div>
      </div>
      <div className="member-actions">
        <button className="btn-outline btn-sm" onClick={copy}>{copied ? "Copied" : "Copy"}</button>
        <button className="banner-close" aria-label="Dismiss" onClick={dismissKey}>×</button>
      </div>
    </div>
  );
}
