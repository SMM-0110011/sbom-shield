export const VERSION = "3.0";
export const TAGLINE = "Track every risk. Prove every fix.";
export const SUBTITLE = "Continuous SBOM governance and vulnerability triage";

export default function BrandMark({ large = false, children }) {
  return (
    <div className="brand-group">
      <img src="/logo-mark.png" alt="SBOMShield logo" className={large ? "brand-logo brand-logo-lg" : "brand-logo"} />
      <div>
        <h1 className="brand-title"><span>SBOM<span className="brand-accent">Shield</span></span> <span className="version-pill">v{VERSION}</span></h1>
        <p className="brand-tagline">{TAGLINE}</p>
        {large ? <p className="muted small brand-sub">{SUBTITLE}</p> : children}
      </div>
    </div>
  );
}
