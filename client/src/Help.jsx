import { useState } from "react";

const OS = { windows: "Windows", mac: "macOS", linux: "Linux" };
const detectOS = () =>
  /Win/.test(navigator.userAgent) ? "windows" : /Mac/.test(navigator.userAgent) ? "mac" : "linux";

const OPEN = {
  windows: ["Press the Windows key, type PowerShell and press Enter.", 'C:\\Users\\you\\my-app', "Ctrl+V"],
  mac: ["Press Command+Space, type Terminal and press Return.", "/Users/you/my-app", "Command+V"],
  linux: ["Press Ctrl+Alt+T, or search your apps for Terminal.", "/home/you/my-app", "Ctrl+Shift+V"],
};

// Package names come from uploaded files, so never build a command from unusual characters
const SAFE = /^[\w@./:+-]+$/;

function commands({ ecosystem, packageName: name, fixedVersion: to }, os, useBun) {
  if (!SAFE.test(name) || (to && !SAFE.test(to))) return null;
  const py = os === "windows" ? "py" : "python3";
  if (ecosystem === "PyPI") {
    return { check: `${py} -m pip show ${name}`, upgrade: to && `${py} -m pip install "${name}==${to}"`,
      after: "Change the version in requirements.txt too." };
  }
  if (ecosystem === "Go") {
    return { check: `go list -m ${name}`, upgrade: to && `go get ${name}@v${to.replace(/^v/, "")}`,
      after: "Then run: go mod tidy" };
  }
  if (ecosystem === "Maven") {
    return { check: `mvn dependency:tree "-Dincludes=${name}"`, upgrade: null,
      after: to ? `In pom.xml, change this dependency's <version> to ${to}.` : "" };
  }
  return {
    check: useBun ? `bun why ${name}` : `npm list ${name}`,
    upgrade: to && (useBun ? `bun add ${name}@${to}` : `npm install ${name}@${to}`),
    after: "",
  };
}

function Command({ label, text }) {
  const [copied, setCopied] = useState("");
  return (
    <div>
      <strong>{label}</strong>
      <span className="sub"><code>{text}</code></span>
      <button type="button" className="secondary-btn"
        onClick={() => navigator.clipboard.writeText(text).then(() => setCopied(text))}>
        {copied === text ? "Copied" : "Copy"}
      </button>
    </div>
  );
}

function OsPicker({ os, setOs }) {
  return (
    <div className="inline-form">
      {Object.entries(OS).map(([key, label]) => (
        <button key={key} type="button" aria-pressed={os === key}
          className={os === key ? "" : "secondary-btn"} onClick={() => setOs(key)}>
          {label}
        </button>
      ))}
    </div>
  );
}

function Tutorial({ os }) {
  const [open, path, paste] = OPEN[os];
  return (
    <ol>
      <li>{open}</li>
      <li>Go to your project folder (the one holding your manifest file). Type <code>cd</code>, a space,
        then drag the folder into the window, or type its path in quotes: <code>cd "{path}"</code>. Press Enter.</li>
      <li>Type <code>{os === "windows" ? "dir" : "ls"}</code> and press Enter. You should see your manifest file.</li>
      <li>Copy a command here, paste it with {paste} and press Enter. Run one command at a time.</li>
    </ol>
  );
}

export function FixSteps({ finding }) {
  const [os, setOs] = useState(detectOS);
  const [useBun, setUseBun] = useState(false);
  const cmd = commands(finding, os, useBun);
  if (!cmd) return <div className="fix-box">This package name has unusual characters, so no command is offered.</div>;
  const npm = !["PyPI", "Go", "Maven"].includes(finding.ecosystem);
  const major = parseInt(finding.fixedVersion, 10) > parseInt(finding.installedVersion, 10);
  return (
    <div className="fix-box">
      <OsPicker os={os} setOs={setOs} />
      {npm && (
        <label><input type="checkbox" checked={useBun} onChange={(e) => setUseBun(e.target.checked)} /> My project uses Bun</label>
      )}
      <Command label="1. Check the installed version" text={cmd.check} />
      {cmd.upgrade && <Command label="2. Upgrade" text={cmd.upgrade} />}
      {major && <span>This is a major version upgrade and may break your code. Test it.</span>}
      {npm && finding.dependencyType === "transitive" && (
        <span>Another package ({finding.parentPackage || "a parent"}) pulls this in. Upgrading that parent is usually the right fix.</span>
      )}
      {cmd.after && <span>{cmd.after}</span>}
      {finding.fixedVersion ? <span>Run the check command again to confirm the new version.</span> : <span>No fixed version is listed.</span>}
      <details><summary>New to the terminal?</summary><Tutorial os={os} /></details>
    </div>
  );
}

const PROBLEMS = [
  ["“command not found” or “not recognized”", "The tool (Node.js, Bun, Python, Go or Maven) is not installed. Install it, then close and reopen the terminal."],
  ["Windows: “running scripts is disabled”", "Type npm.cmd in place of npm."],
  ["“permission denied” or EACCES", "Check that you are in your own project folder. Avoid using sudo."],
  ["Python: “externally-managed-environment”", "Use a virtual environment: python3 -m venv .venv, then source .venv/bin/activate."],
  ["The version did not change", "Check the folder you are in. For an indirect package, upgrade its parent."],
  ["No supported manifest found", "Upload package-lock.json, bun.lock, requirements.txt, go.mod, pom.xml or CycloneDX JSON."],
  ["GitHub request limit reached", "Wait up to an hour, or upload the file instead."],
  ["OSV query or lookup failed", "The vulnerability service is unavailable. Scan again later."],
];

const PRIVACY_ITEMS = [
  [
    "Zero data collection by SBOMShield",
    "The SBOMShield team does not collect, track, sell, or store any personal data or usage analytics. All accounts, uploaded manifests, and scan results stay strictly within your own database and deployment environment.",
  ],
  [
    "Local & database storage",
    "User credentials, project scan history, and UI preferences (such as Light/Dark theme) are stored only in your configured MongoDB instance and browser local storage.",
  ],
  [
    "External vulnerability & GitHub lookups",
    "During scans, package names and versions are queried against public vulnerability databases (such as OSV) and, when requested, GitHub manifests. Source code and secrets are never transmitted.",
  ],
  [
    "Third-party packages & dependencies",
    "SBOMShield relies on open-source packages, runtimes, and external APIs/infrastructure, each governed by its own respective license and privacy policy.",
  ],
];

export default function Help() {
  const [os, setOs] = useState(detectOS);
  return (
    <section className="policy-box">
      <h2>Using the terminal</h2>
      <OsPicker os={os} setOs={setOs} />
      <Tutorial os={os} />
      <h2>Troubleshooting</h2>
      {PROBLEMS.map(([title, fix]) => (
        <details key={title}><summary>{title}</summary><p>{fix}</p></details>
      ))}
      <h2>Privacy Policy</h2>
      <p>
        SBOMShield does not collect or monetize user data. See{" "}
        <a
          href="https://github.com/SMM-0110011/sbom-shield/blob/main/PRIVACY_POLICY.md"
          target="_blank"
          rel="noopener noreferrer"
        >
          PRIVACY_POLICY.md
        </a>{" "}
        for the full policy.
      </p>
      {PRIVACY_ITEMS.map(([title, detail]) => (
        <details key={title}><summary>{title}</summary><p>{detail}</p></details>
      ))}
    </section>
  );
}