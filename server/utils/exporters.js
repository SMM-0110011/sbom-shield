const crypto = require("crypto");

const TOOL = { name: "SBOMShield", version: require("../package.json").version };

function purlFor(c) {
  const v = encodeURIComponent(c.version);
  if (c.ecosystem === "PyPI") return `pkg:pypi/${encodeURIComponent(String(c.name).toLowerCase().replace(/_/g, "-"))}@${v}`;
  if (c.ecosystem === "Maven") {
    const [group, artifact] = String(c.name).split(":");
    return artifact ? `pkg:maven/${encodeURIComponent(group)}/${encodeURIComponent(artifact)}@${v}` : `pkg:maven/${encodeURIComponent(c.name)}@${v}`;
  }
  if (c.ecosystem === "Go") return `pkg:golang/${String(c.name).split("/").map(encodeURIComponent).join("/")}@v${v}`;
  return `pkg:npm/${String(c.name).split("/").map(encodeURIComponent).join("/")}@${v}`;
}

// Uses the saved package list; older scans without one fall back to the packages that had findings
function componentsFrom(scan, findings) {
  if (Array.isArray(scan.inventory) && scan.inventory.length) return scan.inventory;
  const seen = new Map();
  for (const f of findings) {
    const key = `${f.ecosystem}::${f.packageName}@${f.installedVersion}`;
    if (!seen.has(key)) {
      seen.set(key, {
        name: f.packageName,
        version: f.installedVersion,
        ecosystem: f.ecosystem,
        dependencyType: f.dependencyType,
        parentPackage: f.parentPackage,
        license: f.license,
      });
    }
  }
  return [...seen.values()];
}

const SIMPLE_ID = /^[A-Za-z0-9.+-]+$/;
const EXPRESSION = /[()]|\s(AND|OR|WITH)\s/i;
const isUnknownLicense = (l) => !l || /^(UNKNOWN|NOASSERTION|NONE)$/i.test(String(l).trim());

function cdxLicenses(license) {
  if (isUnknownLicense(license)) return undefined;
  const l = String(license).trim();
  if (EXPRESSION.test(l)) return [{ expression: l }];
  if (SIMPLE_ID.test(l)) return [{ license: { id: l } }];
  return [{ license: { name: l } }];
}

function toCycloneDx(scan, project, findings) {
  const components = componentsFrom(scan, findings).map((c) => {
    const purl = purlFor(c);
    const out = {
      type: "library",
      "bom-ref": purl,
      name: c.name,
      version: c.version,
      purl,
      scope: c.dependencyType === "direct" ? "required" : "optional",
    };
    const licenses = cdxLicenses(c.license);
    if (licenses) out.licenses = licenses;
    return out;
  });
  const refOf = new Map(components.map((c) => [`${c.name}@${c.version}`, c["bom-ref"]]));

  // one entry per CVE, listing every affected component
  const byCve = new Map();
  for (const f of findings.filter((x) => x.cveId)) {
    const entry = byCve.get(f.cveId) || { f, refs: new Set(), kev: false };
    const ref = refOf.get(`${f.packageName}@${f.installedVersion}`);
    if (ref) entry.refs.add(ref);
    entry.kev = entry.kev || Boolean(f.isKev);
    byCve.set(f.cveId, entry);
  }

  return {
    bomFormat: "CycloneDX",
    specVersion: "1.5",
    serialNumber: `urn:uuid:${crypto.randomUUID()}`,
    version: 1,
    metadata: {
      timestamp: new Date(scan.scannedAt || Date.now()).toISOString(),
      tools: { components: [{ type: "application", name: TOOL.name, version: TOOL.version }] },
      component: { type: "application", name: project.name, "bom-ref": `project-${project._id}` },
    },
    components,
    vulnerabilities: [...byCve.entries()].map(([id, { f, refs, kev }]) => ({
      id,
      source: { name: "OSV" },
      ratings: [{ source: { name: "OSV" }, severity: f.severity }],
      description: f.advisorySummary,
      recommendation: f.fixedVersion ? `Upgrade to ${f.fixedVersion}` : "Review advisory",
      affects: [...refs].map((ref) => ({ ref })),
      properties: [
        { name: "sbomshield:cisa-kev", value: String(kev) },
        { name: "sbomshield:epss-percent", value: String(f.epssScore || 0) },
      ],
    })),
  };
}

// VEX: states, per CVE, whether the product is affected (CycloneDX 1.5 analysis block)
const VEX_STATE = {
  open: { state: "exploitable" },
  in_progress: { state: "in_triage" },
  patched: { state: "resolved" },
  accepted_risk: { state: "not_affected", justification: "requires_environment" },
};

function toVex(scan, project, findings) {
  const doc = toCycloneDx(scan, project, findings);
  const byCve = new Map();
  for (const f of findings.filter((x) => x.cveId)) {
    const list = byCve.get(f.cveId) || [];
    list.push(f);
    byCve.set(f.cveId, list);
  }
  // a CVE is only "resolved"/"not_affected" if every finding for it is
  const rank = ["exploitable", "in_triage", "not_affected", "resolved"];
  doc.vulnerabilities = doc.vulnerabilities.map((v) => {
    const list = byCve.get(v.id) || [];
    const picked = list.map((f) => VEX_STATE[f.status] || VEX_STATE.open).sort((a, b) => rank.indexOf(a.state) - rank.indexOf(b.state))[0];
    const note = list.map((f) => f.remediationNote).find(Boolean);
    const analysis = { state: picked.state };
    if (picked.justification) analysis.justification = picked.justification;
    if (note) analysis.detail = note;
    if (picked.state === "exploitable" || picked.state === "in_triage") analysis.response = ["update"];
    return { ...v, analysis };
  });
  return doc;
}

function spdxLicense(license) {
  if (isUnknownLicense(license)) return "NOASSERTION";
  const l = String(license).trim();
  return /^[A-Za-z0-9.+\-() ]+$/.test(l) && l.length <= 120 ? l : "NOASSERTION";
}

function toSpdx(scan, project, findings) {
  const comps = componentsFrom(scan, findings);
  const root = "SPDXRef-RootPackage";
  const packages = [
    {
      name: project.name,
      SPDXID: root,
      versionInfo: "NOASSERTION",
      downloadLocation: "NOASSERTION",
      filesAnalyzed: false,
      licenseConcluded: "NOASSERTION",
      licenseDeclared: "NOASSERTION",
      copyrightText: "NOASSERTION",
    },
  ];
  const relationships = [
    { spdxElementId: "SPDXRef-DOCUMENT", relationshipType: "DESCRIBES", relatedSpdxElement: root },
  ];
  comps.forEach((c, i) => {
    const id = `SPDXRef-Package-${i + 1}`;
    packages.push({
      name: c.name,
      SPDXID: id,
      versionInfo: c.version,
      downloadLocation: "NOASSERTION",
      filesAnalyzed: false,
      licenseConcluded: "NOASSERTION",
      licenseDeclared: spdxLicense(c.license),
      copyrightText: "NOASSERTION",
      externalRefs: [{ referenceCategory: "PACKAGE-MANAGER", referenceType: "purl", referenceLocator: purlFor(c) }],
    });
    if (c.dependencyType === "direct") {
      relationships.push({ spdxElementId: root, relationshipType: "DEPENDS_ON", relatedSpdxElement: id });
    }
  });
  return {
    spdxVersion: "SPDX-2.3",
    dataLicense: "CC0-1.0",
    SPDXID: "SPDXRef-DOCUMENT",
    name: `${project.name} SBOM`,
    documentNamespace: `https://sbomshield.local/spdx/${scan._id}-${crypto.randomUUID()}`,
    creationInfo: {
      created: new Date(scan.scannedAt || Date.now()).toISOString().replace(/\.\d+Z$/, "Z"),
      creators: [`Tool: ${TOOL.name}-${TOOL.version}`],
    },
    packages,
    relationships,
  };
}

// Spreadsheet programs run text that starts with = + - @ as a formula, so those cells are prefixed with '
function csvCell(v) {
  return `"${String(v ?? "").replace(/^[=+\-@\t\r]/, "'$&").replace(/"/g, '""')}"`;
}

const CSV_HEADER = [
  "Ecosystem", "Package", "Version", "Type", "ParentPackage", "CVE", "Severity", "CISA_KEV", "EPSS_Pct",
  "FixedVersion", "License", "LicenseRisk", "Status", "UpdatedBy", "RemediationNote",
];

function toCsv(findings) {
  const rows = findings.map((f) =>
    [
      f.ecosystem, f.packageName, f.installedVersion, f.dependencyType, f.parentPackage || "",
      f.cveId || "", f.severity, f.isKev ? "YES" : "NO", f.epssScore || 0, f.fixedVersion || "",
      f.license, f.licenseRisk, f.status, f.updatedByName || "", f.remediationNote || "",
    ].map(csvCell).join(",")
  );
  return [CSV_HEADER.join(","), ...rows].join("\n");
}

module.exports = { toVex, toCycloneDx, toSpdx, toCsv, csvCell, purlFor, componentsFrom };
