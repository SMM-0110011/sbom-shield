const Project = require("../models/Project");
const Scan = require("../models/Scan");
const Finding = require("../models/Finding");
const { computePostureScore } = require("../utils/riskScore");

const SEV = { critical: 4, high: 3, medium: 2, low: 1, none: 0 };
const MAX_FINDINGS = 50000;

// Every package across all projects the user can open, taken from the latest scan of each manifest file.
// Packages with no vulnerabilities are included (from the stored inventory), so this is a real "all packages" view.
async function buildInventory(userId, query = {}) {
  const projects = await Project.find({ $or: [{ ownerId: userId }, { "members.userId": userId }] }).select("_id name").lean();
  const empty = { packages: [], projects: [], ecosystems: [], summary: summarize([], 0) };
  if (!projects.length) return empty;

  const names = new Map(projects.map((p) => [String(p._id), p.name]));
  const ids = projects.map((p) => p._id);
  const scans = await Scan.find({ projectId: { $in: ids } })
    .sort({ scannedAt: -1 })
    .select("+inventory _id projectId fileName scannedAt sourceType")
    .lean();

  // newest scan per (project, file)
  const latest = new Map();
  for (const s of scans) {
    const k = `${s.projectId}::${s.fileName}`;
    if (!latest.has(k)) latest.set(k, s);
  }
  const active = [...latest.values()];
  const scanById = new Map(active.map((s) => [String(s._id), s]));

  const filter = { scanId: { $in: active.map((s) => s._id) } };
  if (query.projectId && query.projectId !== "all" && names.has(String(query.projectId))) filter.projectId = query.projectId;
  const findings = await Finding.find(filter).limit(MAX_FINDINGS).lean();

  const pk = new Map();
  const touch = (eco, name, version, scan) => {
    const e = String(eco || "npm").toLowerCase();
    const key = `${e}::${name}::${version}`;
    if (!pk.has(key)) {
      pk.set(key, {
        key, ecosystem: e, packageName: name, installedVersion: version, dependencyType: "transitive",
        license: "UNKNOWN", licenseRisk: "low", worstSeverity: "none", isKev: false, maxEpss: 0,
        fixedVersion: "", cveIds: [], openCount: 0, projects: [], sources: [],
      });
    }
    const entry = pk.get(key);
    const pid = String(scan.projectId);
    if (!entry.projects.some((p) => p.projectId === pid)) entry.projects.push({ projectId: pid, projectName: names.get(pid) || "Project" });
    if (!entry.sources.some((s) => s.scanId === String(scan._id))) {
      entry.sources.push({ scanId: String(scan._id), projectId: pid, projectName: names.get(pid) || "Project", fileName: scan.fileName, scannedAt: scan.scannedAt });
    }
    return entry;
  };

  const inScope = (scan) => !filter.projectId || String(scan.projectId) === String(filter.projectId);
  for (const s of active) {
    if (!inScope(s)) continue;
    for (const c of s.inventory || []) {
      const e = touch(c.ecosystem, c.name, c.version, s);
      if (c.dependencyType === "direct") e.dependencyType = "direct";
      if (c.license) e.license = c.license;
      if (c.licenseRisk === "high" || (c.licenseRisk === "medium" && e.licenseRisk === "low")) e.licenseRisk = c.licenseRisk;
    }
  }
  for (const f of findings) {
    const scan = scanById.get(String(f.scanId));
    if (!scan) continue;
    const e = touch(f.ecosystem, f.packageName, f.installedVersion, scan);
    if (f.dependencyType === "direct") e.dependencyType = "direct";
    if ((SEV[f.severity] || 0) > SEV[e.worstSeverity]) e.worstSeverity = f.severity;
    if (f.isKev) e.isKev = true;
    if ((f.epssScore || 0) > e.maxEpss) e.maxEpss = f.epssScore;
    if (f.fixedVersion && !e.fixedVersion) e.fixedVersion = f.fixedVersion;
    if (f.cveId && !e.cveIds.includes(f.cveId)) e.cveIds.push(f.cveId);
    if (f.license) e.license = f.license;
    if (f.licenseRisk === "high" || (f.licenseRisk === "medium" && e.licenseRisk === "low")) e.licenseRisk = f.licenseRisk;
    if (f.status === "open" || f.status === "in_progress") e.openCount += 1;
  }

  let packages = [...pk.values()];
  const summary = summarize(packages, new Set(packages.flatMap((p) => p.projects.map((x) => x.projectId))).size);
  packages = applyFilters(packages, query);
  return {
    packages,
    projects: projects.map((p) => ({ _id: String(p._id), name: p.name })),
    ecosystems: [...new Set([...pk.values()].map((p) => p.ecosystem))].sort(),
    summary,
    truncated: findings.length >= MAX_FINDINGS,
  };
}

function summarize(packages, totalProjects) {
  const count = (fn) => packages.filter(fn).length;
  const by = (s) => count((p) => p.worstSeverity === s);
  const critical = by("critical");
  const high = by("high");
  const kev = count((p) => p.isKev);
  const licenseRisk = count((p) => p.licenseRisk === "high");
  return {
    totalPackages: packages.length,
    totalProjects,
    criticalCount: critical,
    highCount: high,
    kevCount: kev,
    licenseRiskCount: licenseRisk,
    fixableCount: count((p) => Boolean(p.fixedVersion)),
    posture: computePostureScore({ critical, high, medium: by("medium"), low: by("low"), kev, licenseRisk }),
  };
}

function applyFilters(list, q) {
  let out = list;
  const is = (v) => v && v !== "all";
  if (is(q.ecosystem)) out = out.filter((p) => p.ecosystem === String(q.ecosystem).toLowerCase());
  if (is(q.severity)) out = out.filter((p) => p.worstSeverity === String(q.severity).toLowerCase());
  if (is(q.licenseRisk)) out = out.filter((p) => p.licenseRisk === String(q.licenseRisk).toLowerCase());
  if (is(q.dependencyType)) out = out.filter((p) => p.dependencyType === String(q.dependencyType).toLowerCase());
  if (q.kevOnly === "true") out = out.filter((p) => p.isKev);
  if (q.fixableOnly === "true") out = out.filter((p) => p.fixedVersion);
  if (q.q && String(q.q).trim()) {
    const needle = String(q.q).trim().slice(0, 80).toLowerCase();
    out = out.filter((p) =>
      `${p.packageName} ${p.installedVersion} ${p.license} ${p.cveIds.join(" ")} ${p.projects.map((x) => x.projectName).join(" ")}`.toLowerCase().includes(needle));
  }
  const sort = q.sort || "risk";
  return [...out].sort((a, b) => {
    if (sort === "name") return a.packageName.localeCompare(b.packageName);
    if (sort === "projects") return b.projects.length - a.projects.length || a.packageName.localeCompare(b.packageName);
    if (sort === "epss") return b.maxEpss - a.maxEpss || SEV[b.worstSeverity] - SEV[a.worstSeverity];
    return Number(b.isKev) - Number(a.isKev) || SEV[b.worstSeverity] - SEV[a.worstSeverity] || b.maxEpss - a.maxEpss || a.packageName.localeCompare(b.packageName);
  });
}

async function listAllPackages(req, res) {
  const r = await buildInventory(req.user.id, req.query);
  const page = Math.max(1, parseInt(req.query.page, 10) || 1);
  const limit = Math.min(200, Math.max(1, parseInt(req.query.limit, 10) || 50));
  const total = r.packages.length;
  res.json({
    packages: r.packages.slice((page - 1) * limit, page * limit),
    projects: r.projects,
    ecosystems: r.ecosystems,
    summary: r.summary,
    truncated: r.truncated,
    pagination: { total, page, limit, totalPages: Math.max(1, Math.ceil(total / limit)) },
  });
}

// Spreadsheet programs run text starting with = + - @ as formulas, so those cells get a leading quote
const cell = (v) => `"${String(v ?? "").replace(/^[=+\-@\t\r]/, "'$&").replace(/"/g, '""')}"`;

async function exportAllPackages(req, res) {
  const r = await buildInventory(req.user.id, req.query);
  const header = ["Ecosystem", "Package", "Version", "Type", "WorstSeverity", "CISA_KEV", "MaxEPSS_Pct", "CVEs", "License", "LicenseRisk", "FixedVersion", "ProjectCount", "Projects"].join(",");
  const rows = r.packages.map((p) =>
    [p.ecosystem, p.packageName, p.installedVersion, p.dependencyType, p.worstSeverity, p.isKev ? "YES" : "NO", p.maxEpss,
     p.cveIds.join("; "), p.license, p.licenseRisk, p.fixedVersion, p.projects.length, p.projects.map((x) => x.projectName).join("; ")]
      .map(cell).join(","));
  res.setHeader("Content-Type", "text/csv; charset=utf-8");
  res.setHeader("Content-Disposition", "attachment; filename=sbomshield-all-packages.csv");
  res.send([header, ...rows].join("\n"));
}

module.exports = { listAllPackages, exportAllPackages, buildInventory, summarize, applyFilters };
