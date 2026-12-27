const mongoose = require("mongoose");
const Project = require("../models/Project");
const Scan = require("../models/Scan");
const Finding = require("../models/Finding");
const { computePostureScore } = require("../utils/riskScore");
const { escapeRegex } = require("./projectController");

const EXPORT_LIMIT = 50000;
const SEV_NAMES = ["none", "low", "medium", "high", "critical"];
const LIC_NAMES = ["low", "medium", "high"];
const SEV_RANK = { none: 0, low: 1, medium: 2, high: 3, critical: 4 };
const LIC_RANK = { low: 0, medium: 1, high: 2 };

// Everything below runs inside MongoDB: filtering, sorting and paging all happen in one aggregation,
// so memory use on the server stays flat however many packages a portfolio holds.

// Turns one inventory row or one finding row into the same flat shape, so both can be grouped together
function flatten({ fromFinding }) {
  const p = fromFinding ? "$" : "$inventory.";
  const eco = { $ifNull: [`${p}ecosystem`, ""] };
  const lic = { $ifNull: [`${p}license`, ""] };
  return {
    _id: 0,
    ecosystem: { $toLower: { $cond: [{ $eq: [eco, ""] }, "npm", eco] } },
    packageName: fromFinding ? "$packageName" : "$inventory.name",
    installedVersion: fromFinding ? "$installedVersion" : "$inventory.version",
    direct: { $cond: [{ $eq: [`${p}dependencyType`, "direct"] }, 1, 0] },
    license: { $cond: [{ $in: [lic, ["", "UNKNOWN"]] }, null, lic] },
    licRank: { $switch: { branches: [{ case: { $eq: [`${p}licenseRisk`, "high"] }, then: 2 }, { case: { $eq: [`${p}licenseRisk`, "medium"] }, then: 1 }], default: 0 } },
    sevRank: fromFinding ? { $ifNull: ["$severityRank", 0] } : { $literal: 0 },
    kev: fromFinding ? { $cond: ["$isKev", 1, 0] } : { $literal: 0 },
    epss: fromFinding ? { $ifNull: ["$epssScore", 0] } : { $literal: 0 },
    fixed: fromFinding ? { $ifNull: ["$fixedVersion", ""] } : { $literal: "" },
    cve: fromFinding ? { $ifNull: ["$cveId", null] } : { $literal: null },
    open: fromFinding ? { $cond: [{ $in: ["$status", ["open", "in_progress"]] }, 1, 0] } : { $literal: 0 },
    projectId: "$projectId",
    scanId: fromFinding ? "$scanId" : "$_id",
  };
}

// activeIds: latest scan of every (project, file). projectId: optional single project (already an ObjectId).
function buildPipeline({ activeIds, projectId, query = {}, projectIdsMatchingQuery = [], page = 1, limit = 50, findingsCollection = "findings", paged = true }) {
  const scope = projectId ? { projectId } : {};
  const filters = {};
  const is = (v) => v && v !== "all";
  const low = (v) => String(v).toLowerCase();
  if (is(query.ecosystem)) filters.ecosystem = low(query.ecosystem);
  if (is(query.severity)) filters.sevRank = SEV_RANK[low(query.severity)] ?? -1;
  if (is(query.licenseRisk)) filters.licRank = LIC_RANK[low(query.licenseRisk)] ?? -1;
  if (is(query.dependencyType)) filters.direct = low(query.dependencyType) === "direct" ? 1 : 0;
  if (query.kevOnly === "true") filters.kev = 1;
  if (query.fixableOnly === "true") filters.fixed = { $ne: "" };
  const needle = query.q && String(query.q).trim().slice(0, 80);
  if (needle) {
    const rx = { $regex: escapeRegex(needle), $options: "i" };
    const or = [{ "_id.packageName": rx }, { "_id.installedVersion": rx }, { license: rx }, { cveIds: rx }];
    if (projectIdsMatchingQuery.length) or.push({ projects: { $in: projectIdsMatchingQuery } });
    filters.$or = or;
  }

  const sorts = {
    name: { "_id.packageName": 1, "_id.installedVersion": 1 },
    projects: { projectCount: -1, "_id.packageName": 1, "_id.installedVersion": 1 },
    epss: { epss: -1, sevRank: -1, "_id.packageName": 1, "_id.installedVersion": 1 },
    risk: { kev: -1, sevRank: -1, epss: -1, "_id.packageName": 1, "_id.installedVersion": 1 },
  };
  const sort = sorts[query.sort] || sorts.risk;

  // Filters that apply to a whole package must run after grouping, so they sit in the facet branches
  const match = Object.keys(filters).length ? [{ $match: remap(filters) }] : [];
  const itemStages = [...match, { $sort: sort }];
  if (paged) itemStages.push({ $skip: (page - 1) * limit }, { $limit: limit });
  else itemStages.push({ $limit: EXPORT_LIMIT });

  return [
    { $match: { _id: { $in: activeIds }, ...scope } },
    { $project: { projectId: 1, inventory: 1 } },
    { $unwind: "$inventory" },
    { $project: flatten({ fromFinding: false }) },
    { $unionWith: { coll: findingsCollection, pipeline: [{ $match: { scanId: { $in: activeIds }, ...scope } }, { $project: flatten({ fromFinding: true }) }] } },
    {
      $group: {
        _id: { ecosystem: "$ecosystem", packageName: "$packageName", installedVersion: "$installedVersion" },
        direct: { $max: "$direct" },
        license: { $max: "$license" },
        licRank: { $max: "$licRank" },
        sevRank: { $max: "$sevRank" },
        kev: { $max: "$kev" },
        epss: { $max: "$epss" },
        fixed: { $max: "$fixed" },
        cves: { $addToSet: "$cve" },
        open: { $sum: "$open" },
        projects: { $addToSet: "$projectId" },
        scans: { $addToSet: "$scanId" },
      },
    },
    {
      $addFields: {
        cveIds: { $filter: { input: "$cves", as: "c", cond: { $ne: ["$$c", null] } } },
        projectCount: { $size: "$projects" },
      },
    },
    {
      $facet: {
        items: itemStages,
        total: [...match, { $count: "n" }],
        ecosystems: [{ $group: { _id: "$_id.ecosystem" } }, { $sort: { _id: 1 } }],
        projectIds: [{ $unwind: "$projects" }, { $group: { _id: "$projects" } }],
        summary: [
          {
            $group: {
              _id: null,
              totalPackages: { $sum: 1 },
              criticalCount: { $sum: { $cond: [{ $eq: ["$sevRank", 4] }, 1, 0] } },
              highCount: { $sum: { $cond: [{ $eq: ["$sevRank", 3] }, 1, 0] } },
              mediumCount: { $sum: { $cond: [{ $eq: ["$sevRank", 2] }, 1, 0] } },
              lowCount: { $sum: { $cond: [{ $eq: ["$sevRank", 1] }, 1, 0] } },
              kevCount: { $sum: "$kev" },
              licenseRiskCount: { $sum: { $cond: [{ $eq: ["$licRank", 2] }, 1, 0] } },
              fixableCount: { $sum: { $cond: [{ $ne: ["$fixed", ""] }, 1, 0] } },
            },
          },
        ],
      },
    },
  ];
}

// Facet branches see grouped documents, whose keys differ from the filter names used above
function remap(f) {
  const out = {};
  for (const [k, v] of Object.entries(f)) {
    if (k === "ecosystem") out["_id.ecosystem"] = v;
    else if (k === "direct") out.direct = v;
    else out[k] = v;
  }
  return out;
}

function shapeSummary(row, totalProjects) {
  const r = row || {};
  const critical = r.criticalCount || 0;
  const high = r.highCount || 0;
  const kev = r.kevCount || 0;
  const licenseRisk = r.licenseRiskCount || 0;
  return {
    totalPackages: r.totalPackages || 0,
    totalProjects,
    criticalCount: critical,
    highCount: high,
    kevCount: kev,
    licenseRiskCount: licenseRisk,
    fixableCount: r.fixableCount || 0,
    posture: computePostureScore({ critical, high, medium: r.mediumCount || 0, low: r.lowCount || 0, kev, licenseRisk }),
  };
}

function shapePackage(g) {
  return {
    key: `${g._id.ecosystem}::${g._id.packageName}::${g._id.installedVersion}`,
    ecosystem: g._id.ecosystem,
    packageName: g._id.packageName,
    installedVersion: g._id.installedVersion,
    dependencyType: g.direct ? "direct" : "transitive",
    license: g.license || "UNKNOWN",
    licenseRisk: LIC_NAMES[g.licRank] || "low",
    worstSeverity: SEV_NAMES[g.sevRank] || "none",
    isKev: g.kev === 1,
    maxEpss: g.epss || 0,
    fixedVersion: g.fixed || "",
    cveIds: [...(g.cveIds || [])].sort(),
    openCount: g.open || 0,
    projectIds: (g.projects || []).map(String),
    scanIds: (g.scans || []).map(String),
  };
}

// Latest scan of each (project, file): one grouped query on the (projectId, fileName, scannedAt) index
async function activeScanIds(projectIds) {
  const rows = await Scan.aggregate([
    { $match: { projectId: { $in: projectIds } } },
    { $sort: { projectId: 1, fileName: 1, scannedAt: -1 } },
    { $group: { _id: { p: "$projectId", f: "$fileName" }, scanId: { $first: "$_id" } } },
  ]);
  return rows.map((r) => r.scanId);
}

async function runInventory(userId, query, { page = 1, limit = 50, paged = true } = {}) {
  const projects = await Project.find({ $or: [{ ownerId: userId }, { "members.userId": userId }] }).select("_id name").lean();
  const projectList = projects.map((p) => ({ _id: String(p._id), name: p.name }));
  const empty = { packages: [], projects: projectList, ecosystems: [], summary: shapeSummary(null, 0), total: 0 };
  if (!projects.length) return empty;

  const names = new Map(projects.map((p) => [String(p._id), p.name]));
  let projectId;
  if (query.projectId && query.projectId !== "all" && names.has(String(query.projectId))) {
    projectId = new mongoose.Types.ObjectId(String(query.projectId));
  }
  const activeIds = await activeScanIds(projects.map((p) => p._id));
  if (!activeIds.length) return empty;

  // project names are not stored on packages, so a text search on them becomes a list of project ids
  const needle = query.q ? String(query.q).trim().slice(0, 80).toLowerCase() : "";
  const projectIdsMatchingQuery = needle ? projects.filter((p) => p.name.toLowerCase().includes(needle)).map((p) => p._id) : [];

  const [out] = await Scan.aggregate(
    buildPipeline({ activeIds, projectId, query, projectIdsMatchingQuery, page, limit, findingsCollection: Finding.collection.name, paged }),
    { allowDiskUse: true }
  );
  const groups = out.items.map(shapePackage);

  // fill in file names and dates for the scans of the packages on this page only
  const scanIds = [...new Set(groups.flatMap((g) => g.scanIds))];
  const scanDocs = scanIds.length ? await Scan.find({ _id: { $in: scanIds } }).select("projectId fileName scannedAt").lean() : [];
  const scanById = new Map(scanDocs.map((s) => [String(s._id), s]));

  const packages = groups.map(({ projectIds, scanIds: sIds, ...rest }) => ({
    ...rest,
    projects: projectIds.map((id) => ({ projectId: id, projectName: names.get(id) || "Project" })),
    sources: sIds.filter((id) => scanById.has(id)).map((id) => {
      const s = scanById.get(id);
      return { scanId: id, projectId: String(s.projectId), projectName: names.get(String(s.projectId)) || "Project", fileName: s.fileName, scannedAt: s.scannedAt };
    }),
  }));

  return {
    packages,
    projects: projectList,
    ecosystems: out.ecosystems.map((e) => e._id),
    summary: shapeSummary(out.summary[0], out.projectIds.length),
    total: out.total[0]?.n || 0,
  };
}

async function listAllPackages(req, res) {
  const page = Math.max(1, parseInt(req.query.page, 10) || 1);
  const limit = Math.min(200, Math.max(1, parseInt(req.query.limit, 10) || 50));
  const r = await runInventory(req.user.id, req.query, { page, limit });
  res.json({
    packages: r.packages,
    projects: r.projects,
    ecosystems: r.ecosystems,
    summary: r.summary,
    truncated: false,
    pagination: { total: r.total, page, limit, totalPages: Math.max(1, Math.ceil(r.total / limit)) },
  });
}

// Spreadsheet programs run text starting with = + - @ as formulas, so those cells get a leading quote
const cell = (v) => `"${String(v ?? "").replace(/^[=+\-@\t\r]/, "'$&").replace(/"/g, '""')}"`;

async function exportAllPackages(req, res) {
  const r = await runInventory(req.user.id, req.query, { paged: false });
  const header = ["Ecosystem", "Package", "Version", "Type", "WorstSeverity", "CISA_KEV", "MaxEPSS_Pct", "CVEs", "License", "LicenseRisk", "FixedVersion", "ProjectCount", "Projects"].join(",");
  const rows = r.packages.map((p) =>
    [p.ecosystem, p.packageName, p.installedVersion, p.dependencyType, p.worstSeverity, p.isKev ? "YES" : "NO", p.maxEpss,
     p.cveIds.join("; "), p.license, p.licenseRisk, p.fixedVersion, p.projects.length, p.projects.map((x) => x.projectName).join("; ")]
      .map(cell).join(","));
  res.setHeader("Content-Type", "text/csv; charset=utf-8");
  res.setHeader("Content-Disposition", "attachment; filename=sbomshield-all-packages.csv");
  res.send([header, ...rows].join("\n"));
}

module.exports = { listAllPackages, exportAllPackages, buildPipeline, shapePackage, shapeSummary, runInventory };
