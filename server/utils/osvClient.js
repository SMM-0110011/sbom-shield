const rateSeverity = require("./severity");
const { getKevSet, getEpssMap } = require("./threatIntel");

const OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch";
const OSV_VULN_URL = "https://api.osv.dev/v1/vulns";

const RANK = { low: 1, medium: 2, high: 3, critical: 4 };

function extractFixedVersion(vuln, pkgName) {
  for (const aff of vuln.affected || []) {
    if (aff.package?.name !== pkgName) continue;
    for (const range of aff.ranges || []) {
      for (const evt of range.events || []) {
        if (evt.fixed) return evt.fixed;
      }
    }
  }
  return "";
}

async function queryOsvBatch(packages) {
  const vulnMap = new Map();
  const allCveIds = [];
  const chunkSize = 500;

  for (let i = 0; i < packages.length; i += chunkSize) {
    const chunk = packages.slice(i, i + chunkSize);
    const queries = chunk.map((p) => ({
      package: { name: p.name, ecosystem: p.ecosystem || "npm" },
      version: p.version,
    }));

    // Fail closed: an unscanned package must never be reported as clean
    const res = await fetch(OSV_BATCH_URL, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ queries }),
    });
    if (!res.ok) throw new Error(`OSV query failed (HTTP ${res.status}); scan aborted`);
    const data = await res.json();
    const results = data.results || [];

    for (let idx = 0; idx < results.length; idx++) {
      const vulns = results[idx]?.vulns || [];
      if (vulns.length === 0) continue;

      const pkg = chunk[idx];
      const key = `${pkg.ecosystem || "npm"}::${pkg.name}@${pkg.version}`;
      const byId = new Map();
      for (let j = 0; j < vulns.length; j += 10) {
        const fulls = await Promise.all(vulns.slice(j, j + 10).map(async (v) => {
          const r = await fetch(`${OSV_VULN_URL}/${v.id}`);
          if (!r.ok) throw new Error(`OSV lookup failed for ${v.id}; scan aborted`);
          return r.json();
        }));
        for (const full of fulls) {
          if (full.withdrawn) continue;
          const cveId = full.aliases?.find((a) => a.startsWith("CVE-")) || full.id;
          const rating = rateSeverity(full);
          const prev = byId.get(cveId);
          // Several databases can describe one CVE: keep the highest real rating
          if (prev && (!rating || (prev.rated && RANK[prev.severity] >= RANK[rating]))) continue;
          if (!prev) allCveIds.push(cveId);
          const summary = full.summary || full.details?.slice(0, 200) || "Known vulnerability";
          byId.set(cveId, {
            cveId,
            rated: Boolean(rating),
            severity: rating || "medium",
            summary: rating ? summary : `[Unrated, shown as medium] ${summary}`,
            fixedVersion: extractFixedVersion(full, pkg.name) || prev?.fixedVersion || "",
          });
        }
      }
      const detailed = [...byId.values()];
      vulnMap.set(key, detailed);
    }
  }

  const [kevSet, epssMap] = await Promise.all([getKevSet(), getEpssMap(allCveIds)]);
  for (const list of vulnMap.values()) {
    for (const item of list) {
      item.isKev = kevSet.has(item.cveId);
      item.epssScore = epssMap.get(item.cveId) || 0;
    }
  }

  return vulnMap;
}

module.exports = queryOsvBatch;
