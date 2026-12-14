const { getKevSet, getEpssMap } = require("./threatIntel");

const OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch";
const OSV_VULN_URL = "https://api.osv.dev/v1/vulns";

function mapSeverity(vuln) {
  const sev = vuln.database_specific?.severity || "";
  const upper = String(sev).toUpperCase();
  if (upper === "CRITICAL") return "critical";
  if (upper === "HIGH") return "high";
  if (upper === "MODERATE" || upper === "MEDIUM") return "medium";
  if (upper === "LOW") return "low";
  return "medium";
}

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

    let res;
    try {
      res = await fetch(OSV_BATCH_URL, {
        method: "POST",
        headers: { "Content-Type": "application/json", Connection: "close" },
        body: JSON.stringify({ queries }),
      });
    } catch {
      continue;
    }

    if (!res.ok) continue;
    const data = await res.json();
    const results = data.results || [];

    for (let idx = 0; idx < results.length; idx++) {
      const vulns = results[idx]?.vulns || [];
      if (vulns.length === 0) continue;

      const pkg = chunk[idx];
      const key = `${pkg.ecosystem || "npm"}::${pkg.name}@${pkg.version}`;
      const detailed = [];

      for (const v of vulns.slice(0, 3)) {
        try {
          const detailRes = await fetch(`${OSV_VULN_URL}/${v.id}`);
          if (detailRes.ok) {
            const full = await detailRes.json();
            const cveId = full.aliases?.find((a) => a.startsWith("CVE-")) || full.id;
            allCveIds.push(cveId);
            detailed.push({
              cveId,
              severity: mapSeverity(full),
              summary: full.summary || full.details?.slice(0, 200) || "Known vulnerability",
              fixedVersion: extractFixedVersion(full, pkg.name),
            });
          }
        } catch {
          allCveIds.push(v.id);
          detailed.push({
            cveId: v.id,
            severity: "medium",
            summary: "Advisory detected via OSV",
            fixedVersion: "",
          });
        }
      }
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
