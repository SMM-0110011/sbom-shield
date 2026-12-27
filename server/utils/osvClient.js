const { extractFixedVersion } = require("./fixedVersion");
const rateSeverity = require("./severity");
const { fetchKev, fetchEpss } = require("./threatIntel");
const { fetchWithTimeout, httpError } = require("./http");

const osvBase = () => (process.env.OSV_API_URL || "https://api.osv.dev/v1").replace(/\/+$/, "");
const RANK = { low: 1, medium: 2, high: 3, critical: 4 };
const BATCH_SIZE = 500;
const DETAIL_CONCURRENCY = 8;
const MAX_VULNS_PER_PACKAGE = 100;
const MAX_PAGES = 5;

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// Retries transient failures. If OSV still cannot answer, the scan is aborted:
// an unscanned package must never be reported as clean.
async function osvJson(url, options, label, { retries = 2, timeoutMs = 20000 } = {}) {
  const delay = Number(process.env.OSV_RETRY_DELAY_MS ?? 400);
  let failure = `${label} failed`;
  for (let attempt = 0; attempt <= retries; attempt++) {
    try {
      const res = await fetchWithTimeout(url, { redirect: "follow", ...options }, timeoutMs);
      if (res.ok) return await res.json();
      failure = `${label} failed (HTTP ${res.status}); scan aborted`;
      if (res.status < 500 && res.status !== 429) break;
    } catch (err) {
      failure = `${label} unreachable (${err.name === "TimeoutError" ? "timed out" : err.message}); scan aborted`;
    }
    if (attempt < retries) await sleep(delay * (attempt + 1));
  }
  throw httpError(502, failure);
}

async function mapLimit(items, limit, fn) {
  const results = new Array(items.length);
  let next = 0;
  async function worker() {
    while (next < items.length) {
      const i = next++;
      results[i] = await fn(items[i], i);
    }
  }
  await Promise.all(Array.from({ length: Math.min(limit, items.length) }, worker));
  return results;
}

// Returns { vulnMap, warnings }
async function queryOsvBatchDetailed(packages) {
  const vulnMap = new Map();
  const warnings = [];
  const allCveIds = [];
  const idsPerPackage = new Map();

  for (let i = 0; i < packages.length; i += BATCH_SIZE) {
    const chunk = packages.slice(i, i + BATCH_SIZE);
    const queries = chunk.map((p) => ({
      package: { name: p.name, ecosystem: p.ecosystem || "npm" },
      version: p.version,
    }));
    const data = await osvJson(
      `${osvBase()}/querybatch`,
      { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ queries }) },
      "OSV query"
    );
    const results = data.results || [];

    for (let idx = 0; idx < chunk.length; idx++) {
      const pkg = chunk[idx];
      const ids = new Set((results[idx]?.vulns || []).map((v) => v.id));
      let token = results[idx]?.next_page_token;
      // large result sets are split into pages
      for (let page = 0; token && page < MAX_PAGES; page++) {
        const more = await osvJson(
          `${osvBase()}/query`,
          {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ package: { name: pkg.name, ecosystem: pkg.ecosystem || "npm" }, version: pkg.version, page_token: token }),
          },
          "OSV query"
        );
        for (const v of more.vulns || []) ids.add(v.id);
        token = more.next_page_token;
      }
      if (ids.size > 0) {
        let list = [...ids];
        if (list.length > MAX_VULNS_PER_PACKAGE) {
          warnings.push(`${pkg.name}@${pkg.version} has ${list.length} advisories; only the first ${MAX_VULNS_PER_PACKAGE} are shown.`);
          list = list.slice(0, MAX_VULNS_PER_PACKAGE);
        }
        idsPerPackage.set(`${pkg.ecosystem || "npm"}::${pkg.name}@${pkg.version}`, { pkg, ids: list });
      }
    }
  }

  // each advisory is downloaded once, even if many packages share it
  const uniqueIds = [...new Set([...idsPerPackage.values()].flatMap((e) => e.ids))];
  const details = new Map();
  await mapLimit(uniqueIds, DETAIL_CONCURRENCY, async (id) => {
    details.set(id, await osvJson(`${osvBase()}/vulns/${encodeURIComponent(id)}`, {}, `OSV lookup for ${id}`));
  });

  for (const [key, { pkg, ids }] of idsPerPackage) {
    const byId = new Map();
    for (const id of ids) {
      const full = details.get(id);
      if (!full || full.withdrawn) continue;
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
        fixedVersion: extractFixedVersion(full, pkg.name, pkg.version) || prev?.fixedVersion || "",
      });
    }
    if (byId.size) vulnMap.set(key, [...byId.values()]);
  }

  const [kev, epss] = await Promise.all([fetchKev(), fetchEpss(allCveIds)]);
  if (!kev.ok) warnings.push("CISA KEV feed was unreachable, so known-exploited flags may be missing from this scan.");
  else if (kev.stale) warnings.push("CISA KEV feed was unreachable; a cached copy from an earlier scan was used.");
  if (!epss.ok) warnings.push("FIRST EPSS service was unreachable, so exploit-probability scores may be missing.");

  for (const list of vulnMap.values()) {
    for (const item of list) {
      item.isKev = kev.set.has(item.cveId);
      item.epssScore = epss.map.get(item.cveId) || 0;
    }
  }
  return { vulnMap, warnings };
}

async function queryOsvBatch(packages) {
  return (await queryOsvBatchDetailed(packages)).vulnMap;
}

module.exports = queryOsvBatch;
module.exports.queryOsvBatchDetailed = queryOsvBatchDetailed;
