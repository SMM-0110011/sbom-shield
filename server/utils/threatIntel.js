const { fetchWithTimeout } = require("./http");

const SIX_HOURS = 6 * 60 * 60 * 1000;
const kevUrl = () =>
  process.env.KEV_URL || "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
const epssUrl = () => process.env.EPSS_URL || "https://api.first.org/data/v1/epss";

let cache = { set: new Set(), fetchedAt: 0 };

// Returns { set, ok, stale }. A failed refresh falls back to the last good copy and says so.
async function fetchKev() {
  if (cache.set.size > 0 && Date.now() - cache.fetchedAt < SIX_HOURS) {
    return { set: cache.set, ok: true, stale: false };
  }
  try {
    const res = await fetchWithTimeout(kevUrl(), { redirect: "follow" }, 15000);
    if (res.ok) {
      const data = await res.json();
      cache = { set: new Set((data.vulnerabilities || []).map((v) => v.cveID)), fetchedAt: Date.now() };
      return { set: cache.set, ok: true, stale: false };
    }
  } catch {
    // fall through to the cached copy
  }
  return { set: cache.set, ok: cache.set.size > 0, stale: cache.set.size > 0 };
}

// Returns { map, ok }. ok is false if any chunk could not be fetched.
async function fetchEpss(cveIds) {
  const map = new Map();
  const valid = [...new Set(cveIds.filter((c) => /^CVE-/i.test(c)))];
  let ok = true;
  for (let i = 0; i < valid.length; i += 100) {
    const chunk = valid.slice(i, i + 100);
    try {
      const res = await fetchWithTimeout(`${epssUrl()}?cve=${chunk.join(",")}`, { redirect: "follow" }, 15000);
      if (!res.ok) {
        ok = false;
        continue;
      }
      const data = await res.json();
      for (const item of data.data || []) {
        map.set(item.cve, Math.round(parseFloat(item.epss || "0") * 1000) / 10);
      }
    } catch {
      ok = false;
    }
  }
  return { map, ok };
}

function resetKevCache() {
  cache = { set: new Set(), fetchedAt: 0 };
}

async function getKevSet() {
  return (await fetchKev()).set;
}
async function getEpssMap(cveIds) {
  return (await fetchEpss(cveIds)).map;
}

module.exports = { fetchKev, fetchEpss, getKevSet, getEpssMap, resetKevCache };
