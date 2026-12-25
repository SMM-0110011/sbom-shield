const safeFetch = require("./safeFetch");

const CISA_KEV_URL =
  "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
const EPSS_URL = "https://api.first.org/data/v1/epss";

let cachedKevSet = new Set();
let lastKevFetch = 0;

async function getKevSet() {
  const sixHours = 6 * 60 * 60 * 1000;
  if (cachedKevSet.size > 0 && Date.now() - lastKevFetch < sixHours) {
    return cachedKevSet;
  }
  try {
    const res = await safeFetch(CISA_KEV_URL);
    if (res.ok) {
      const data = await res.json();
      cachedKevSet = new Set((data.vulnerabilities || []).map((v) => v.cveID));
      lastKevFetch = Date.now();
    }
  } catch {
    // Graceful fallback if offline
  }
  return cachedKevSet;
}

async function getEpssMap(cveIds) {
  const map = new Map();
  const valid = [...new Set(cveIds.filter((c) => /^CVE-/i.test(c)))];
  if (valid.length === 0) return map;

  for (let i = 0; i < valid.length; i += 100) {
    const chunk = valid.slice(i, i + 100);
    try {
      const res = await safeFetch(`${EPSS_URL}?cve=${encodeURIComponent(chunk.join(","))}`);
      if (!res.ok) continue;
      const data = await res.json();
      for (const item of data.data || []) {
        map.set(item.cve, Math.round(parseFloat(item.epss || "0") * 1000) / 10);
      }
    } catch {
      // Graceful fallback
    }
  }
  return map;
}

module.exports = { getKevSet, getEpssMap };
