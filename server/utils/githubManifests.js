const safeFetch = require("./safeFetch");

const SUPPORTED = /(^|\/)(package-lock\.json|bun\.lock|requirements\.txt|go\.mod|pom\.xml)$/;
const IGNORED = /(^|\/)(node_modules|vendor)\//;
const MAX_FILES = 10;

function fail(status, message) {
  return Object.assign(new Error(message), { status });
}

async function findManifests(owner, repo) {
  const res = await safeFetch(`https://api.github.com/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/git/trees/HEAD?recursive=1`, {
    headers: { "User-Agent": "SBOMShield-Scanner", Accept: "application/vnd.github+json" },
  });
  if (res.status === 404) throw fail(404, "Repository not found, or it is private");
  if (res.status === 429 || (res.status === 403 && res.headers.get("x-ratelimit-remaining") === "0")) {
    throw fail(429, "GitHub request limit reached. Try again later (within an hour)");
  }
  if (!res.ok) throw fail(502, `GitHub request failed (HTTP ${res.status})`);

  const data = await res.json();
  let paths = data.tree
    .filter((t) => t.type === "blob" && SUPPORTED.test(t.path) && !IGNORED.test(t.path))
    .map((t) => t.path);
  const all = new Set(paths);
  // a project with both lockfiles would be scanned twice
  paths = paths.filter((p) => !(p.endsWith("bun.lock") && all.has(p.replace(/bun\.lock$/, "package-lock.json"))));
  if (paths.length === 0) {
    throw fail(404, "No package-lock.json, requirements.txt, go.mod or pom.xml found in this repository");
  }

  const warnings = [];
  if (data.truncated) warnings.push("Repository is very large; some folders were not searched");
  if (paths.length > MAX_FILES) warnings.push(`Only ${MAX_FILES} of ${paths.length} manifests were scanned`);

  const files = [];
  for (const path of paths.slice(0, MAX_FILES)) {
    const url = `https://raw.githubusercontent.com/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/HEAD/${path.split("/").map(encodeURIComponent).join("/")}`;
    const raw = await safeFetch(url);
    if (raw.ok) files.push({ path, text: await raw.text() });
    else warnings.push(`Could not download ${path}`);
  }
  return { files, warnings };
}

module.exports = findManifests;
