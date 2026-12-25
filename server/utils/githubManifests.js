const { fetchWithTimeout, httpError } = require("./http");

const SUPPORTED = /(^|\/)(package-lock\.json|yarn\.lock|bun\.lock|requirements\.txt|poetry\.lock|Pipfile\.lock|go\.mod|pom\.xml)$/;
const IGNORED = /(^|\/)(node_modules|vendor|\.git|dist|build|test|tests|__tests__)\//;
const MAX_FILES = 10;
const MAX_FILE_BYTES = 5 * 1024 * 1024;

// In one folder, a lockfile is preferred over a looser file for the same ecosystem
const PREFERENCE = [
  ["package-lock.json", "yarn.lock", "bun.lock"],
  ["poetry.lock", "Pipfile.lock", "requirements.txt"],
];

function choosePreferred(paths) {
  const set = new Set(paths);
  return paths.filter((p) => {
    const dir = p.includes("/") ? p.slice(0, p.lastIndexOf("/") + 1) : "";
    const base = p.slice(dir.length);
    for (const group of PREFERENCE) {
      const idx = group.indexOf(base);
      if (idx > 0 && group.slice(0, idx).some((better) => set.has(dir + better))) return false;
    }
    return true;
  });
}

function ghHeaders(extra = {}) {
  const headers = { "User-Agent": "SBOMShield-Scanner", Accept: "application/vnd.github+json", ...extra };
  // An optional server-side token raises GitHub's anonymous limit of 60 requests an hour
  if (process.env.GITHUB_TOKEN) headers.Authorization = `Bearer ${process.env.GITHUB_TOKEN}`;
  return headers;
}

async function findManifests(owner, repo) {
  let res;
  try {
    res = await fetchWithTimeout(
      `https://api.github.com/repos/${owner}/${repo}/git/trees/HEAD?recursive=1`,
      { headers: ghHeaders(), redirect: "follow" },
      15000
    );
  } catch {
    throw httpError(502, "Could not reach GitHub. Check the connection and try again.");
  }
  if (res.status === 404) throw httpError(404, "Repository not found, or it is private");
  if (res.status === 429 || (res.status === 403 && res.headers.get("x-ratelimit-remaining") === "0")) {
    throw httpError(429, "GitHub request limit reached. Try again later (within an hour)");
  }
  if (!res.ok) throw httpError(502, `GitHub request failed (HTTP ${res.status})`);

  const data = await res.json();
  const candidates = (data.tree || [])
    .filter((t) => t.type === "blob" && SUPPORTED.test(t.path) && !IGNORED.test(t.path))
    .map((t) => t.path);
  const paths = choosePreferred(candidates);
  if (paths.length === 0) {
    throw httpError(404, "No supported dependency file (package-lock.json, yarn.lock, requirements.txt, go.mod, pom.xml ...) found in this repository");
  }

  const warnings = [];
  if (data.truncated) warnings.push("Repository is very large; some folders were not searched");
  if (paths.length > MAX_FILES) warnings.push(`Only ${MAX_FILES} of ${paths.length} manifests were scanned`);

  const files = [];
  for (const path of paths.slice(0, MAX_FILES)) {
    const url = `https://raw.githubusercontent.com/${owner}/${repo}/HEAD/${path.split("/").map(encodeURIComponent).join("/")}`;
    try {
      const raw = await fetchWithTimeout(url, { headers: ghHeaders(), redirect: "follow" }, 20000);
      if (!raw.ok) {
        warnings.push(`Could not download ${path}`);
        continue;
      }
      const text = await raw.text();
      if (text.length > MAX_FILE_BYTES) {
        warnings.push(`${path} is larger than 5 MB and was skipped`);
        continue;
      }
      files.push({ path, text });
    } catch {
      warnings.push(`Could not download ${path}`);
    }
  }
  return { files, warnings };
}

module.exports = findManifests;
module.exports.choosePreferred = choosePreferred;
