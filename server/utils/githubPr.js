const { fetchWithTimeout, httpError } = require("./http");

const API = "https://api.github.com";

async function gh(path, token, options = {}) {
  let res;
  try {
    res = await fetchWithTimeout(
      `${API}${path}`,
      {
        redirect: "follow",
        ...options,
        headers: {
          Authorization: `Bearer ${token}`,
          Accept: "application/vnd.github+json",
          "User-Agent": "SBOMShield-Scanner",
          "Content-Type": "application/json",
        },
      },
      15000
    );
  } catch {
    throw httpError(502, "Could not reach GitHub. Check the connection and try again.");
  }
  const body = await res.json().catch(() => ({}));
  return { res, body };
}

function need(result, status, message) {
  if (!result.res.ok) {
    const code = result.res.status === 401 || result.res.status === 403 ? 400 : status;
    throw httpError(code, `${message}: ${result.body?.message || `HTTP ${result.res.status}`}`);
  }
  return result.body;
}

// Keeps the existing range style: ~1.2.3 stays ~, exact 1.2.3 stays exact, everything else gets ^
function rangeFor(current, fixed) {
  const c = String(current || "");
  if (c.startsWith("~")) return `~${fixed}`;
  if (/^\d/.test(c)) return fixed;
  return `^${fixed}`;
}

// Edits package.json in memory. Returns null when the package is not listed as a direct dependency.
function bumpPackageJson(pkgJson, name, fixed) {
  for (const section of ["dependencies", "devDependencies", "optionalDependencies"]) {
    if (pkgJson[section]?.[name]) {
      pkgJson[section][name] = rangeFor(pkgJson[section][name], fixed);
      return pkgJson;
    }
  }
  return null;
}

async function createFixPullRequest({ owner, repo, token, finding }) {
  const repoPath = `/repos/${owner}/${repo}`;
  const info = need(await gh(repoPath, token), 400, "Unable to access the GitHub repository");
  const base = info.default_branch || "main";

  // Read and change package.json first, so no branch is created when there is nothing to change
  const file = need(
    await gh(`${repoPath}/contents/package.json?ref=${encodeURIComponent(base)}`, token),
    404,
    "package.json not found in the repository"
  );
  const pkgJson = JSON.parse(Buffer.from(file.content, "base64").toString("utf-8"));
  if (!bumpPackageJson(pkgJson, finding.packageName, finding.fixedVersion)) {
    throw httpError(422, `${finding.packageName} is not listed in package.json of ${owner}/${repo}, so there is nothing to upgrade there.`);
  }

  const ref = need(await gh(`${repoPath}/git/ref/heads/${encodeURIComponent(base)}`, token), 502, "Could not read the base branch");
  const branch = `sbomshield/fix-${finding.packageName.replace(/[^a-zA-Z0-9_-]/g, "-")}-${Date.now()}`;
  need(
    await gh(`${repoPath}/git/refs`, token, {
      method: "POST",
      body: JSON.stringify({ ref: `refs/heads/${branch}`, sha: ref.object?.sha }),
    }),
    502,
    "Could not create the fix branch"
  );

  try {
    need(
      await gh(`${repoPath}/contents/package.json`, token, {
        method: "PUT",
        body: JSON.stringify({
          message: `fix(security): upgrade ${finding.packageName} to ${finding.fixedVersion}`,
          content: Buffer.from(JSON.stringify(pkgJson, null, 2) + "\n").toString("base64"),
          sha: file.sha,
          branch,
        }),
      }),
      502,
      "Could not commit the change"
    );
    const pr = need(
      await gh(`${repoPath}/pulls`, token, {
        method: "POST",
        body: JSON.stringify({
          title: `[SBOMShield] Upgrade ${finding.packageName} to ${finding.fixedVersion}`,
          head: branch,
          base,
          body:
            `Automated security remediation for **${finding.cveId || "an advisory"}** (${finding.severity}).\n\n` +
            `Run \`npm install\` on this branch to refresh \`package-lock.json\` before merging.`,
        }),
      }),
      502,
      "Could not open the pull request"
    );
    return pr.html_url;
  } catch (err) {
    // do not leave an orphan branch behind
    await gh(`${repoPath}/git/refs/heads/${branch}`, token, { method: "DELETE" }).catch(() => {});
    throw err;
  }
}

module.exports = { createFixPullRequest, bumpPackageJson, rangeFor };
