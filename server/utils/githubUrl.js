const httpError = require("./httpError");

const NAME = /^[A-Za-z0-9_.-]{1,100}$/;

// Returns { owner, repo } or throws a 400. Rejects path tricks such as "..".
function parseGithubUrl(input) {
  const match = String(input || "").trim().match(/^https:\/\/(?:www\.)?github\.com\/([^/\s]+)\/([^/#?\s]+)/i);
  if (!match) throw httpError(400, "Enter a valid https://github.com/owner/repo address");
  const owner = match[1];
  const repo = match[2].replace(/\.git$/i, "");
  const bad = (s) => !NAME.test(s) || s === "." || s === "..";
  if (bad(owner) || bad(repo)) throw httpError(400, "Enter a valid https://github.com/owner/repo address");
  return { owner, repo };
}

module.exports = parseGithubUrl;
