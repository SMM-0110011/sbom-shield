// Strict parsing of user-supplied URLs. Anything unusual is rejected.
const OWNER_RE = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$/;
const REPO_RE = /^[A-Za-z0-9._-]{1,100}$/;

function parseGithubRepo(input) {
  const m = String(input || "")
    .trim()
    .match(/^(?:https?:\/\/)?(?:www\.)?github\.com\/([^/\s?#]+)\/([^/\s?#]+)/i);
  if (!m) return null;
  const owner = m[1];
  const repo = m[2].replace(/\.git$/i, "");
  if (!OWNER_RE.test(owner) || !REPO_RE.test(repo) || repo === "." || repo === "..") return null;
  return { owner, repo };
}

// Only Slack and Discord incoming-webhook endpoints are accepted (SSRF protection).
function isAllowedWebhook(input) {
  let url;
  try {
    url = new URL(String(input || ""));
  } catch {
    return false;
  }
  if (url.protocol !== "https:" || url.username || url.password) return false;
  if (url.port && url.port !== "443") return false;
  const host = url.hostname.toLowerCase();
  if (host === "hooks.slack.com") return /^\/(services|workflows)\//.test(url.pathname);
  if (host === "discord.com" || host === "discordapp.com") return url.pathname.startsWith("/api/webhooks/");
  return false;
}

function isDiscordWebhook(input) {
  try {
    const host = new URL(String(input)).hostname.toLowerCase();
    return host === "discord.com" || host === "discordapp.com";
  } catch {
    return false;
  }
}

module.exports = { parseGithubRepo, isAllowedWebhook, isDiscordWebhook };
