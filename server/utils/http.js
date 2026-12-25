// fetch with a hard timeout and no automatic redirects, so a server-side request
// cannot be bounced to an internal address.
async function fetchWithTimeout(url, options = {}, timeoutMs = 10000) {
  return fetch(url, {
    redirect: "manual",
    ...options,
    signal: AbortSignal.timeout(timeoutMs),
  });
}

function httpError(status, message) {
  return Object.assign(new Error(message), { status, expose: true });
}

module.exports = { fetchWithTimeout, httpError };
