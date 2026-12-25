// fetch() with a time limit, so a slow third party cannot hang a request or the cron job
function safeFetch(url, options = {}, timeoutMs = 15000) {
  return fetch(url, { ...options, signal: options.signal || AbortSignal.timeout(timeoutMs) });
}

module.exports = safeFetch;
