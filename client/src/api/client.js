// One place for every call to the backend: adds the CSRF header, parses JSON,
// turns failures into readable errors and tells the app when the session has ended.
const unauthorizedListeners = new Set();

export function onUnauthorized(fn) {
  unauthorizedListeners.add(fn);
  return () => unauthorizedListeners.delete(fn);
}

export class ApiError extends Error {
  constructor(message, status, data = {}) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.data = data;
  }
}

function csrfToken() {
  const m = document.cookie.match(/(?:^|; )sbom_csrf=([^;]*)/);
  return m ? decodeURIComponent(m[1]) : "";
}

// One refresh at a time: parallel 401s share the same attempt
let refreshing = null;
const NO_RETRY = ["/auth/login", "/auth/register", "/auth/refresh", "/auth/logout", "/auth/session", "/auth/2fa/verify", "/auth/forgot-password", "/auth/reset-password", "/auth/verify-email"];

export function refreshSession() {
  if (!refreshing) {
    refreshing = fetch("/api/auth/refresh", { method: "POST", headers: { "x-csrf-token": csrfToken() }, credentials: "same-origin" })
      .then(async (r) => {
        if (r.status === 409) {
          // another tab just rotated the token; wait a moment and treat it as success
          await new Promise((ok) => setTimeout(ok, 600));
          return true;
        }
        return r.ok;
      })
      .catch(() => false)
      .finally(() => { setTimeout(() => { refreshing = null; }, 0); });
  }
  return refreshing;
}

export async function api(path, opts = {}) {
  try {
    return await request(path, opts);
  } catch (err) {
    if (err.status === 401 && !NO_RETRY.some((p) => path.startsWith(p)) && !opts._retried) {
      if (await refreshSession()) return request(path, { ...opts, _retried: true });
      unauthorizedListeners.forEach((fn) => fn());
    }
    throw err;
  }
}

async function request(path, { method = "GET", body, form, raw = false } = {}) {
  const headers = {};
  if (method !== "GET") headers["x-csrf-token"] = csrfToken();
  let payload;
  if (form) {
    payload = form;
  } else if (body !== undefined) {
    headers["Content-Type"] = "application/json";
    payload = JSON.stringify(body);
  }

  let res;
  try {
    res = await fetch(`/api${path}`, { method, headers, body: payload, credentials: "same-origin" });
  } catch {
    throw new ApiError("Cannot reach the server. Check that the backend is running.", 0);
  }

  if (raw && res.ok) return res;
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    // a wrong password is also a 401, but that is not an expired session
    throw new ApiError(data.error || `Request failed (${res.status})`, res.status, data);
  }
  return data;
}
