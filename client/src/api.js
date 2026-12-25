// Single place that talks to the server. The session lives in an HttpOnly cookie that the browser
// sends by itself, so no token is ever stored or read by JavaScript.
let onUnauthorized = () => {};

export function setUnauthorizedHandler(fn) {
  onUnauthorized = fn;
}

export async function api(path, { method = "GET", body, form, raw = false } = {}) {
  // This header is the CSRF defence: other websites cannot add it to a request to our API
  const headers = { "X-Requested-With": "SBOMShield" };
  let payload;
  if (form) {
    payload = form;
  } else if (body !== undefined) {
    headers["Content-Type"] = "application/json";
    payload = JSON.stringify(body);
  }
  try {
    const res = await fetch(`/api${path}`, { method, headers, body: payload, credentials: "same-origin" });
    if (raw) return { ok: res.ok, status: res.status, res };
    const data = await res.json().catch(() => ({}));
    if (res.status === 401 && !path.startsWith("/auth/login")) onUnauthorized();
    return { ok: res.ok, status: res.status, data, headers: res.headers };
  } catch {
    return { ok: false, status: 0, data: { error: "Unable to reach the server. Please check that the backend is running." } };
  }
}
