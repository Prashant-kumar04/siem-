const DEFAULT_API_ORIGIN =
  typeof window !== "undefined" && window.location?.origin && window.location.origin !== "null"
    ? window.location.origin
    : "http://localhost:3000";

function resolveApiBaseUrl() {
  const configured = (import.meta.env.VITE_API_BASE_URL || "").trim();
  if (!configured) return `${DEFAULT_API_ORIGIN}/api/v1`;
  if (configured.startsWith("/")) return `${DEFAULT_API_ORIGIN}${configured}`;
  try {
    const parsed = new URL(configured);
    const isLoopbackTarget = parsed.hostname === "localhost" || parsed.hostname === "127.0.0.1";
    const isSameOrigin = parsed.origin === DEFAULT_API_ORIGIN;
    if (isLoopbackTarget && !isSameOrigin) {
      return `${DEFAULT_API_ORIGIN}/api/v1`;
    }
    return configured;
  } catch {
    return `${DEFAULT_API_ORIGIN}/api/v1`;
  }
}

const API_BASE_URL = resolveApiBaseUrl();

async function parseResponse(response, path) {
  const contentType = response.headers.get("content-type") || "";
  const isJson = contentType.includes("application/json");
  const body = isJson ? await response.json() : await response.text();
  if (!response.ok) {
    if (response.status === 401 && !path.startsWith("/auth/")) {
      window.dispatchEvent(new Event("rrat:unauthorized"));
    }
    const missing = isJson && Array.isArray(body?.missing) && body.missing.length ? ` Missing: ${body.missing.join(", ")}.` : "";
    const fallbackText = !isJson && response.status === 502
      ? "SIEM connector or backend service is unavailable (502)."
      : response.statusText || `Request failed (${response.status})`;
    const message = `${(isJson && (body?.message || body?.error_code)) || fallbackText}${missing}`;
    throw new Error(message);
  }
  return body;
}

export async function apiRequest(path, { token, method = "GET", body } = {}) {
  const headers = { "Content-Type": "application/json" };
  if (token) headers.Authorization = `Bearer ${token}`;
  const response = await fetch(`${API_BASE_URL}${path}`, {
    method,
    headers,
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  return parseResponse(response, path);
}

export async function downloadReport(path, token) {
  const response = await fetch(`${API_BASE_URL}${path}`, {
    headers: { Authorization: `Bearer ${token}` },
  });
  if (!response.ok) {
    await parseResponse(response, path);
    throw new Error("Report download failed");
  }
  return response.blob();
}

