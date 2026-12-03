const API_BASE_URL = import.meta.env.VITE_API_BASE_URL || "http://localhost:8000/api/v1";

async function parseResponse(response, path) {
  const contentType = response.headers.get("content-type") || "";
  const body = contentType.includes("application/json") ? await response.json() : await response.text();
  if (!response.ok) {
    if (response.status === 401 && !path.startsWith("/auth/")) {
      window.dispatchEvent(new Event("rrat:unauthorized"));
    }
    const missing = Array.isArray(body?.missing) && body.missing.length ? ` Missing: ${body.missing.join(", ")}.` : "";
    const message = `${body?.message || body?.error_code || response.statusText}${missing}`;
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

