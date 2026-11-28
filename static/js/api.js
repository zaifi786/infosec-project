// api.js - thin fetch wrapper. Anonymous calls never carry credentials or identity headers.

export class ApiError extends Error {
  constructor(status, code, message, retryAfter = null) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.code = code;
    this.retryAfter = retryAfter;
  }
}

export function createApi(base = "") {
  async function request(path, { method = "GET", body, token, admin, anonymous = false } = {}) {
    const headers = {};
    if (body !== undefined) headers["Content-Type"] = "application/json";
    if (token) headers["Authorization"] = "Bearer " + token;
    if (admin) headers["X-Admin-Token"] = admin;
    let res;
    try {
      res = await fetch(base + path, {
        method,
        headers,
        body: body !== undefined ? JSON.stringify(body) : undefined,
        cache: "no-store",
        referrerPolicy: "no-referrer",
        credentials: anonymous ? "omit" : "same-origin",
      });
    } catch {
      throw new ApiError(0, "network", "Cannot reach the server.");
    }
    let data = null;
    try { data = await res.json(); } catch { /* non-JSON error page */ }
    if (!res.ok) {
      throw new ApiError(res.status, data?.error || "error", data?.message || res.statusText,
                         res.headers.get("Retry-After"));
    }
    return data;
  }

  return {
    getSurveys: () => request("/api/surveys").then((d) => d.surveys),
    getKey: (keyId) => request(`/api/keys/${encodeURIComponent(keyId)}`),
    getConfig: () => request("/api/config"),
    register: (studentId, password, inviteCode) =>
      request("/api/auth/register", { method: "POST",
        body: { student_id: studentId, password, invite_code: inviteCode } }),
    login: (studentId, password) =>
      request("/api/auth/login", { method: "POST", body: { student_id: studentId, password } }),
    sign: (token, keyId, blindedB64) =>
      request("/api/sign", { method: "POST", token, body: { key_id: keyId, blinded: blindedB64 } }),
    // ANONYMOUS: no token, no admin header, no cookies
    submit: ({ key_id, message, signature }) =>
      request("/api/submit", { method: "POST", anonymous: true, body: { key_id, message, signature } }),
    board: (surveyId, admin) =>
      request(`/api/surveys/${encodeURIComponent(surveyId)}/feedback`, { admin }),
    adminStats: (surveyId, admin) =>
      request(`/api/admin/surveys/${encodeURIComponent(surveyId)}/stats`, { admin }),
    adminRotate: (surveyId, admin) =>
      request(`/api/admin/surveys/${encodeURIComponent(surveyId)}/rotate`, { method: "POST", admin }),
    adminRevoke: (keyId, admin) =>
      request(`/api/admin/keys/${encodeURIComponent(keyId)}/revoke`, { method: "POST", admin }),
  };
}

// Human-friendly text for every error the UI can meet.
export function friendly(err) {
  if (!(err instanceof ApiError)) return err?.message || "Something went wrong.";
  switch (err.code) {
    case "network": return "Cannot reach the server. Check your connection and try again.";
    case "invalid_credentials": return "Wrong student ID or password.";
    case "too_many_attempts":
      return `Too many failed logins. Try again in ${err.retryAfter || "a few"} seconds.`;
    case "unauthorized": return "Your login expired. Please sign in again.";
    case "already_issued":
      return "You have already received a signature for this survey, so you can't vote twice. " +
             "If you didn't finish last time, use \"Resume\" on this device.";
    case "key_unavailable": return "The dean's signing key was rotated or revoked. Reload the page to get the current key.";
    case "token_spent": return "This feedback was already submitted (replay blocked). Your first submission counted.";
    case "invalid_signature": return "The server rejected the signature.";
    case "invalid_message": return err.message;
    case "invalid_invite": return "Wrong invite code.";
    case "student_exists": return "That student ID is already registered. Sign in instead.";
    case "weak_password": return "Choose a password with at least 8 characters.";
    case "forbidden": return "Admin token rejected.";
    case "request_entity_too_large": return "That request is too large.";
    default: return err.message || "Something went wrong.";
  }
}
