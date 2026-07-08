// Minimal typed API client for the socks5-rs REST API. Uses the JWT stored by
// the auth store and returns parsed JSON, throwing on non-2xx responses.

const TOKEN_KEY = "socks5_token";

export function getToken(): string | null {
  return localStorage.getItem(TOKEN_KEY);
}
export function setToken(token: string) {
  localStorage.setItem(TOKEN_KEY, token);
}
export function clearToken() {
  localStorage.removeItem(TOKEN_KEY);
}

export class ApiError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

async function request<T>(method: string, path: string, body?: unknown): Promise<T> {
  const headers: Record<string, string> = { "content-type": "application/json" };
  const token = getToken();
  if (token) headers["authorization"] = `Bearer ${token}`;

  const res = await fetch(path, {
    method,
    headers,
    body: body === undefined ? undefined : JSON.stringify(body),
  });

  if (res.status === 401) {
    clearToken();
  }
  if (!res.ok) {
    let message = res.statusText;
    try {
      const data = await res.json();
      if (data && data.error) message = data.error;
    } catch {
      /* ignore */
    }
    throw new ApiError(res.status, message);
  }
  if (res.status === 204) return undefined as T;
  const text = await res.text();
  return text ? (JSON.parse(text) as T) : (undefined as T);
}

// ---- Domain types (mirror the server DTOs) ----

export interface LoginResponse {
  token: string;
  token_type: string;
  expires_in: number;
}

export interface ServerInfo {
  name: string;
  version: string;
  listen: string;
  workers: number;
  tls_enabled: boolean;
  udp_enabled: boolean;
}

export interface Stats {
  active_connections: number;
  tcp_sessions: number;
  udp_sessions: number;
  total_connections: number;
  bytes_uploaded: number;
  bytes_downloaded: number;
  auth_failures: number;
  auth_successes: number;
  rate_limited: number;
  acl_denied: number;
  live_sessions: number;
}

export interface Session {
  id: number;
  kind: "tcp" | "udp" | "bind";
  username: string;
  user_id: string;
  client: string;
  target: string;
  started_at: string;
  uploaded: number;
  downloaded: number;
}

export interface User {
  uuid: string;
  tenant_id: string;
  username: string;
  status: "active" | "suspended" | "disabled";
  expires_at: string | null;
  connection_limit: number;
  concurrent_limit: number;
  speed_limit: number;
  bandwidth_limit: number;
  upload_usage: number;
  download_usage: number;
  reset_cycle: string;
  notes: string | null;
  tags: string[];
  created_at: string;
  updated_at: string;
}

export interface Tenant {
  id: string;
  name: string;
  user_limit: number;
  bandwidth_limit: number;
  status: string;
  expires_at: string | null;
  created_at: string;
  updated_at: string;
}

export interface RestoreResult {
  tenants_restored: number;
  users_restored: number;
}

// Fetch the backup as a downloadable blob. Kept separate from request<T> because
// the response is a file (with Content-Disposition), not parsed JSON.
async function downloadBackup(): Promise<{ blob: Blob; filename: string }> {
  const headers: Record<string, string> = {};
  const token = getToken();
  if (token) headers["authorization"] = `Bearer ${token}`;

  const res = await fetch("/api/backup", { headers });
  if (res.status === 401) clearToken();
  if (!res.ok) {
    let message = res.statusText;
    try {
      const data = await res.json();
      if (data && data.error) message = data.error;
    } catch {
      /* ignore */
    }
    throw new ApiError(res.status, message);
  }
  const blob = await res.blob();
  const cd = res.headers.get("content-disposition") ?? "";
  const match = cd.match(/filename="?([^"]+)"?/);
  const filename = match ? match[1] : "socks5-backup.json";
  return { blob, filename };
}

export const api = {
  login: (username: string, password: string) =>
    request<LoginResponse>("POST", "/api/login", { username, password }),
  downloadBackup,
  restore: (doc: unknown) => request<RestoreResult>("POST", "/api/restore", doc),
  serverInfo: () => request<ServerInfo>("GET", "/api/server/info"),
  stats: () => request<Stats>("GET", "/api/stats"),
  sessions: () => request<Session[]>("GET", "/api/sessions"),
  reload: () => request<{ status: string }>("POST", "/api/reload"),

  listUsers: () => request<User[]>("GET", "/api/users"),
  createUser: (payload: Record<string, unknown>) =>
    request<User>("POST", "/api/users", payload),
  updateUser: (id: string, payload: Record<string, unknown>) =>
    request<User>("PUT", `/api/users/${id}`, payload),
  deleteUser: (id: string) => request<{ status: string }>("DELETE", `/api/users/${id}`),
  resetBandwidth: (id: string) =>
    request<{ status: string }>("POST", `/api/users/${id}/reset-bandwidth`),

  listTenants: () => request<Tenant[]>("GET", "/api/tenants"),
  createTenant: (payload: Record<string, unknown>) =>
    request<Tenant>("POST", "/api/tenants", payload),
  deleteTenant: (id: string) => request<{ status: string }>("DELETE", `/api/tenants/${id}`),
};
