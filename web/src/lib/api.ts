// Anbindung an die JSON-API des Go-Dienstes.

export type KeyStatus = "active" | "revoked" | "expired";

export interface ApiKey {
  id: string;
  name: string;
  prefix: string;
  status: KeyStatus;
  userSub: string;
  userEmail: string;
  userName: string;
  createdAt: string;
  createdBy: string;
  expiresAt: string | null;
  lastUsedAt: string | null;
  revokedAt: string | null;
  revokedBy: string;
}

export interface User {
  sub: string;
  email: string;
  name: string;
  createdAt: string;
  lastLoginAt: string | null;
  lastUsedAt: string | null;
  activeKeys: number;
  disabled: boolean;
  disabledAt: string | null;
  disabledBy: string;
  disabledReason: string;
}

export interface AuditEntry {
  at: string;
  actor: string;
  action: string;
  targetUser: string;
  keyId: string;
  detail: string;
}

export interface Me {
  email: string;
  name: string;
  canUse: boolean;
  isAdmin: boolean;
  csrf: string;
  disabled: boolean;
  disabledReason: string;
  accessRole: string;
  adminRole: string;
  apiBase: string;
  chatUrl: string;
  dayOptions: number[];
  defaultDays: number;
  maxKeys: number;
}

export class ApiError extends Error {
  constructor(
    message: string,
    readonly status: number,
  ) {
    super(message);
  }
}

let csrf = "";

export function setCsrf(token: string) {
  csrf = token;
}

async function request<T>(method: string, path: string, body?: unknown): Promise<T> {
  const headers: Record<string, string> = {};
  if (method !== "GET") headers["X-CSRF-Token"] = csrf;
  if (body !== undefined) headers["Content-Type"] = "application/json";
  const res = await fetch(path, {
    method,
    headers,
    body: body === undefined ? undefined : JSON.stringify(body),
    credentials: "same-origin",
  });
  if (res.status === 401) {
    window.location.href = "/login";
    throw new ApiError("Sitzung abgelaufen", 401);
  }
  if (res.status === 204) return undefined as T;
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new ApiError((data as { error?: string }).error ?? `Fehler ${res.status}`, res.status);
  return data as T;
}

export const api = {
  me: () => request<Me>("GET", "/api/me"),
  logout: () => request<{ redirect: string }>("POST", "/api/logout"),

  keys: () => request<ApiKey[]>("GET", "/api/keys"),
  createKey: (name: string, days: number) => request<{ key: ApiKey; secret: string }>("POST", "/api/keys", { name, days }),
  revokeKey: (id: string) => request<void>("POST", `/api/keys/${encodeURIComponent(id)}/revoke`),
  deleteKey: (id: string) => request<void>("DELETE", `/api/keys/${encodeURIComponent(id)}`),

  adminKeys: (q: string, all: boolean) =>
    request<ApiKey[]>("GET", `/api/admin/keys?${new URLSearchParams({ q, ...(all ? { all: "1" } : {}) })}`),
  adminRevokeKey: (id: string) => request<void>("POST", `/api/admin/keys/${encodeURIComponent(id)}/revoke`),
  adminDeleteKey: (id: string) => request<void>("DELETE", `/api/admin/keys/${encodeURIComponent(id)}`),
  users: () => request<User[]>("GET", "/api/admin/users"),
  disableUser: (sub: string, reason: string) =>
    request<void>("POST", `/api/admin/users/${encodeURIComponent(sub)}/disable`, { reason }),
  enableUser: (sub: string) => request<void>("POST", `/api/admin/users/${encodeURIComponent(sub)}/enable`),
  revokeAll: (sub: string) =>
    request<{ revoked: number }>("POST", `/api/admin/users/${encodeURIComponent(sub)}/revoke-all`),
  audit: () => request<AuditEntry[]>("GET", "/api/admin/audit"),
};
