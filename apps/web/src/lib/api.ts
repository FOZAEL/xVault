// SPDX-License-Identifier: AGPL-3.0-only
import type { AccountBundle, ItemRecord, KdfParams, PreloginResponse, RegisterRequest } from "@xvault/crypto";

export interface SealStatus {
  initialized: boolean;
  sealed: boolean;
  shares?: number;
  threshold?: number;
  progress: number;
  unseal_key?: { id: string; public_key: string };
}

export interface ServerConfig {
  setup_required: boolean;
  signup_open: boolean;
  version: string;
}

export interface SessionResponse {
  token: string;
  expires_at: string;
  account: AccountBundle & { is_owner: boolean };
}

export class ApiError extends Error {
  constructor(public status: number, public code: string, message: string, public body?: unknown) {
    super(message);
  }
}

let token: string | null = null;
let onUnauthorized: (() => void) | null = null;

export function setToken(t: string | null) {
  token = t;
}
export function setUnauthorizedHandler(fn: (() => void) | null) {
  onUnauthorized = fn;
}

async function req<T>(method: string, path: string, body?: unknown): Promise<T> {
  const headers: Record<string, string> = {};
  if (body !== undefined) headers["Content-Type"] = "application/json";
  if (token) headers["Authorization"] = `Bearer ${token}`;
  const res = await fetch(path, {
    method,
    headers,
    body: body === undefined ? undefined : JSON.stringify(body),
    credentials: "omit",
    cache: "no-store",
  });
  if (res.status === 204) return undefined as T;
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    if (res.status === 401 && token && onUnauthorized) onUnauthorized();
    throw new ApiError(res.status, data.code ?? "error", data.error ?? `Request failed (${res.status})`, data);
  }
  return data as T;
}

export const api = {
  sealStatus: () => req<SealStatus>("GET", "/sys/seal-status"),
  init: (setup_token: string, shares: number, threshold: number) =>
    req<{ shares: string[]; threshold: number }>("POST", "/sys/init", { setup_token, shares, threshold }),
  unseal: (key_id: string, share: string) => req<SealStatus>("POST", "/sys/unseal", { key_id, share }),
  resetUnseal: () => req<SealStatus>("POST", "/sys/unseal", { reset: true }),
  seal: (auth_key: string) => req<SealStatus>("POST", "/sys/seal", { auth_key }),

  config: () => req<ServerConfig>("GET", "/api/config"),
  prelogin: (email: string) => req<PreloginResponse>("POST", "/api/accounts/prelogin", { email }),
  register: (r: RegisterRequest & { setup_token?: string }) => req<SessionResponse>("POST", "/api/accounts/register", r),
  login: (email: string, auth_key: string) => req<SessionResponse>("POST", "/api/accounts/login", { email, auth_key }),
  recover: (email: string, recovery_auth_key: string) =>
    req<SessionResponse & { recovery_wrapped_account_key: string }>("POST", "/api/accounts/recover", { email, recovery_auth_key }),
  changePassword: (body: { current_auth_key?: string; kdf: KdfParams; salt: string; auth_key: string; wrapped_account_key: string }) =>
    req<SessionResponse>("POST", "/api/accounts/password", body),
  logout: () => req<void>("POST", "/api/accounts/logout"),

  sync: () => req<{ account: AccountBundle; items: ItemRecord[] }>("GET", "/api/sync"),
  createItem: (b: { id: string; workspace_id: string; key_version: number; wrapped_item_key: string; data: string }) =>
    req<ItemRecord>("POST", "/api/items", b),
  updateItem: (id: string, b: { revision: number; key_version: number; wrapped_item_key: string; data: string }) =>
    req<ItemRecord>("PUT", `/api/items/${id}`, b),
  deleteItem: (id: string) => req<ItemRecord>("DELETE", `/api/items/${id}`),
  restoreItem: (id: string) => req<ItemRecord>("POST", `/api/items/${id}/restore`),
};
