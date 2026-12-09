// SPDX-License-Identifier: AGPL-3.0-only
import type {
  AccountBundle, ItemRecord, KdfParams, MemberInfo, NewWorkspaceRequest, PreloginResponse, PublicKeys, RegisterRequest, Role, RotationRequest,
} from "@xvault/crypto";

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
  purgeItem: (id: string) => req<void>("DELETE", `/api/items/${id}/permanent`),
  versions: (id: string) =>
    req<{ versions: { revision: number; key_version: number; wrapped_item_key: string; data: string; created_at: string }[] }>(
      "GET",
      `/api/items/${id}/versions`,
    ),
  uploadAttachment: async (id: string, itemId: string, blob: Uint8Array) => {
    const res = await fetch(`/api/attachments/${id}?item_id=${itemId}`, {
      method: "PUT",
      headers: { "Content-Type": "application/octet-stream", ...(token ? { Authorization: `Bearer ${token}` } : {}) },
      body: blob as BodyInit,
      credentials: "omit",
    });
    if (!res.ok) {
      const d = await res.json().catch(() => ({}));
      throw new ApiError(res.status, d.code ?? "error", d.error ?? `Upload failed (${res.status})`);
    }
  },
  downloadAttachment: async (id: string): Promise<Uint8Array> => {
    const res = await fetch(`/api/attachments/${id}`, { headers: token ? { Authorization: `Bearer ${token}` } : {}, credentials: "omit", cache: "no-store" });
    if (!res.ok) throw new ApiError(res.status, "error", `Download failed (${res.status})`);
    return new Uint8Array(await res.arrayBuffer());
  },
  deleteAttachment: (id: string) => req<void>("DELETE", `/api/attachments/${id}`),

  moveItem: (id: string, b: { workspace_id: string; revision: number; key_version: number; wrapped_item_key: string; data: string }) =>
    req<ItemRecord>("POST", `/api/items/${id}/move`, b),
  createWorkspace: (b: NewWorkspaceRequest) => req<{ id: string }>("POST", "/api/workspaces", b),
  renameWorkspace: (id: string, encrypted_meta: string) => req<void>("PUT", `/api/workspaces/${id}`, { encrypted_meta }),
  deleteWorkspace: (id: string) => req<void>("DELETE", `/api/workspaces/${id}`),
  members: (id: string) => req<{ kind: string; key_version: number; members: MemberInfo[] }>("GET", `/api/workspaces/${id}/members`),
  lookupUser: (email: string) => req<{ user_id: string; email: string; public_keys: PublicKeys }>("POST", "/api/users/lookup", { email }),
  addMember: (id: string, b: { user_id: string; role: Role; key_version: number; wrapped_key: string; grant: string; grant_sig: string }) =>
    req<void>("POST", `/api/workspaces/${id}/members`, b),
  changeRole: (id: string, uid: string, b: { role: Role; grant: string; grant_sig: string }) => req<void>("PUT", `/api/workspaces/${id}/members/${uid}`, b),
  rotate: (id: string, b: RotationRequest) => req<void>("POST", `/api/workspaces/${id}/rotate`, b),
  restoreItem: (id: string) => req<ItemRecord>("POST", `/api/items/${id}/restore`),
};
