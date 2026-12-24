// SPDX-License-Identifier: AGPL-3.0-only
import { toB64url } from "@xvault/crypto";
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

export interface AuditEvent {
  id: number;
  at: string;
  user_id?: string;
  kind: string;
  text: string;
  ip?: string;
  device?: string;
  detail?: string;
  email?: string;
}

export interface SendInfo {
  id: string;
  kind: "text" | "file";
  has_password: boolean;
  owner_data: string;
  file_size: number | null;
  max_views: number | null;
  views: number;
  disabled: boolean;
  created_at: string;
  expires_at: string;
  last_viewed_at: string | null;
}

export interface PasskeyInfo {
  id: string;
  name: string;
  created_at: string;
  last_used_at: string | null;
}

export interface PasskeyCreateOptions {
  challenge: string;
  rp: { id: string; name: string };
  user: { id: string; name: string; displayName: string };
  pubKeyCredParams: { type: "public-key"; alg: number }[];
  timeout: number;
  attestation: AttestationConveyancePreference;
  excludeCredentials: { type: "public-key"; id: string }[];
  authenticatorSelection: AuthenticatorSelectionCriteria;
}

export interface BackupInfo {
  name: string;
  created: string;
  size: number;
  verified: boolean;
  error?: string;
  rows: Record<string, number>;
  attachments: number;
}

export interface AuditResponse {
  events: AuditEvent[];
  owner: boolean;
  chain?: { ok: boolean; bad_id: number; entries: number };
  alerts?: { webhook: boolean; ntfy: boolean; events: string[] };
}

export class ApiError extends Error {
  constructor(public status: number, public code: string, message: string, public body?: unknown) {
    super(message);
  }
}

let token: string | null = null;

/** A random id for this browser, so the server can tell a new device from a known one (activity log, alerts). */
function deviceId(): string {
  let id = localStorage.getItem("xv.device");
  if (!id || !/^[A-Za-z0-9_-]{16,64}$/.test(id)) {
    id = toB64url(crypto.getRandomValues(new Uint8Array(16)));
    localStorage.setItem("xv.device", id);
  }
  return id;
}
let onUnauthorized: (() => void) | null = null;

function authHeaders(): Record<string, string> {
  return { "X-XVault-Client": "web", "X-XVault-Device": deviceId(), ...(token ? { Authorization: `Bearer ${token}` } : {}) };
}

export function setToken(t: string | null) {
  token = t;
}
export function setUnauthorizedHandler(fn: (() => void) | null) {
  onUnauthorized = fn;
}

async function req<T>(method: string, path: string, body?: unknown): Promise<T> {
  const headers: Record<string, string> = { "X-XVault-Client": "web", "X-XVault-Device": deviceId() };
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

/** Requests from someone who only has a send link: no session and no device id. */
async function anonymous(method: string, path: string, body?: unknown): Promise<Response> {
  const res = await fetch(path, {
    method,
    headers: body === undefined ? {} : { "Content-Type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
    credentials: "omit",
    cache: "no-store",
  });
  if (!res.ok) {
    const d = await res.json().catch(() => ({}));
    const msg: string = d.error ?? `Request failed (${res.status})`;
    throw new ApiError(res.status, d.code ?? "error", msg.charAt(0).toUpperCase() + msg.slice(1) + ".");
  }
  return res;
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
  touchItem: (id: string) => req<void>("POST", `/api/items/${id}/used`),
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
      headers: { "Content-Type": "application/octet-stream", ...authHeaders() },
      body: blob as BodyInit,
      credentials: "omit",
    });
    if (!res.ok) {
      const d = await res.json().catch(() => ({}));
      throw new ApiError(res.status, d.code ?? "error", d.error ?? `Upload failed (${res.status})`);
    }
  },
  downloadAttachment: async (id: string): Promise<Uint8Array> => {
    const res = await fetch(`/api/attachments/${id}`, { headers: authHeaders(), credentials: "omit", cache: "no-store" });
    if (!res.ok) throw new ApiError(res.status, "error", `Download failed (${res.status})`);
    return new Uint8Array(await res.arrayBuffer());
  },
  /** Have I Been Pwned range lookup through our server: only a 5-character SHA-1 prefix leaves the device. */
  pwnedRange: async (prefix: string): Promise<string> => {
    const res = await fetch(`/api/pwned/${prefix}`, { headers: authHeaders(), credentials: "omit", cache: "no-store" });
    if (!res.ok) {
      const d = await res.json().catch(() => ({}));
      throw new ApiError(res.status, d.code ?? "error", d.error ?? `Breach check failed (${res.status})`);
    }
    return res.text();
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
  audit: (before?: number) => req<AuditResponse>("GET", `/api/audit${before ? `?before=${before}` : ""}`),
  testAlert: () => req<void>("POST", "/api/audit/test-alert"),
  passkeys: () => req<{ passkeys: PasskeyInfo[] }>("GET", "/api/passkeys"),
  deletePasskey: (id: string) => req<void>("DELETE", `/api/passkeys/${id}`),
  passkeyRegisterBegin: () => req<{ challenge_id: string; options: PasskeyCreateOptions }>("POST", "/api/passkeys/register/begin", {}),
  passkeyRegisterFinish: (b: { challenge_id: string; name: string; client_data_json: string; attestation_object: string; wrapped_account_key: string; auth_key: string }) =>
    req<{ id: string }>("POST", "/api/passkeys/register/finish", b),
  passkeyLoginBegin: () => req<{ challenge_id: string; options: { challenge: string; rpId: string; timeout: number } }>("POST", "/api/passkeys/login/begin", {}),
  passkeyLoginFinish: (b: { challenge_id: string; credential_id: string; client_data_json: string; authenticator_data: string; signature: string; user_handle: string }) =>
    req<SessionResponse & { passkey_wrapped_account_key: string }>("POST", "/api/passkeys/login/finish", b),
  backups: () => req<{ backups: BackupInfo[]; interval_hours: number; keep: number; dir: string }>("GET", "/api/backups"),
  runBackup: () => req<BackupInfo>("POST", "/api/backups", {}),
  downloadBackup: async (name: string): Promise<Blob> => {
    const res = await fetch(`/api/backups/${name}`, { headers: authHeaders(), credentials: "omit", cache: "no-store" });
    if (!res.ok) {
      const d = await res.json().catch(() => ({}));
      throw new ApiError(res.status, d.code ?? "error", d.error ?? `Download failed (${res.status})`);
    }
    return res.blob();
  },
  sends: () => req<{ sends: SendInfo[] }>("GET", "/api/sends"),
  createSend: (b: { id: string; kind: "text" | "file"; access_key: string; has_password: boolean; data: string; owner_data: string; max_views: number | null; expires_at: string }) =>
    req<SendInfo>("POST", "/api/sends", b),
  updateSend: (id: string, disabled: boolean) => req<SendInfo>("PUT", `/api/sends/${id}`, { disabled }),
  deleteSend: (id: string) => req<void>("DELETE", `/api/sends/${id}`),
  uploadSendFile: async (id: string, blob: Uint8Array): Promise<SendInfo> => {
    const res = await fetch(`/api/sends/${id}/file`, {
      method: "PUT",
      headers: { "Content-Type": "application/octet-stream", ...authHeaders() },
      body: blob as BodyInit,
      credentials: "omit",
    });
    const d = await res.json().catch(() => ({}));
    if (!res.ok) throw new ApiError(res.status, d.code ?? "error", d.error ?? `Upload failed (${res.status})`);
    return d as SendInfo;
  },
  sendInfo: async (id: string) => (await anonymous("GET", `/api/sends/${id}/info`)).json() as Promise<{ kind: "text" | "file"; has_password: boolean }>,
  openSend: async (id: string, access_key: string) =>
    (await anonymous("POST", `/api/sends/${id}/open`, { access_key })).json() as Promise<{ data: string; expires_at: string; views_left: number | null }>,
  downloadSendFile: async (id: string, access_key: string) => new Uint8Array(await (await anonymous("POST", `/api/sends/${id}/download`, { access_key })).arrayBuffer()),
  restoreItem: (id: string) => req<ItemRecord>("POST", `/api/items/${id}/restore`),
};
