// SPDX-License-Identifier: AGPL-3.0-only
// Wire types shared by the web vault, the extension and (by convention) the Go server.
import type { KdfParams } from "./kdf.js";

export type Role = "owner" | "admin" | "editor" | "viewer";

export interface PublicKeys {
  xwing: string; // b64url, 1216 bytes
  sign: string; // b64url, ML-DSA-65 || Ed25519 public key
  sig: string; // b64url hybrid self-signature over the two keys
}

export interface WrappedPrivateKeys {
  xwing: string; // envelope, sealed by the Account Key
  sign: string; // envelope, sealed by the Account Key
}

export interface WorkspaceGrant {
  id: string;
  key_version: number;
  encrypted_meta: string;
  wrapped_key: string; // X-Wing envelope to the member's public key
  role?: Role;
}

export interface RegisterRequest {
  user_id: string;
  email: string;
  kdf: KdfParams;
  salt: string;
  auth_key: string;
  recovery_auth_key: string;
  wrapped_account_key: string;
  recovery_wrapped_account_key: string;
  public_keys: PublicKeys;
  wrapped_private_keys: WrappedPrivateKeys;
  personal_workspace: WorkspaceGrant;
}

export interface PreloginResponse {
  kdf: KdfParams;
  salt: string;
}

export interface AccountBundle {
  user_id: string;
  email: string;
  wrapped_account_key: string;
  public_keys: PublicKeys;
  wrapped_private_keys: WrappedPrivateKeys;
  workspaces: (WorkspaceGrant & { role: Role })[];
}

export interface RecoverResponse {
  token: string;
  expires_at: string;
  recovery_wrapped_account_key: string;
  account: AccountBundle;
}

export interface ItemRecord {
  id: string;
  workspace_id: string;
  key_version: number;
  wrapped_item_key: string;
  data: string;
  revision: number;
  created_at: string;
  updated_at: string;
  deleted_at?: string | null;
}

export interface WorkspaceMeta {
  name: string;
  kind: "personal" | "shared";
}

export type ItemType = "login" | "note";

export interface ItemPlain {
  type: ItemType;
  name: string;
  notes?: string;
  favorite?: boolean;
  login?: {
    username?: string;
    password?: string;
    urls?: string[];
    totp?: string;
  };
  fields?: { name: string; value: string; hidden?: boolean }[];
}
