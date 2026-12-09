// SPDX-License-Identifier: AGPL-3.0-only
//
// Shared workspaces. A workspace key (WK) is sealed to each member's X-Wing
// public key. Every membership is a grant signed with the granter's hybrid
// ML-DSA-65 + Ed25519 key, so a compromised server cannot quietly add itself
// (or anyone) as a member: clients verify the chain back to the creator.
import { sha256 } from "@noble/hashes/sha2.js";
import { concatBytes, fromB64url, fromUtf8, toB64url, toHex, utf8, wipe } from "./encoding.js";
import { open, openWith, seal, sealTo } from "./envelope.js";
import { hybridSign, hybridVerify } from "./sign.js";
import { randomBytes, uuidv7 } from "./random.js";
import { ctx, verifyPublicKeys, wsKid, type UnlockedAccount, type UnlockedWorkspace } from "./account.js";
import type { AccountBundle, PublicKeys, Role, WorkspaceMeta } from "./types.js";

export interface Grant {
  v: 1;
  workspace_id: string;
  member_id: string;
  role: Role;
  key_version: number;
  granted_by: string;
  at: string;
}

export function grantMessage(g: Grant): Uint8Array {
  // Fixed field order: the signature covers exactly these bytes.
  const canon = JSON.stringify([g.v, g.workspace_id, g.member_id, g.role, g.key_version, g.granted_by, g.at]);
  return utf8("xvault/v1/grant|" + canon);
}

export function signGrant(account: UnlockedAccount, g: Grant): string {
  return toB64url(hybridSign(account.signSecret, grantMessage(g)));
}

export function verifyGrant(granterKeys: PublicKeys, g: Grant, sig: string): boolean {
  try {
    return hybridVerify(fromB64url(granterKeys.sign), grantMessage(g), fromB64url(sig));
  } catch {
    return false;
  }
}

/** Short, human-comparable fingerprint of a user's public keys ("safety number"). */
export function fingerprint(pk: PublicKeys): string {
  const h = sha256(concatBytes(utf8("xvault/v1/fingerprint|"), fromB64url(pk.xwing), fromB64url(pk.sign)));
  return toHex(h.subarray(0, 16)).toUpperCase().match(/.{4}/g)!.join(" ");
}

export interface MemberInfo {
  user_id: string;
  email: string;
  role: Role;
  key_version: number;
  public_keys: PublicKeys;
  grant?: string | null; // JSON of Grant
  grant_sig?: string | null;
}

export type GrantStatus = "verified" | "creator" | "unverified";

/**
 * Checks each member's grant: signed by a member who was owner/admin, chained
 * back to the workspace creator (who signs their own grant). The creator is
 * the one your own grant chains back to, so a server cannot add a second
 * self-signed "creator".
 */
export function verifyMembers(workspaceId: string, members: MemberInfo[], selfId?: string): Record<string, GrantStatus> {
  const byId = new Map(members.map((m) => [m.user_id, m]));
  const out: Record<string, GrantStatus> = {};
  const parse = (m: MemberInfo): Grant | null => {
    try {
      const g = JSON.parse(m.grant ?? "") as Grant;
      if (g.v !== 1 || g.workspace_id !== workspaceId || g.member_id !== m.user_id || g.role !== m.role) return null;
      return g;
    } catch {
      return null;
    }
  };
  const check = (id: string, depth: number): GrantStatus => {
    if (out[id]) return out[id]!;
    const m = byId.get(id);
    if (!m || depth > members.length) return "unverified";
    const g = parse(m);
    if (!g || !m.grant_sig || !verifyPublicKeys(m.user_id, m.public_keys)) return (out[id] = "unverified");
    if (g.granted_by === m.user_id) {
      // Only the creator signs their own (owner) grant.
      return (out[id] = g.role === "owner" && verifyGrant(m.public_keys, g, m.grant_sig) ? "creator" : "unverified");
    }
    const granter = byId.get(g.granted_by);
    if (!granter || !verifyGrant(granter.public_keys, g, m.grant_sig)) return (out[id] = "unverified");
    if (granter.role !== "owner" && granter.role !== "admin") return (out[id] = "unverified");
    const up = check(granter.user_id, depth + 1);
    return (out[id] = up === "unverified" ? "unverified" : "verified");
  };
  for (const m of members) check(m.user_id, 0);
  if (selfId && out[selfId] && out[selfId] !== "unverified") {
    // Find the root of our own chain; any other "creator" is a forgery.
    let cur = byId.get(selfId)!;
    for (let i = 0; i <= members.length; i++) {
      const g = parse(cur)!;
      if (g.granted_by === cur.user_id) break;
      cur = byId.get(g.granted_by)!;
    }
    const root = cur.user_id;
    const rootOf = (id: string): string | null => {
      let c = byId.get(id);
      for (let i = 0; c && i <= members.length; i++) {
        const g = parse(c);
        if (!g) return null;
        if (g.granted_by === c.user_id) return c.user_id;
        c = byId.get(g.granted_by);
      }
      return null;
    };
    for (const m of members) if (out[m.user_id] !== "unverified" && rootOf(m.user_id) !== root) out[m.user_id] = "unverified";
  }
  return out;
}

export function newGrant(account: UnlockedAccount, workspaceId: string, memberId: string, role: Role, keyVersion: number): { grant: string; grant_sig: string } {
  const g: Grant = { v: 1, workspace_id: workspaceId, member_id: memberId, role, key_version: keyVersion, granted_by: account.userId, at: new Date().toISOString() };
  return { grant: JSON.stringify(g), grant_sig: signGrant(account, g) };
}

export function wrapWorkspaceKeyFor(pk: PublicKeys, workspaceId: string, memberId: string, version: number, key: Uint8Array): string {
  if (!verifyPublicKeys(memberId, pk)) throw new Error("member's public keys failed their signature check");
  return sealTo(fromB64url(pk.xwing), key, { kid: wsKid(version), context: ctx.wsKey(workspaceId, memberId, version) });
}

export interface NewWorkspaceRequest {
  id: string;
  key_version: number;
  encrypted_meta: string;
  wrapped_key: string;
  grant: string;
  grant_sig: string;
}

export function createWorkspace(account: UnlockedAccount, name: string): { request: NewWorkspaceRequest; workspace: UnlockedWorkspace } {
  const id = uuidv7();
  const key = randomBytes(32);
  const meta: WorkspaceMeta = { name, kind: "shared" };
  const request: NewWorkspaceRequest = {
    id,
    key_version: 1,
    encrypted_meta: seal(key, utf8(JSON.stringify(meta)), { kid: wsKid(1), context: ctx.wsMeta(id) }),
    wrapped_key: wrapWorkspaceKeyFor(account.publicKeys, id, account.userId, 1, key),
    ...newGrant(account, id, account.userId, "owner", 1),
  };
  return { request, workspace: { id, role: "owner", keyVersion: 1, key, meta } };
}

export function encryptWorkspaceMeta(ws: UnlockedWorkspace, meta: WorkspaceMeta): string {
  return seal(ws.key, utf8(JSON.stringify(meta)), { kid: wsKid(ws.keyVersion), context: ctx.wsMeta(ws.id) });
}

export interface RotationRequest {
  key_version: number;
  remove_user_ids: string[];
  encrypted_meta: string;
  members: { user_id: string; wrapped_key: string }[];
  items: { id: string; wrapped_item_key: string }[];
}

/**
 * Rotates the workspace key (after removing members). Every item key is
 * re-wrapped under the new key; item data itself is unchanged.
 */
export function rotateWorkspace(
  account: UnlockedAccount,
  ws: UnlockedWorkspace,
  remaining: MemberInfo[],
  removeIds: string[],
  items: { id: string; wrapped_item_key: string; key_version: number }[],
): { request: RotationRequest; newKey: Uint8Array } {
  const v = ws.keyVersion + 1;
  const newKey = randomBytes(32);
  const req: RotationRequest = {
    key_version: v,
    remove_user_ids: removeIds,
    encrypted_meta: seal(newKey, utf8(JSON.stringify(ws.meta)), { kid: wsKid(v), context: ctx.wsMeta(ws.id) }),
    members: remaining.map((m) => ({
      user_id: m.user_id,
      wrapped_key: wrapWorkspaceKeyFor(m.public_keys, ws.id, m.user_id, v, newKey),
    })),
    items: items.map((it) => {
      const ik = open(ws.key, it.wrapped_item_key, { context: ctx.itemKey(ws.id, it.id), kid: wsKid(it.key_version) });
      const w = seal(newKey, ik, { kid: wsKid(v), context: ctx.itemKey(ws.id, it.id) });
      wipe(ik);
      return { id: it.id, wrapped_item_key: w };
    }),
  };
  // Existing signed grants stay as they are; only the key changes.
  void account;
  return { request: req, newKey };
}

/** Re-opens all workspace keys from a fresh bundle (after sync). */
export function refreshWorkspaces(account: UnlockedAccount, bundle: AccountBundle): UnlockedWorkspace[] {
  return bundle.workspaces.map((w) => {
    const key = openWith(account.xwingSecret, w.wrapped_key, { context: ctx.wsKey(w.id, account.userId, w.key_version), kid: wsKid(w.key_version) });
    const meta = JSON.parse(fromUtf8(open(key, w.encrypted_meta, { context: ctx.wsMeta(w.id) }))) as WorkspaceMeta;
    return { id: w.id, role: w.role, keyVersion: w.key_version, key, meta };
  });
}
