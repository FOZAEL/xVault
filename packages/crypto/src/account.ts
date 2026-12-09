// SPDX-License-Identifier: AGPL-3.0-only
//
// Account key hierarchy (see docs/FORMAT.md and the crypto design):
//
//   password --Argon2id--> MK --HKDF--> auth key (sent at login)
//                              \-HKDF--> master wrap key --seals--> Account Key (AK)
//   Recovery Key (24 words) --HKDF--> recovery wrap key --seals--> AK (second copy)
//   AK --seals--> X-Wing secret key, signing secret key
//   X-Wing public key <--sealTo-- Workspace Key (WK)
//   WK --seals--> Item Key (IK) --seals--> item JSON
import { fromB64url, fromUtf8, toB64url, utf8, wipe, concatBytes } from "./encoding.js";
import { open, openWith, seal, sealTo, xwingKeygen } from "./envelope.js";
import { DEFAULT_KDF, deriveMasterKey, splitMasterKey, type KdfParams } from "./kdf.js";
import { generateRecoveryKey, recoveryKeyToWords, splitRecoveryKey, wordsToRecoveryKey } from "./recovery.js";
import { hybridSign, hybridVerify, signingKeygen } from "./sign.js";
import { randomBytes, uuidv7 } from "./random.js";
import { normalizeItem, type Item } from "./templates.js";
import type {
  AccountBundle,
  ItemRecord,
  PublicKeys,
  RegisterRequest,
  Role,
  WorkspaceGrant,
  WorkspaceMeta,
} from "./types.js";

export const ctx = {
  accountKey: (uid: string) => `account-key:${uid}`,
  identityXwing: (uid: string) => `identity-xwing:${uid}`,
  identitySign: (uid: string) => `identity-sign:${uid}`,
  pubkeys: (uid: string) => `xvault/v1/pubkeys|${uid}`,
  wsMeta: (ws: string) => `ws-meta:${ws}`,
  wsKey: (ws: string, uid: string, v: number) => `ws-key:${ws}:${uid}:${v}`,
  itemKey: (ws: string, item: string) => `item-key:${ws}:${item}`,
  item: (ws: string, item: string) => `item:${ws}:${item}`,
  unseal: (keyId: string) => `unseal:${keyId}`,
};

export const wsKid = (v: number) => `ws${v}`;

function pubkeyMessage(uid: string, xwingPk: Uint8Array, signPk: Uint8Array): Uint8Array {
  return concatBytes(utf8(ctx.pubkeys(uid)), xwingPk, signPk);
}

export function verifyPublicKeys(uid: string, pk: PublicKeys): boolean {
  const x = fromB64url(pk.xwing);
  const s = fromB64url(pk.sign);
  return hybridVerify(s, pubkeyMessage(uid, x, s), fromB64url(pk.sig));
}

export interface UnlockedWorkspace {
  id: string;
  role: Role;
  keyVersion: number;
  key: Uint8Array;
  meta: WorkspaceMeta;
}

export interface UnlockedAccount {
  userId: string;
  email: string;
  accountKey: Uint8Array;
  xwingSecret: Uint8Array;
  signSecret: Uint8Array;
  publicKeys: PublicKeys;
  workspaces: UnlockedWorkspace[];
}

export function lockAccount(a: UnlockedAccount | null | undefined) {
  if (!a) return;
  wipe(a.accountKey, a.xwingSecret, a.signSecret);
  for (const w of a.workspaces) wipe(w.key);
}

export interface NewAccount {
  request: RegisterRequest;
  recoveryWords: string[];
  account: UnlockedAccount;
}

export async function createAccount(
  email: string,
  password: string,
  kdf: KdfParams = DEFAULT_KDF,
): Promise<NewAccount> {
  const userId = uuidv7();
  const salt = randomBytes(32);
  const mk = await deriveMasterKey(password, salt, kdf);
  const { authKey, wrapKey } = splitMasterKey(mk);
  wipe(mk);

  const accountKey = randomBytes(32);
  const rk = generateRecoveryKey();
  const recoveryWords = recoveryKeyToWords(rk);
  const rsplit = splitRecoveryKey(rk);
  wipe(rk);

  const xw = xwingKeygen();
  const sk = signingKeygen();
  const sig = hybridSign(sk.secretKey, pubkeyMessage(userId, xw.publicKey, sk.publicKey));
  const publicKeys: PublicKeys = {
    xwing: toB64url(xw.publicKey),
    sign: toB64url(sk.publicKey),
    sig: toB64url(sig),
  };

  const wsId = uuidv7();
  const wsKey = randomBytes(32);
  const meta: WorkspaceMeta = { name: "Personal", kind: "personal" };
  const personal: WorkspaceGrant = {
    id: wsId,
    key_version: 1,
    encrypted_meta: seal(wsKey, utf8(JSON.stringify(meta)), { kid: wsKid(1), context: ctx.wsMeta(wsId) }),
    wrapped_key: sealTo(xw.publicKey, wsKey, { kid: wsKid(1), context: ctx.wsKey(wsId, userId, 1) }),
  };

  const request: RegisterRequest = {
    user_id: userId,
    email: email.trim().toLowerCase(),
    kdf,
    salt: toB64url(salt),
    auth_key: toB64url(authKey),
    recovery_auth_key: toB64url(rsplit.authKey),
    wrapped_account_key: seal(wrapKey, accountKey, { kid: "mwk", context: ctx.accountKey(userId) }),
    recovery_wrapped_account_key: seal(rsplit.wrapKey, accountKey, { kid: "rk", context: ctx.accountKey(userId) }),
    public_keys: publicKeys,
    wrapped_private_keys: {
      xwing: seal(accountKey, xw.secretKey, { kid: "ak", context: ctx.identityXwing(userId) }),
      sign: seal(accountKey, sk.secretKey, { kid: "ak", context: ctx.identitySign(userId) }),
    },
    personal_workspace: personal,
  };
  wipe(authKey, wrapKey, rsplit.authKey, rsplit.wrapKey);

  return {
    request,
    recoveryWords,
    account: {
      userId,
      email: request.email,
      accountKey,
      xwingSecret: xw.secretKey,
      signSecret: sk.secretKey,
      publicKeys,
      workspaces: [{ id: wsId, role: "owner", keyVersion: 1, key: wsKey, meta }],
    },
  };
}

/** Derive the login proof from the password and the prelogin parameters. */
export async function deriveLogin(
  password: string,
  saltB64: string,
  kdf: KdfParams,
): Promise<{ authKey: string; wrapKey: Uint8Array }> {
  const mk = await deriveMasterKey(password, fromB64url(saltB64), kdf);
  const { authKey, wrapKey } = splitMasterKey(mk);
  wipe(mk);
  const a = toB64url(authKey);
  wipe(authKey);
  return { authKey: a, wrapKey };
}

export function unlockWithAccountKey(bundle: AccountBundle, accountKey: Uint8Array): UnlockedAccount {
  const uid = bundle.user_id;
  if (!verifyPublicKeys(uid, bundle.public_keys)) throw new Error("account public keys failed their signature check");
  const xwingSecret = open(accountKey, bundle.wrapped_private_keys.xwing, { context: ctx.identityXwing(uid), kid: "ak" });
  const signSecret = open(accountKey, bundle.wrapped_private_keys.sign, { context: ctx.identitySign(uid), kid: "ak" });
  const workspaces: UnlockedWorkspace[] = bundle.workspaces.map((w) => {
    const key = openWith(xwingSecret, w.wrapped_key, { context: ctx.wsKey(w.id, uid, w.key_version), kid: wsKid(w.key_version) });
    const meta = JSON.parse(fromUtf8(open(key, w.encrypted_meta, { context: ctx.wsMeta(w.id) }))) as WorkspaceMeta;
    return { id: w.id, role: w.role, keyVersion: w.key_version, key, meta };
  });
  return {
    userId: uid,
    email: bundle.email,
    accountKey,
    xwingSecret,
    signSecret,
    publicKeys: bundle.public_keys,
    workspaces,
  };
}

export function unlockWithWrapKey(bundle: AccountBundle, wrapKey: Uint8Array): UnlockedAccount {
  const ak = open(wrapKey, bundle.wrapped_account_key, { context: ctx.accountKey(bundle.user_id), kid: "mwk" });
  return unlockWithAccountKey(bundle, ak);
}

/** Recovery: returns the unlocked account using the 24 words. */
export function unlockWithRecovery(
  bundle: AccountBundle,
  recoveryWrappedAccountKey: string,
  words: string,
): UnlockedAccount {
  const rk = wordsToRecoveryKey(words);
  const { wrapKey } = splitRecoveryKey(rk);
  wipe(rk);
  const ak = open(wrapKey, recoveryWrappedAccountKey, { context: ctx.accountKey(bundle.user_id), kid: "rk" });
  wipe(wrapKey);
  return unlockWithAccountKey(bundle, ak);
}

export function recoveryAuthKey(words: string): string {
  const rk = wordsToRecoveryKey(words);
  const { authKey } = splitRecoveryKey(rk);
  wipe(rk);
  return toB64url(authKey);
}

/** Re-wrap the Account Key under a new password. Nothing else changes. */
export async function rewrapForNewPassword(
  account: UnlockedAccount,
  newPassword: string,
  kdf: KdfParams = DEFAULT_KDF,
): Promise<{ kdf: KdfParams; salt: string; auth_key: string; wrapped_account_key: string }> {
  const salt = randomBytes(32);
  const mk = await deriveMasterKey(newPassword, salt, kdf);
  const { authKey, wrapKey } = splitMasterKey(mk);
  wipe(mk);
  const out = {
    kdf,
    salt: toB64url(salt),
    auth_key: toB64url(authKey),
    wrapped_account_key: seal(wrapKey, account.accountKey, { kid: "mwk", context: ctx.accountKey(account.userId) }),
  };
  wipe(authKey, wrapKey);
  return out;
}

// --- items -----------------------------------------------------------------

export function encryptItem(
  ws: UnlockedWorkspace,
  itemId: string,
  plain: Item,
  existingWrappedKey?: string,
): { wrapped_item_key: string; data: string; key_version: number } {
  let ik: Uint8Array;
  let wrapped: string;
  if (existingWrappedKey) {
    ik = open(ws.key, existingWrappedKey, { context: ctx.itemKey(ws.id, itemId), kid: wsKid(ws.keyVersion) });
    wrapped = existingWrappedKey;
  } else {
    ik = randomBytes(32);
    wrapped = seal(ws.key, ik, { kid: wsKid(ws.keyVersion), context: ctx.itemKey(ws.id, itemId) });
  }
  const data = seal(ik, utf8(JSON.stringify(plain)), { kid: "ik", context: ctx.item(ws.id, itemId) });
  wipe(ik);
  return { wrapped_item_key: wrapped, data, key_version: ws.keyVersion };
}

export function decryptItem(ws: UnlockedWorkspace, rec: ItemRecord): Item {
  const ik = open(ws.key, rec.wrapped_item_key, { context: ctx.itemKey(ws.id, rec.id), kid: wsKid(rec.key_version) });
  try {
    return normalizeItem(JSON.parse(fromUtf8(open(ik, rec.data, { context: ctx.item(ws.id, rec.id), kid: "ik" }))) as Item);
  } finally {
    wipe(ik);
  }
}

// --- unseal transport --------------------------------------------------------

export const SHARE_PREFIX = "xvs1_";

export function parseUnsealShare(text: string): Uint8Array {
  const t = text.trim();
  if (!t.startsWith(SHARE_PREFIX)) throw new Error(`unseal shares start with ${SHARE_PREFIX}`);
  const b = fromB64url(t.slice(SHARE_PREFIX.length));
  if (b.length < 17) throw new Error("unseal share is too short");
  return b;
}

/** Encrypt an unseal share to the server's one-time X-Wing key. */
export function wrapUnsealShare(serverPublicKeyB64: string, keyId: string, shareText: string): string {
  const share = parseUnsealShare(shareText);
  const env = sealTo(fromB64url(serverPublicKeyB64), share, { kid: "unseal", context: ctx.unseal(keyId) });
  wipe(share);
  return env;
}
