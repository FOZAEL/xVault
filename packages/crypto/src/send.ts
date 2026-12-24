// SPDX-License-Identifier: AGPL-3.0-only
// Sends: text or a file shared through a link with someone who has no account.
//
//   link        = <origin>/#/send/<id>/<secret b64url>   (the fragment never reaches a server)
//   secret      = 32 random bytes
//   master      = secret, or with a password: secret || Argon2id(password, salt)
//   content key = HKDF(master, "xvault/v1/send-content")  opens the text or the file's details
//   access key  = HKDF(master, "xvault/v1/send-access")   proves to the server that the caller may open it
//
// Because the password goes into the keys, it protects the content itself: the
// server cannot open a send even if it learned the link.
import { utf8, fromUtf8, toB64url, fromB64url, concatBytes, wipe } from "./encoding.js";
import { open, seal } from "./envelope.js";
import { deriveMasterKey, subkey, type KdfParams } from "./kdf.js";
import { randomBytes } from "./random.js";
import type { UnlockedAccount } from "./account.js";

export const MAX_SEND_TEXT = 100_000;
/** Lighter than the vault's own setting: recipients open sends on phones, and guessing also needs the link's 256-bit secret. */
export const SEND_KDF: KdfParams = { alg: "argon2id", m: 65536, t: 3, p: 4 };

export type SendKind = "text" | "file";

/** What the recipient sees. */
export interface SendContent {
  v: 1;
  name?: string;
  /** The sender's email, only if they chose to show it. */
  from?: string;
  text?: string;
  /** Keep the text covered until the recipient asks to see it. */
  hidden?: boolean;
  file?: { name: string; size: number; mime: string; key: string };
}

/** What only the sender can read: enough to show the list and copy the link again. */
export interface SendOwnerData {
  v: 1;
  name: string;
  secret: string;
  note?: string;
  fileName?: string;
}

export interface SendKeys {
  contentKey: Uint8Array;
  accessKey: string;
}

const dataContext = (id: string) => `send:${id}`;
const ownerContext = (uid: string, id: string) => `send-owner:${uid}:${id}`;

/** A random (v4) UUID: unlike item ids, a send id is seen by others, so it carries no timestamp. */
export function newSendId(): string {
  const b = randomBytes(16);
  b[6] = (b[6]! & 0x0f) | 0x40;
  b[8] = (b[8]! & 0x3f) | 0x80;
  const h = Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
}

export async function deriveSendKeys(secret: Uint8Array, password?: string): Promise<SendKeys> {
  if (secret.length !== 32) throw new Error("send: bad secret");
  let master: Uint8Array = secret.slice();
  if (password) {
    const salt = subkey(secret, "xvault/v1/send-salt");
    const pw = await deriveMasterKey(password, salt, SEND_KDF);
    master = concatBytes(secret, pw);
    wipe(pw);
  }
  try {
    return { contentKey: subkey(master, "xvault/v1/send-content"), accessKey: toB64url(subkey(master, "xvault/v1/send-access")) };
  } finally {
    wipe(master);
  }
}

export interface SealedSend {
  id: string;
  secret: string;
  access_key: string;
  data: string;
  owner_data: string;
}

/** Encrypts a new send. `name` and `note` are kept for the sender; the recipient gets only what is in `content`. */
export async function sealSend(
  account: UnlockedAccount,
  id: string,
  content: SendContent,
  opts: { name: string; note?: string; password?: string },
): Promise<SealedSend> {
  if ((content.text?.length ?? 0) > MAX_SEND_TEXT) throw new Error(`Text is limited to ${MAX_SEND_TEXT.toLocaleString("en")} characters.`);
  const secret = randomBytes(32);
  const keys = await deriveSendKeys(secret, opts.password);
  const owner: SendOwnerData = { v: 1, name: opts.name, secret: toB64url(secret), note: opts.note || undefined, fileName: content.file?.name };
  try {
    return {
      id,
      secret: owner.secret,
      access_key: keys.accessKey,
      data: seal(keys.contentKey, utf8(JSON.stringify(content)), { kid: "send", context: dataContext(id) }),
      owner_data: seal(account.accountKey, utf8(JSON.stringify(owner)), { kid: "ak", context: ownerContext(account.userId, id) }),
    };
  } finally {
    wipe(secret, keys.contentKey);
  }
}

export function openSend(contentKey: Uint8Array, id: string, data: string): SendContent {
  return JSON.parse(fromUtf8(open(contentKey, data, { kid: "send", context: dataContext(id) }))) as SendContent;
}

export function openSendOwnerData(account: UnlockedAccount, id: string, ownerData: string): SendOwnerData {
  return JSON.parse(fromUtf8(open(account.accountKey, ownerData, { kid: "ak", context: ownerContext(account.userId, id) }))) as SendOwnerData;
}

export function sendLink(origin: string, id: string, secret: string): string {
  return `${origin}/#/send/${id}/${secret}`;
}

/** Reads the part of a send link after "#"; null when it is not a complete send link. */
export function parseSendHash(hash: string): { id: string; secret: Uint8Array } | null {
  const m = /^#\/send\/([0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})\/([A-Za-z0-9_-]{43})$/.exec(hash);
  if (!m) return null;
  return { id: m[1]!, secret: fromB64url(m[2]!) };
}
