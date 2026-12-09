// SPDX-License-Identifier: AGPL-3.0-only
//
// Attachment encryption: STREAM construction over XChaCha20-Poly1305 with
// 64 KiB chunks, so files are processed in pieces and truncation or
// reordering is detected.
//
//   header = "xva1" || 16-byte random prefix
//   chunk i nonce = prefix || uint56be(i) || last-flag(1 byte: 1 for the final chunk)
//   AAD = "xvault/v1|attachment|" + attachment id
import { xchacha20poly1305 } from "@noble/ciphers/chacha.js";
import { concatBytes, utf8 } from "./encoding.js";
import { randomBytes } from "./random.js";

export const CHUNK = 64 * 1024;
export const MAX_ATTACHMENT = 100 * 1024 * 1024;
const MAGIC = utf8("xva1");
const HEADER = 4 + 16;
const TAG = 16;

function nonce(prefix: Uint8Array, i: number, last: boolean): Uint8Array {
  const n = new Uint8Array(24);
  n.set(prefix, 0);
  let c = BigInt(i);
  for (let k = 22; k >= 16; k--) {
    n[k] = Number(c & 0xffn);
    c >>= 8n;
  }
  n[23] = last ? 1 : 0;
  return n;
}

const aadFor = (id: string) => utf8(`xvault/v1|attachment|${id}`);

export function encryptedSize(plainSize: number): number {
  const chunks = Math.max(1, Math.ceil(plainSize / CHUNK));
  return HEADER + plainSize + chunks * TAG;
}

export function encryptAttachment(key: Uint8Array, id: string, data: Uint8Array, prefix: Uint8Array = randomBytes(16)): Uint8Array {
  if (data.length > MAX_ATTACHMENT) throw new Error("attachments are limited to 100 MB");
  const aad = aadFor(id);
  const n = Math.max(1, Math.ceil(data.length / CHUNK));
  const parts: Uint8Array[] = [MAGIC, prefix];
  for (let i = 0; i < n; i++) {
    const chunk = data.subarray(i * CHUNK, Math.min(data.length, (i + 1) * CHUNK));
    parts.push(xchacha20poly1305(key, nonce(prefix, i, i === n - 1), aad).encrypt(chunk));
  }
  return concatBytes(...parts);
}

export function decryptAttachment(key: Uint8Array, id: string, blob: Uint8Array): Uint8Array {
  if (blob.length < HEADER + TAG) throw new Error("attachment is truncated");
  for (let i = 0; i < 4; i++) if (blob[i] !== MAGIC[i]) throw new Error("not an xVault attachment");
  const prefix = blob.subarray(4, HEADER);
  const aad = aadFor(id);
  const body = blob.subarray(HEADER);
  const n = Math.ceil(body.length / (CHUNK + TAG));
  const out: Uint8Array[] = [];
  for (let i = 0; i < n; i++) {
    const c = body.subarray(i * (CHUNK + TAG), Math.min(body.length, (i + 1) * (CHUNK + TAG)));
    out.push(xchacha20poly1305(key, nonce(prefix, i, i === n - 1), aad).decrypt(c));
  }
  return concatBytes(...out);
}
