// SPDX-License-Identifier: AGPL-3.0-only
//
// Versioned ciphertext envelopes. See docs/FORMAT.md.
//
//   v1.xc20p.<kid>.<nonce b64url>.<ciphertext+tag b64url>
//   v1.xwing.<kid>.<kem ciphertext b64url>.<ciphertext+tag b64url>
//
// The associated data always binds the header and a caller-supplied context
// string, so an envelope cannot be moved to another field, item or user:
//
//   AAD = "xvault/v1|" + alg + "|" + kid + "|" + context
import { xchacha20poly1305 } from "@noble/ciphers/chacha.js";
import { hkdf } from "@noble/hashes/hkdf.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { ml_kem768_x25519 } from "@noble/post-quantum/hybrid.js";
import { concatBytes, fromB64url, toB64url, utf8, wipe } from "./encoding.js";
import { randomBytes } from "./random.js";

export const ALG_XC20P = "xc20p";
export const ALG_XWING = "xwing";
const KID_RE = /^[A-Za-z0-9_-]{1,64}$/;

export interface EnvelopeHeader {
  version: "v1";
  alg: string;
  kid: string;
}

export function aad(alg: string, kid: string, context: string): Uint8Array {
  return utf8(`xvault/v1|${alg}|${kid}|${context}`);
}

export function parseEnvelope(env: string): EnvelopeHeader & { p4: Uint8Array; p5: Uint8Array } {
  const parts = env.split(".");
  if (parts.length !== 5 || parts[0] !== "v1") throw new Error("envelope: bad format");
  const [, alg, kid, p4, p5] = parts as [string, string, string, string, string];
  if (!KID_RE.test(kid)) throw new Error("envelope: bad key id");
  return { version: "v1", alg, kid, p4: fromB64url(p4), p5: fromB64url(p5) };
}

function checkKid(kid: string) {
  if (!KID_RE.test(kid)) throw new Error("envelope: key id must match [A-Za-z0-9_-]{1,64}");
}

/** Symmetric encryption with XChaCha20-Poly1305 and a random 192-bit nonce. */
export function seal(
  key: Uint8Array,
  plaintext: Uint8Array,
  opts: { kid: string; context: string; nonce?: Uint8Array },
): string {
  if (key.length !== 32) throw new Error("seal: key must be 32 bytes");
  checkKid(opts.kid);
  const nonce = opts.nonce ?? randomBytes(24);
  if (nonce.length !== 24) throw new Error("seal: nonce must be 24 bytes");
  const ct = xchacha20poly1305(key, nonce, aad(ALG_XC20P, opts.kid, opts.context)).encrypt(plaintext);
  return `v1.${ALG_XC20P}.${opts.kid}.${toB64url(nonce)}.${toB64url(ct)}`;
}

export function open(key: Uint8Array, env: string, opts: { context: string; kid?: string }): Uint8Array {
  const e = parseEnvelope(env);
  if (e.alg !== ALG_XC20P) throw new Error(`open: unexpected algorithm ${e.alg}`);
  if (opts.kid !== undefined && e.kid !== opts.kid) throw new Error("open: unexpected key id");
  if (e.p4.length !== 24) throw new Error("open: bad nonce");
  return xchacha20poly1305(key, e.p4, aad(e.alg, e.kid, opts.context)).decrypt(e.p5);
}

// --- X-Wing (ML-KEM-768 + X25519) public-key wrapping -----------------------

export interface XWingKeyPair {
  publicKey: Uint8Array; // 1216 bytes
  secretKey: Uint8Array; // 32-byte seed
}

export function xwingKeygen(seed?: Uint8Array): XWingKeyPair {
  return ml_kem768_x25519.keygen(seed);
}

/**
 * The X-Wing shared secret is fresh for every encapsulation, so it is expanded
 * with HKDF into a one-time key and used with an all-zero nonce.
 */
function xwingDataKey(sharedSecret: Uint8Array, kid: string, context: string): Uint8Array {
  return hkdf(sha256, sharedSecret, new Uint8Array(0), aad(ALG_XWING, kid, context), 32);
}

export function sealTo(
  publicKey: Uint8Array,
  plaintext: Uint8Array,
  opts: { kid: string; context: string; eseed?: Uint8Array },
): string {
  checkKid(opts.kid);
  const { cipherText, sharedSecret } = ml_kem768_x25519.encapsulate(publicKey, opts.eseed);
  const k = xwingDataKey(sharedSecret, opts.kid, opts.context);
  const ct = xchacha20poly1305(k, new Uint8Array(24), aad(ALG_XWING, opts.kid, opts.context)).encrypt(plaintext);
  wipe(k, sharedSecret);
  return `v1.${ALG_XWING}.${opts.kid}.${toB64url(cipherText)}.${toB64url(ct)}`;
}

export function openWith(secretKey: Uint8Array, env: string, opts: { context: string; kid?: string }): Uint8Array {
  const e = parseEnvelope(env);
  if (e.alg !== ALG_XWING) throw new Error(`openWith: unexpected algorithm ${e.alg}`);
  if (opts.kid !== undefined && e.kid !== opts.kid) throw new Error("openWith: unexpected key id");
  const ss = ml_kem768_x25519.decapsulate(e.p4, secretKey);
  const k = xwingDataKey(ss, e.kid, opts.context);
  try {
    return xchacha20poly1305(k, new Uint8Array(24), aad(e.alg, e.kid, opts.context)).decrypt(e.p5);
  } finally {
    wipe(k, ss);
  }
}

export { concatBytes };
