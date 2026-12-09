// SPDX-License-Identifier: AGPL-3.0-only
import { argon2id } from "hash-wasm";
import { hkdf } from "@noble/hashes/hkdf.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { utf8 } from "./encoding.js";

export interface KdfParams {
  alg: "argon2id";
  /** memory in KiB */
  m: number;
  /** passes */
  t: number;
  /** lanes */
  p: number;
}

/** Defaults from the crypto design: 256 MiB, 3 passes, 4 lanes. */
export const DEFAULT_KDF: KdfParams = { alg: "argon2id", m: 262144, t: 3, p: 4 };
/** Floor accepted by the server; anything weaker is refused at sign-up. */
export const MIN_KDF: KdfParams = { alg: "argon2id", m: 65536, t: 2, p: 1 };

export function normalizePassword(pw: string): Uint8Array {
  return utf8(pw.normalize("NFKC"));
}

export type Argon2Impl = (password: Uint8Array, salt: Uint8Array, p: KdfParams) => Promise<Uint8Array>;

let impl: Argon2Impl | null = null;

/** Lets a browser app run Argon2id in a Web Worker so the page stays responsive. */
export function setArgon2Implementation(fn: Argon2Impl | null): void {
  impl = fn;
}

export function argon2Local(password: Uint8Array, salt: Uint8Array, p: KdfParams): Promise<Uint8Array> {
  return argon2id({
    password,
    salt,
    parallelism: p.p,
    iterations: p.t,
    memorySize: p.m,
    hashLength: 32,
    outputType: "binary",
  });
}

export async function deriveMasterKey(password: string, salt: Uint8Array, p: KdfParams): Promise<Uint8Array> {
  if (p.alg !== "argon2id") throw new Error("unsupported kdf");
  if (salt.length < 16) throw new Error("salt too short");
  if (impl) return impl(normalizePassword(password), salt, p);
  return argon2id({
    password: normalizePassword(password),
    salt,
    parallelism: p.p,
    iterations: p.t,
    memorySize: p.m,
    hashLength: 32,
    outputType: "binary",
  });
}

export const LABEL_AUTH = "xvault/v1/auth";
export const LABEL_WRAP = "xvault/v1/wrap";
export const LABEL_RECOVERY_AUTH = "xvault/v1/recovery-auth";
export const LABEL_RECOVERY_WRAP = "xvault/v1/recovery-wrap";

export function subkey(ikm: Uint8Array, label: string): Uint8Array {
  return hkdf(sha256, ikm, new Uint8Array(0), utf8(label), 32);
}

export function splitMasterKey(mk: Uint8Array): { authKey: Uint8Array; wrapKey: Uint8Array } {
  return { authKey: subkey(mk, LABEL_AUTH), wrapKey: subkey(mk, LABEL_WRAP) };
}
