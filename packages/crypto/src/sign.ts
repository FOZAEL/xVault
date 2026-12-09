// SPDX-License-Identifier: AGPL-3.0-only
// Hybrid signatures: ML-DSA-65 + Ed25519. Both must verify.
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { ed25519 } from "@noble/curves/ed25519.js";
import { concatBytes } from "./encoding.js";
import { randomBytes } from "./random.js";

export interface SigningKeyPair {
  publicKey: Uint8Array; // ml-dsa-65 public key (1952) || ed25519 public key (32)
  secretKey: Uint8Array; // ml-dsa seed (32) || ed25519 seed (32)
}

const MLDSA_PK = 1952;

export function signingKeygen(seed: Uint8Array = randomBytes(64)): SigningKeyPair {
  if (seed.length !== 64) throw new Error("signing seed must be 64 bytes");
  const pq = ml_dsa65.keygen(seed.slice(0, 32));
  const edPub = ed25519.getPublicKey(seed.slice(32));
  return { publicKey: concatBytes(pq.publicKey, edPub), secretKey: seed.slice() };
}

export function hybridSign(secretKey: Uint8Array, msg: Uint8Array): Uint8Array {
  const pq = ml_dsa65.keygen(secretKey.slice(0, 32));
  const s1 = ml_dsa65.sign(msg, pq.secretKey);
  const s2 = ed25519.sign(msg, secretKey.slice(32));
  return concatBytes(s1, s2);
}

export function hybridVerify(publicKey: Uint8Array, msg: Uint8Array, sig: Uint8Array): boolean {
  if (publicKey.length !== MLDSA_PK + 32 || sig.length < 64) return false;
  const pqSig = sig.slice(0, sig.length - 64);
  const edSig = sig.slice(sig.length - 64);
  try {
    return (
      ml_dsa65.verify(pqSig, msg, publicKey.slice(0, MLDSA_PK)) &&
      ed25519.verify(edSig, msg, publicKey.slice(MLDSA_PK))
    );
  } catch {
    return false;
  }
}
