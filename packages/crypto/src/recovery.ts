// SPDX-License-Identifier: AGPL-3.0-only
import { entropyToMnemonic, mnemonicToEntropy, validateMnemonic } from "@scure/bip39";
import { wordlist } from "@scure/bip39/wordlists/english.js";
import { LABEL_RECOVERY_AUTH, LABEL_RECOVERY_WRAP, subkey } from "./kdf.js";
import { randomBytes } from "./random.js";

/** A 256-bit Recovery Key, shown to the user once as 24 BIP-39 words. */
export function generateRecoveryKey(): Uint8Array {
  return randomBytes(32);
}

export function recoveryKeyToWords(rk: Uint8Array): string[] {
  if (rk.length !== 32) throw new Error("recovery key must be 32 bytes");
  return entropyToMnemonic(rk, wordlist).split(" ");
}

export function normalizeWords(input: string): string {
  return input.trim().toLowerCase().split(/\s+/).join(" ");
}

export function wordsToRecoveryKey(input: string): Uint8Array {
  const m = normalizeWords(input);
  if (!validateMnemonic(m, wordlist)) throw new Error("recovery words are not valid");
  const rk = mnemonicToEntropy(m, wordlist);
  if (rk.length !== 32) throw new Error("recovery key must be 24 words");
  return rk;
}

export function splitRecoveryKey(rk: Uint8Array): { authKey: Uint8Array; wrapKey: Uint8Array } {
  return { authKey: subkey(rk, LABEL_RECOVERY_AUTH), wrapKey: subkey(rk, LABEL_RECOVERY_WRAP) };
}
