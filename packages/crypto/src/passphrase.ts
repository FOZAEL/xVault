// SPDX-License-Identifier: AGPL-3.0-only
import { wordlist } from "@scure/bip39/wordlists/english.js";
import { randomBytes } from "./random.js";

/** Uniform random integer in [0, n) by rejection sampling on 32-bit values. */
export function randomInt(n: number): number {
  if (n <= 0 || n > 2 ** 32) throw new Error("bad range");
  const limit = Math.floor(2 ** 32 / n) * n;
  for (;;) {
    const b = randomBytes(4);
    const v = ((b[0]! << 24) | (b[1]! << 16) | (b[2]! << 8) | b[3]!) >>> 0;
    if (v < limit) return v % n;
  }
}

/** Diceware-style passphrase from the 2048-word BIP-39 list (11 bits per word). */
export function generatePassphrase(words = 6, sep = "-", capitalize = true, number = true): string {
  const w = Array.from({ length: words }, () => {
    const x = wordlist[randomInt(wordlist.length)]!;
    return capitalize ? x[0]!.toUpperCase() + x.slice(1) : x;
  });
  if (number) w[randomInt(w.length)] += String(randomInt(10));
  return w.join(sep);
}

const SETS = {
  lower: "abcdefghijkmnopqrstuvwxyz",
  upper: "ABCDEFGHJKLMNPQRSTUVWXYZ",
  digits: "23456789",
  symbols: "!@#$%^&*-_=+?",
};

export function generatePassword(length = 20, opts: { symbols?: boolean; digits?: boolean; upper?: boolean } = {}): string {
  const { symbols = true, digits = true, upper = true } = opts;
  const sets = [SETS.lower, ...(upper ? [SETS.upper] : []), ...(digits ? [SETS.digits] : []), ...(symbols ? [SETS.symbols] : [])];
  const all = sets.join("");
  const chars = sets.map((s) => s[randomInt(s.length)]!);
  while (chars.length < length) chars.push(all[randomInt(all.length)]!);
  for (let i = chars.length - 1; i > 0; i--) {
    const j = randomInt(i + 1);
    [chars[i], chars[j]] = [chars[j]!, chars[i]!];
  }
  return chars.join("");
}
