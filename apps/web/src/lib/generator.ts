// SPDX-License-Identifier: AGPL-3.0-only
import { randomBytes } from "@xvault/crypto";

const SETS = {
  lower: "abcdefghijkmnopqrstuvwxyz",
  upper: "ABCDEFGHJKLMNPQRSTUVWXYZ",
  digits: "23456789",
  symbols: "!@#$%^&*-_=+?",
};

/** Unbiased random index below n using rejection sampling. */
function randIndex(n: number): number {
  const limit = 256 - (256 % n);
  for (;;) {
    const [b] = randomBytes(1);
    if (b! < limit) return b! % n;
  }
}

export function generatePassword(length = 20, symbols = true): string {
  const sets = [SETS.lower, SETS.upper, SETS.digits, ...(symbols ? [SETS.symbols] : [])];
  const all = sets.join("");
  const chars = sets.map((s) => s[randIndex(s.length)]!);
  while (chars.length < length) chars.push(all[randIndex(all.length)]!);
  for (let i = chars.length - 1; i > 0; i--) {
    const j = randIndex(i + 1);
    [chars[i], chars[j]] = [chars[j]!, chars[i]!];
  }
  return chars.join("");
}

/** Rough strength estimate in bits for the master password meter. */
export function estimateBits(pw: string): number {
  let pool = 0;
  if (/[a-z]/.test(pw)) pool += 26;
  if (/[A-Z]/.test(pw)) pool += 26;
  if (/[0-9]/.test(pw)) pool += 10;
  if (/[^A-Za-z0-9]/.test(pw)) pool += 33;
  const unique = new Set(pw).size;
  return Math.round(Math.log2(Math.max(pool, 1)) * Math.min(pw.length, unique * 2));
}
