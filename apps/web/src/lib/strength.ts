// SPDX-License-Identifier: AGPL-3.0-only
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
