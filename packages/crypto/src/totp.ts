// SPDX-License-Identifier: AGPL-3.0-only
// RFC 6238 TOTP and otpauth:// parsing.
import { hmac } from "@noble/hashes/hmac.js";
import { sha1 } from "@noble/hashes/legacy.js";
import { sha256, sha512 } from "@noble/hashes/sha2.js";

export interface TotpParams {
  secret: Uint8Array;
  algorithm: "SHA1" | "SHA256" | "SHA512";
  digits: number;
  period: number;
  issuer?: string;
  account?: string;
}

const B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

export function base32Decode(s: string): Uint8Array {
  const clean = s.toUpperCase().replace(/[\s=-]/g, "");
  let bits = 0;
  let value = 0;
  const out: number[] = [];
  for (const ch of clean) {
    const i = B32.indexOf(ch);
    if (i < 0) throw new Error("authenticator key is not valid base32");
    value = (value << 5) | i;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  if (out.length === 0) throw new Error("authenticator key is empty");
  return Uint8Array.from(out);
}

export function parseTotp(input: string): TotpParams {
  const s = input.trim();
  if (s.toLowerCase().startsWith("otpauth://")) {
    const u = new URL(s);
    if (u.host.toLowerCase() !== "totp") throw new Error("only TOTP (time-based) codes are supported");
    const q = u.searchParams;
    const label = decodeURIComponent(u.pathname.replace(/^\//, ""));
    const [iss, acct] = label.includes(":") ? label.split(":", 2) : [undefined, label];
    const alg = (q.get("algorithm") ?? "SHA1").toUpperCase();
    if (alg !== "SHA1" && alg !== "SHA256" && alg !== "SHA512") throw new Error("unsupported TOTP algorithm");
    const digits = Number(q.get("digits") ?? 6);
    const period = Number(q.get("period") ?? 30);
    if (![6, 7, 8].includes(digits) || !(period >= 1 && period <= 300)) throw new Error("unsupported TOTP parameters");
    return {
      secret: base32Decode(q.get("secret") ?? ""),
      algorithm: alg,
      digits,
      period,
      issuer: q.get("issuer") ?? iss?.trim(),
      account: acct?.trim(),
    };
  }
  return { secret: base32Decode(s), algorithm: "SHA1", digits: 6, period: 30 };
}

export function hotp(p: Pick<TotpParams, "secret" | "algorithm" | "digits">, counter: number): string {
  const msg = new Uint8Array(8);
  let c = BigInt(counter);
  for (let i = 7; i >= 0; i--) {
    msg[i] = Number(c & 0xffn);
    c >>= 8n;
  }
  const h = p.algorithm === "SHA256" ? sha256 : p.algorithm === "SHA512" ? sha512 : sha1;
  const mac = hmac(h, p.secret, msg);
  const off = mac[mac.length - 1]! & 0x0f;
  const bin = ((mac[off]! & 0x7f) << 24) | (mac[off + 1]! << 16) | (mac[off + 2]! << 8) | mac[off + 3]!;
  return String(bin % 10 ** p.digits).padStart(p.digits, "0");
}

export function totpNow(p: TotpParams, nowMs = Date.now()): { code: string; remaining: number } {
  const step = Math.floor(nowMs / 1000 / p.period);
  return { code: hotp(p, step), remaining: p.period - (Math.floor(nowMs / 1000) % p.period) };
}
