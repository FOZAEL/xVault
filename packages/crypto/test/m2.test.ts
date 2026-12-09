// SPDX-License-Identifier: AGPL-3.0-only
import { describe, expect, it } from "vitest";
import {
  hotp, totpNow, parseTotp, base32Decode, encryptAttachment, decryptAttachment, CHUNK, encryptedSize,
  normalizeItem, expiryState, itemExpiry, searchText, toDotenv, generatePassphrase, generatePassword,
  TEMPLATES, randomBytes, utf8,
} from "../src/index.js";

describe("totp (RFC 6238 appendix B)", () => {
  const ascii = (s: string) => utf8(s);
  const cases: [string, Uint8Array, number, string][] = [
    ["SHA1", ascii("12345678901234567890"), 59, "94287082"],
    ["SHA1", ascii("12345678901234567890"), 1111111109, "07081804"],
    ["SHA256", ascii("12345678901234567890123456789012"), 1234567890, "91819424"],
    ["SHA512", ascii("1234567890123456789012345678901234567890123456789012345678901234"), 20000000000, "47863826"],
  ];
  for (const [alg, secret, t, want] of cases) {
    it(`${alg} t=${t}`, () => {
      expect(hotp({ secret, algorithm: alg as "SHA1", digits: 8 }, Math.floor(t / 30))).toBe(want);
    });
  }
  it("parses otpauth URIs and base32", () => {
    const p = parseTotp("otpauth://totp/GitHub:ahmad?secret=JBSWY3DPEHPK3PXP&issuer=GitHub&digits=6");
    expect(p.issuer).toBe("GitHub");
    expect(p.account).toBe("ahmad");
    expect(p.secret).toEqual(base32Decode("jbsw y3dp ehpk 3pxp"));
    const { code, remaining } = totpNow(p);
    expect(code).toMatch(/^\d{6}$/);
    expect(remaining).toBeGreaterThan(0);
    expect(() => parseTotp("not base32!")).toThrow();
    expect(() => parseTotp("otpauth://hotp/x?secret=JBSWY3DP")).toThrow();
  });
});

describe("attachments", () => {
  const key = randomBytes(32);
  for (const size of [0, 1, CHUNK - 1, CHUNK, CHUNK + 1, 3 * CHUNK + 17]) {
    it(`round trips ${size} bytes`, () => {
      const data = randomBytes(size);
      const enc = encryptAttachment(key, "a1", data);
      expect(enc.length).toBe(encryptedSize(size));
      expect(decryptAttachment(key, "a1", enc)).toEqual(data);
    });
  }
  it("detects truncation, reordering, wrong id", () => {
    const data = randomBytes(3 * CHUNK);
    const enc = encryptAttachment(key, "a1", data);
    expect(() => decryptAttachment(key, "a2", enc)).toThrow();
    // drop the last chunk: the new last chunk is not flagged final
    expect(() => decryptAttachment(key, "a1", enc.subarray(0, enc.length - (CHUNK + 16)))).toThrow();
    const swapped = enc.slice();
    const a = 20, b = 20 + CHUNK + 16;
    swapped.set(enc.subarray(b, b + CHUNK + 16), a);
    swapped.set(enc.subarray(a, a + CHUNK + 16), b);
    expect(() => decryptAttachment(key, "a1", swapped)).toThrow();
  });
});

describe("items", () => {
  it("normalizes the M1 login shape", () => {
    const n = normalizeItem({ type: "login", name: "x", login: { username: "u", password: "p", urls: ["https://a"], totp: "JBSWY3DP" } });
    expect(n.fields).toEqual({ username: "u", password: "p", totp: "JBSWY3DP" });
    expect(n.urls).toEqual(["https://a"]);
    expect(n.login).toBeUndefined();
  });
  it("computes expiry reminders", () => {
    const now = Date.UTC(2026, 11, 9);
    expect(expiryState({ type: "api_key", name: "k", fields: { expires: "2026-12-09" } }, now)).toBe("1d");
    expect(expiryState({ type: "api_key", name: "k", fields: { expires: "2026-12-15" } }, now)).toBe("7d");
    expect(expiryState({ type: "api_key", name: "k", fields: { expires: "2027-01-05" } }, now)).toBe("30d");
    expect(expiryState({ type: "api_key", name: "k", fields: { expires: "2027-06-01" } }, now)).toBe(null);
    expect(expiryState({ type: "certificate", name: "c", fields: { expires: "2026-01-01" } }, now)).toBe("expired");
    const ce = itemExpiry({ type: "card", name: "c", fields: { expiry: "02/28" } })!;
    expect([ce.getFullYear(), ce.getMonth(), ce.getDate()]).toEqual([2028, 1, 29]);
  });
  it("search skips secrets; dotenv export", () => {
    const p = { type: "login", name: "GitHub", fields: { username: "me", password: "s3cret" }, custom: [{ name: "api token", value: "a b", kind: "hidden" as const }] };
    expect(searchText(p)).toContain("github");
    expect(searchText(p)).not.toContain("s3cret");
    expect(toDotenv(p)).toBe('API_TOKEN="a b"\n');
  });
  it("templates have unique types and field keys", () => {
    expect(new Set(TEMPLATES.map((t) => t.type)).size).toBe(TEMPLATES.length);
    for (const t of TEMPLATES) expect(new Set(t.fields.map((f) => f.key)).size).toBe(t.fields.length);
  });
  it("generators", () => {
    expect(generatePassphrase(6).split("-")).toHaveLength(6);
    const pw = generatePassword(24);
    expect(pw).toHaveLength(24);
    expect(pw).toMatch(/[a-z]/);
    expect(pw).toMatch(/[A-Z]/);
    expect(pw).toMatch(/[0-9]/);
  });
});
