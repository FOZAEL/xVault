// SPDX-License-Identifier: AGPL-3.0-only
// Vault health: weak, reused, old and breached passwords, weak SSH keys and
// expiring items. Everything runs on the device; only the breach check talks
// to the network, and it sends 5 hex characters of a SHA-1 hash (k-anonymity).
import { sha1 } from "@noble/hashes/legacy.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { toHex, utf8 } from "./encoding.js";
import { expiryState, type Item } from "./templates.js";

export type HealthKind = "breached" | "weak" | "reused" | "old" | "ssh" | "expiring";
export type HealthLevel = "danger" | "warn";

export interface HealthIssue {
  itemId: string;
  kind: HealthKind;
  level: HealthLevel;
  /** Why it was raised, in one sentence. */
  reason: string;
  /** Stored in item.health_ignore to dismiss this warning; changes when the secret changes. */
  key: string;
}

export interface HealthInput {
  id: string;
  item: Item;
  /** When the item was created (ISO), used when it has no password history. */
  createdAt: string;
}

const DAY = 86_400_000;
export const OLD_PASSWORD_DAYS = 365;

/** Short, stable fingerprint of a secret, so a dismissal stops applying once the secret changes. */
export function secretTag(value: string): string {
  return toHex(sha256(utf8("xvault/health|" + value))).slice(0, 12);
}

const COMMON = new Set([
  "password", "passw0rd", "123456", "12345678", "123456789", "1234567890", "qwerty", "qwerty123", "111111", "abc123",
  "letmein", "welcome", "admin", "iloveyou", "monkey", "dragon", "football", "baseball", "master", "sunshine",
  "princess", "login", "starwars", "whatever", "trustno1", "000000", "654321", "superman", "1q2w3e4r", "zaq12wsx",
  "changeme", "secret", "test", "test123", "root", "toor", "pass", "pass123", "default", "guest",
]);

/** Why a password is weak, or null. Rough on purpose: length and variety, plus common words and patterns. */
export function weakPasswordReason(pw: string): string | null {
  if (!pw) return null;
  const lower = pw.toLowerCase();
  if (COMMON.has(lower) || COMMON.has(lower.replace(/[^a-z0-9]/g, "")) || COMMON.has(lower.replace(/\d+$/, "")))
    return "It is one of the most common passwords.";
  if (pw.length < 8) return `Only ${pw.length} characters long.`;
  if (/^(.)\1+$/.test(pw)) return "The same character repeated.";
  if (/^\d+$/.test(pw) && pw.length < 16) return "Digits only.";
  if (/^(0123456789|1234567890|abcdefgh|qwertyui|asdfghjk)/i.test(pw)) return "Starts with a keyboard or number sequence.";
  let pool = 0;
  if (/[a-z]/.test(pw)) pool += 26;
  if (/[A-Z]/.test(pw)) pool += 26;
  if (/\d/.test(pw)) pool += 10;
  if (/[^A-Za-z0-9]/.test(pw)) pool += 33;
  const unique = new Set(pw).size;
  const bits = Math.log2(Math.max(pool, 2)) * Math.min(pw.length, unique * 2);
  if (bits < 50) return `Easy to guess (about ${Math.round(bits)} bits).`;
  return null;
}

// --- SSH keys -------------------------------------------------------------------

class Reader {
  private o = 0;
  constructor(private b: Uint8Array) {}
  u32() {
    if (this.o + 4 > this.b.length) throw new Error("short");
    const v = ((this.b[this.o]! << 24) | (this.b[this.o + 1]! << 16) | (this.b[this.o + 2]! << 8) | this.b[this.o + 3]!) >>> 0;
    this.o += 4;
    return v;
  }
  bytes() {
    const n = this.u32();
    if (this.o + n > this.b.length) throw new Error("short");
    const v = this.b.subarray(this.o, this.o + n);
    this.o += n;
    return v;
  }
  str() {
    return new TextDecoder().decode(this.bytes());
  }
  raw(n: number) {
    if (this.o + n > this.b.length) throw new Error("short");
    const v = this.b.subarray(this.o, this.o + n);
    this.o += n;
    return v;
  }
}

function b64(s: string): Uint8Array {
  const bin = atob(s.replace(/\s+/g, ""));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

/** Bit length of a big-endian unsigned integer (an SSH mpint or DER INTEGER body). */
function bitLength(n: Uint8Array): number {
  let i = 0;
  while (i < n.length && n[i] === 0) i++;
  if (i === n.length) return 0;
  return (n.length - i - 1) * 8 + (32 - Math.clz32(n[i]!));
}

export interface SshKeyInfo {
  /** ssh-ed25519, ssh-rsa, ssh-dss, ecdsa-sha2-nistp256, ... */
  type?: string;
  bits?: number;
  /** true/false when the private key format says; undefined when it can't tell. */
  encrypted?: boolean;
}

/** Reads an SSH public key blob: its type and, for RSA, the modulus size. */
function readPublicBlob(blob: Uint8Array): SshKeyInfo {
  const r = new Reader(blob);
  const type = r.str();
  if (type === "ssh-rsa") {
    r.bytes(); // e
    return { type, bits: bitLength(r.bytes()) };
  }
  if (type === "ssh-dss") return { type };
  return { type };
}

/** Minimal DER walk for a PKCS#1 RSAPrivateKey: SEQUENCE { version, modulus, ... }. */
function pkcs1ModulusBits(der: Uint8Array): number | undefined {
  let o = 0;
  const len = () => {
    let l = der[o++]!;
    if (l & 0x80) {
      const n = l & 0x7f;
      l = 0;
      for (let i = 0; i < n; i++) l = (l << 8) | der[o++]!;
    }
    return l;
  };
  if (der[o++] !== 0x30) return undefined;
  len();
  if (der[o++] !== 0x02) return undefined;
  const vl = len();
  o += vl; // version (len() moves o, so read it first)
  if (der[o++] !== 0x02) return undefined;
  const l = len();
  return bitLength(der.subarray(o, o + l));
}

/** What can be learned about an SSH key from its private and/or public text. */
export function inspectSshKey(privateKey = "", publicKey = ""): SshKeyInfo {
  const info: SshKeyInfo = {};
  try {
    const pub = publicKey.trim().split(/\s+/);
    if (pub.length >= 2 && /^(ssh-|ecdsa-|sk-)/.test(pub[0]!)) Object.assign(info, readPublicBlob(b64(pub[1]!)));
  } catch {
    /* unreadable public key */
  }
  const pem = privateKey.trim();
  const body = (label: string) => {
    const m = pem.match(new RegExp(`-----BEGIN ${label}-----([\\s\\S]*?)-----END ${label}-----`));
    return m?.[1];
  };
  try {
    const openssh = body("OPENSSH PRIVATE KEY");
    if (openssh !== undefined) {
      const raw = b64(openssh);
      const magic = "openssh-key-v1\0";
      if (new TextDecoder().decode(raw.subarray(0, magic.length)) === magic) {
        const r = new Reader(raw.subarray(magic.length));
        const cipher = r.str();
        r.str(); // kdf name
        r.bytes(); // kdf options
        const n = r.u32();
        if (n >= 1) Object.assign(info, readPublicBlob(r.bytes()));
        info.encrypted = cipher !== "none";
      }
      return info;
    }
    const rsa = body("RSA PRIVATE KEY");
    if (rsa !== undefined) {
      info.type ??= "ssh-rsa";
      const encrypted = /Proc-Type:\s*4,ENCRYPTED/i.test(rsa);
      info.encrypted = encrypted;
      if (!encrypted) info.bits ??= pkcs1ModulusBits(b64(rsa.replace(/^[A-Za-z-]+:.*$/gm, "")));
      return info;
    }
    const dsa = body("DSA PRIVATE KEY");
    if (dsa !== undefined) {
      info.type = "ssh-dss";
      info.encrypted = /Proc-Type:\s*4,ENCRYPTED/i.test(dsa);
      return info;
    }
    if (body("EC PRIVATE KEY") !== undefined) {
      info.type ??= "ecdsa";
      info.encrypted = /Proc-Type:\s*4,ENCRYPTED/i.test(pem);
      return info;
    }
    if (body("ENCRYPTED PRIVATE KEY") !== undefined) info.encrypted = true;
    else if (body("PRIVATE KEY") !== undefined) info.encrypted = false;
  } catch {
    /* unreadable private key */
  }
  return info;
}

/** Problems with an SSH key item. */
export function sshKeyIssues(p: Item): { level: HealthLevel; reason: string }[] {
  const f = p.fields ?? {};
  const info = inspectSshKey(f.private_key, f.public_key);
  const out: { level: HealthLevel; reason: string }[] = [];
  const type = info.type ?? "";
  if (type === "ssh-dss") out.push({ level: "danger", reason: "DSA keys are broken and refused by current OpenSSH. Replace it with an Ed25519 key." });
  const rsaBits = info.bits ?? (f.key_type === "rsa-2048" ? 2048 : undefined);
  if ((type === "ssh-rsa" || f.key_type?.startsWith("rsa")) && rsaBits) {
    if (rsaBits < 2048) out.push({ level: "danger", reason: `RSA ${rsaBits}-bit keys can be broken. Replace it with an Ed25519 key.` });
    else if (rsaBits < 3072) out.push({ level: "warn", reason: `RSA ${rsaBits}-bit is below today's 3072-bit advice. Consider Ed25519.` });
  }
  if (info.encrypted === false && !f.passphrase) out.push({ level: "warn", reason: "The private key has no passphrase, so a copy of it works for anyone." });
  return out;
}

// --- whole vault ----------------------------------------------------------------

function lastPasswordChange(x: HealthInput): number {
  const hist = x.item.password_history ?? [];
  const latest = hist.reduce((t, h) => Math.max(t, Date.parse(h.changed) || 0), 0);
  return latest || Date.parse(x.createdAt) || 0;
}

/** Every issue in the given items, before dismissals are applied (use visibleIssues for that). */
export function auditVault(items: HealthInput[], now = Date.now()): HealthIssue[] {
  const out: HealthIssue[] = [];
  const byPassword = new Map<string, HealthInput[]>();
  for (const x of items) {
    const p = x.item;
    const pw = p.fields?.password;
    if (pw) {
      const list = byPassword.get(pw) ?? [];
      list.push(x);
      byPassword.set(pw, list);
      const weak = weakPasswordReason(pw);
      if (weak) out.push({ itemId: x.id, kind: "weak", level: "warn", reason: weak, key: `weak:${secretTag(pw)}` });
      if (p.type === "login") {
        const days = Math.floor((now - lastPasswordChange(x)) / DAY);
        if (days >= OLD_PASSWORD_DAYS)
          out.push({ itemId: x.id, kind: "old", level: "warn", reason: `Not changed for ${Math.floor(days / 30)} months.`, key: `old:${secretTag(pw)}` });
      }
    }
    if (p.type === "ssh_key")
      for (const i of sshKeyIssues(p)) out.push({ itemId: x.id, kind: "ssh", ...i, key: `ssh:${secretTag((p.fields?.private_key ?? "") + (p.fields?.public_key ?? "") + i.reason)}` });
    const exp = expiryState(p, now);
    if (exp)
      out.push({
        itemId: x.id, kind: "expiring", level: exp === "expired" ? "danger" : "warn",
        reason: exp === "expired" ? "Expired." : exp === "1d" ? "Expires within a day." : exp === "7d" ? "Expires within a week." : "Expires within 30 days.",
        key: `expiring:${exp}`,
      });
  }
  for (const [pw, list] of byPassword) {
    if (list.length < 2) continue;
    for (const x of list) {
      const others = list.filter((o) => o !== x).map((o) => o.item.name || "Untitled");
      out.push({
        itemId: x.id, kind: "reused", level: "danger",
        reason: `The same password is used by ${others.length === 1 ? `"${others[0]}"` : `${others.length} other items`}.`,
        key: `reused:${secretTag(pw)}`,
      });
    }
  }
  return out;
}

/** Drops issues the user dismissed on the item (health_ignore). */
export function visibleIssues(issues: HealthIssue[], items: Map<string, Item>): HealthIssue[] {
  return issues.filter((i) => !(items.get(i.itemId)?.health_ignore ?? []).includes(i.key));
}

// --- breaches (Have I Been Pwned, k-anonymity) -------------------------------------

/** SHA-1 of the password split for the range API: the 5-character prefix is sent, the rest stays here. */
export function pwnedRange(pw: string): { prefix: string; suffix: string } {
  const h = toHex(sha1(utf8(pw))).toUpperCase();
  return { prefix: h.slice(0, 5), suffix: h.slice(5) };
}

/** How many times the suffix appears in a range response ("SUFFIX:COUNT" lines; padded rows have count 0). */
export function pwnedCount(body: string, suffix: string): number {
  for (const line of body.split(/\r?\n/)) {
    const [s, c] = line.trim().split(":");
    if (s === suffix) return Number(c) || 0;
  }
  return 0;
}

/** The breach issue for an item, given how often its password was seen. */
export function breachIssue(itemId: string, pw: string, count: number): HealthIssue {
  return {
    itemId, kind: "breached", level: "danger",
    reason: `Seen ${count.toLocaleString("en-US")} time${count === 1 ? "" : "s"} in data breaches (Have I Been Pwned). Change it.`,
    key: `breached:${secretTag(pw)}`,
  };
}
