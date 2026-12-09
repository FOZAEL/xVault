// SPDX-License-Identifier: AGPL-3.0-only
//
// Importers for password exports from browsers and other managers. Everything
// runs on the device: the file is parsed in memory and each item is encrypted
// before upload, like any item created by hand.
import type { CustomField, Item } from "./templates.js";

export type ImportFormat =
  | "chromium" | "firefox" | "safari" | "bitwarden_csv" | "bitwarden_json" | "onepassword_csv" | "lastpass" | "generic";

export const IMPORT_FORMATS: Record<ImportFormat, string> = {
  chromium: "Chrome, Edge, Brave, Opera or Vivaldi (CSV)",
  firefox: "Firefox (CSV)",
  safari: "Safari or Apple Passwords (CSV)",
  bitwarden_csv: "Bitwarden (CSV)",
  bitwarden_json: "Bitwarden (JSON, unencrypted)",
  onepassword_csv: "1Password (CSV)",
  lastpass: "LastPass (CSV)",
  generic: "Other CSV with url, username and password columns",
};

export interface ImportResult {
  format: ImportFormat;
  items: Item[];
  skipped: number; // rows with nothing useful in them
  warnings: string[];
}

/** RFC 4180 CSV: quoted fields, doubled quotes, newlines inside quotes, CRLF or LF. */
export function parseCsv(text: string): string[][] {
  const rows: string[][] = [];
  let row: string[] = [];
  let field = "";
  let quoted = false;
  let i = text.charCodeAt(0) === 0xfeff ? 1 : 0; // BOM
  for (; i < text.length; i++) {
    const c = text[i]!;
    if (quoted) {
      if (c === '"') {
        if (text[i + 1] === '"') {
          field += '"';
          i++;
        } else quoted = false;
      } else field += c;
    } else if (c === '"') quoted = true;
    else if (c === ",") {
      row.push(field);
      field = "";
    } else if (c === "\n" || c === "\r") {
      if (c === "\r" && text[i + 1] === "\n") i++;
      row.push(field);
      field = "";
      if (row.some((f) => f !== "")) rows.push(row);
      row = [];
    } else field += c;
  }
  row.push(field);
  if (row.some((f) => f !== "")) rows.push(row);
  return rows;
}

const norm = (h: string) => h.trim().toLowerCase().replace(/[\s_-]+/g, "");

function table(text: string) {
  const rows = parseCsv(text);
  const headers = (rows[0] ?? []).map(norm);
  const idx = (names: string[]) => {
    for (const n of names) {
      const i = headers.indexOf(norm(n));
      if (i >= 0) return i;
    }
    return -1;
  };
  const get = (r: string[], ...names: string[]) => {
    const i = idx(names);
    return i >= 0 ? (r[i] ?? "").trim() : "";
  };
  return { headers, rows: rows.slice(1), get, has: (...n: string[]) => n.every((x) => idx([x]) >= 0) };
}

export function detectFormat(text: string): ImportFormat | null {
  const t = text.trimStart();
  if (t.startsWith("{")) {
    try {
      const j = JSON.parse(t) as { encrypted?: boolean; items?: unknown };
      if (Array.isArray(j.items)) return "bitwarden_json";
    } catch {
      /* not JSON */
    }
    return null;
  }
  const { headers: h } = table(text.slice(0, 4096).split(/\r?\n/)[0] ?? "");
  const has = (...n: string[]) => n.every((x) => h.includes(norm(x)));
  if (has("login_uri", "login_username", "login_password")) return "bitwarden_csv";
  if (has("url", "username", "password", "httprealm")) return "firefox";
  if (has("url", "username", "password", "extra", "grouping")) return "lastpass";
  if (has("title", "url", "username", "password", "otpauth")) return has("archived") ? "onepassword_csv" : "safari";
  if (has("name", "url", "username", "password")) return "chromium";
  if (has("password") && (has("url") || has("username") || has("login"))) return "generic";
  return null;
}

function hostName(url: string): string {
  try {
    return new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(url) ? url : `https://${url}`).hostname.replace(/^www\./, "");
  } catch {
    return url;
  }
}

function login(name: string, url: string, username: string, password: string, extra: Partial<Item> & { totp?: string } = {}): Item | null {
  if (!username && !password && !url) return null;
  const urls = url && url !== "http://sn" ? [url] : []; // LastPass uses http://sn for secure notes
  const { totp, ...rest } = extra;
  const fields: Record<string, string> = {};
  if (username) fields.username = username;
  if (password) fields.password = password;
  if (totp) fields.totp = totp;
  return { v: 2, type: "login", name: name || (url ? hostName(url) : username) || "Login", fields, urls, ...rest };
}

function note(name: string, notes: string): Item | null {
  if (!notes && !name) return null;
  return { v: 2, type: "note", name: name || "Note", notes };
}

function bitwardenJson(text: string, warnings: string[]): Item[] {
  const j = JSON.parse(text) as {
    encrypted?: boolean;
    folders?: { id: string; name: string }[];
    items?: {
      type: number; name?: string; notes?: string | null; favorite?: boolean; folderId?: string | null;
      login?: { username?: string | null; password?: string | null; totp?: string | null; uris?: { uri?: string | null }[] | null };
      card?: { cardholderName?: string | null; brand?: string | null; number?: string | null; expMonth?: string | null; expYear?: string | null; code?: string | null };
      identity?: Record<string, string | null>;
      fields?: { name?: string | null; value?: string | null; type?: number }[] | null;
    }[];
  };
  if (j.encrypted) throw new Error("This Bitwarden export is password-protected. Export again with the format \"JSON\" (not \"JSON (Encrypted)\").");
  const out: Item[] = [];
  for (const it of j.items ?? []) {
    const custom: CustomField[] = (it.fields ?? []).filter((f) => f.name || f.value).map((f) => ({
      name: f.name ?? "", value: f.value ?? "", kind: f.type === 1 ? "hidden" : f.type === 2 ? "boolean" : "text",
    }));
    const base: Partial<Item> = { notes: it.notes ?? undefined, favorite: it.favorite || undefined, custom: custom.length ? custom : undefined };
    if (it.type === 1) {
      const uris = (it.login?.uris ?? []).map((u) => u.uri ?? "").filter(Boolean);
      const l = login(it.name ?? "", uris[0] ?? "", it.login?.username ?? "", it.login?.password ?? "", { ...base, totp: it.login?.totp ?? undefined });
      if (l) {
        l.urls = uris;
        out.push(l);
      }
    } else if (it.type === 2) {
      const n = note(it.name ?? "", it.notes ?? "");
      if (n) out.push({ ...n, ...base, notes: it.notes ?? "" });
    } else if (it.type === 3 && it.card) {
      const c = it.card;
      const mm = (c.expMonth ?? "").padStart(2, "0");
      const yy = (c.expYear ?? "").slice(-2);
      const fields: Record<string, string> = {};
      if (c.cardholderName) fields.cardholder = c.cardholderName;
      if (c.number) fields.number = c.number;
      if (c.brand) fields.brand = ["Visa", "Mastercard", "American Express", "Discover", "UnionPay"].find((b) => b.toLowerCase().startsWith(c.brand!.toLowerCase().slice(0, 4))) ?? "Other";
      if (c.expMonth && c.expYear) fields.expiry = `${mm}/${yy}`;
      if (c.code) fields.cvv = c.code;
      out.push({ v: 2, type: "card", name: it.name || "Card", fields, ...base });
    } else if (it.type === 4 && it.identity) {
      const d = it.identity;
      const name = [d.title, d.firstName, d.middleName, d.lastName].filter(Boolean).join(" ");
      const address = [d.address1, d.address2, d.address3, [d.postalCode, d.city].filter(Boolean).join(" "), d.state, d.country].filter(Boolean).join("\n");
      const fields: Record<string, string> = {};
      if (name) fields.full_name = name;
      if (d.email) fields.email = d.email;
      if (d.phone) fields.phone = d.phone;
      if (address) fields.address = address;
      if (d.ssn || d.licenseNumber) fields.id_number = (d.ssn || d.licenseNumber)!;
      if (d.passportNumber) fields.passport_number = d.passportNumber;
      out.push({ v: 2, type: "identity", name: it.name || name || "Identity", fields, ...base });
    } else {
      warnings.push(`Skipped "${it.name ?? "item"}": unsupported Bitwarden item type ${it.type}.`);
    }
  }
  return out;
}

/** Parse an export. Throws with a readable message when the file is not recognised. */
export function importFile(text: string, format: ImportFormat | null = detectFormat(text)): ImportResult {
  if (!format) throw new Error("This file does not look like a password export xVault knows. Export as CSV from your browser or password manager.");
  const warnings: string[] = [];
  if (format === "bitwarden_json") {
    const items = bitwardenJson(text, warnings);
    return { format, items, skipped: 0, warnings };
  }
  const { rows, get } = table(text);
  const items: Item[] = [];
  let skipped = 0;
  for (const r of rows) {
    let item: Item | null = null;
    switch (format) {
      case "chromium":
        item = login(get(r, "name"), get(r, "url"), get(r, "username"), get(r, "password"), { notes: get(r, "note", "notes") || undefined });
        break;
      case "firefox":
        item = login("", get(r, "url"), get(r, "username"), get(r, "password"));
        break;
      case "safari":
        item = login(get(r, "title"), get(r, "url"), get(r, "username"), get(r, "password"), { notes: get(r, "notes") || undefined, totp: get(r, "otpauth") || undefined });
        break;
      case "onepassword_csv":
        item = login(get(r, "title"), get(r, "url"), get(r, "username"), get(r, "password"), {
          notes: get(r, "notes") || undefined,
          totp: get(r, "otpauth") || undefined,
          favorite: /^(true|1|yes)$/i.test(get(r, "favorite")) || undefined,
        });
        break;
      case "lastpass": {
        const url = get(r, "url");
        if (url === "http://sn") item = note(get(r, "name"), get(r, "extra"));
        else item = login(get(r, "name"), url, get(r, "username"), get(r, "password"), {
          notes: get(r, "extra") || undefined,
          totp: get(r, "totp") || undefined,
          favorite: get(r, "fav") === "1" || undefined,
        });
        break;
      }
      case "bitwarden_csv": {
        const type = get(r, "type");
        if (type === "note") item = note(get(r, "name"), get(r, "notes"));
        else {
          const uris = get(r, "login_uri").split(",").map((u) => u.trim()).filter(Boolean);
          item = login(get(r, "name"), uris[0] ?? "", get(r, "login_username"), get(r, "login_password"), {
            notes: get(r, "notes") || undefined,
            totp: get(r, "login_totp") || undefined,
            favorite: get(r, "favorite") === "1" || undefined,
          });
          if (item) item.urls = uris;
        }
        break;
      }
      case "generic":
        item = login(get(r, "name", "title"), get(r, "url", "website", "uri", "login_uri"), get(r, "username", "login", "email", "user"),
          get(r, "password", "pass"), { notes: get(r, "notes", "note", "extra") || undefined, totp: get(r, "totp", "otp", "otpauth") || undefined });
        break;
    }
    if (item) items.push(item);
    else skipped++;
  }
  return { format, items, skipped, warnings };
}

/** Identity used to spot duplicates: same site, same username, same password. */
export function duplicateKey(p: Item): string | null {
  if (p.type !== "login") return null;
  const site = p.urls?.[0] ? hostName(p.urls[0]).toLowerCase() : "";
  return `${site}\u0000${p.fields?.username ?? ""}\u0000${p.fields?.password ?? ""}`;
}
