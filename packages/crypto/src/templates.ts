// SPDX-License-Identifier: AGPL-3.0-only
//
// Item types are templates of typed fields. The type, the name and every
// field live inside the encrypted item, so adding a type never changes the
// server or the database, and the server never learns what you store.

export type FieldKind =
  | "text"
  | "hidden"
  | "multiline"
  | "multiline-hidden"
  | "url"
  | "email"
  | "number"
  | "date"
  | "month" // MM/YY, card expiry
  | "totp"
  | "select";

export interface FieldDef {
  key: string;
  label: string;
  kind: FieldKind;
  options?: string[];
  placeholder?: string;
  /** Ask for the master password again before revealing. */
  reprompt?: boolean;
  /** A date in this field triggers expiry reminders. */
  expiry?: boolean;
  /** Offer the password / key generator for this field. */
  generate?: "password" | "passphrase";
}

export interface ItemTemplate {
  type: string;
  label: string;
  plural: string;
  /** lucide-react icon name */
  icon: string;
  fields: FieldDef[];
  /** Field shown under the name in lists. */
  subtitle?: string;
  /** Login-style URLs list (used for autofill). */
  urls?: boolean;
}

export const TEMPLATES: ItemTemplate[] = [
  {
    type: "login", label: "Login", plural: "Logins", icon: "Globe", subtitle: "username", urls: true,
    fields: [
      { key: "username", label: "Username", kind: "text" },
      { key: "password", label: "Password", kind: "hidden", generate: "password" },
      { key: "totp", label: "Authenticator key (TOTP)", kind: "totp", placeholder: "otpauth://… or base32 secret" },
    ],
  },
  {
    type: "api_key", label: "API key", plural: "API keys", icon: "KeySquare", subtitle: "key_id",
    fields: [
      { key: "key_id", label: "Key ID", kind: "text" },
      { key: "secret", label: "Secret", kind: "hidden" },
      { key: "base_url", label: "Base URL", kind: "url" },
      { key: "scopes", label: "Scopes", kind: "text" },
      { key: "expires", label: "Expires", kind: "date", expiry: true },
    ],
  },
  {
    type: "secret", label: "Secret", plural: "Secrets", icon: "Braces",
    fields: [{ key: "value", label: "Value", kind: "multiline-hidden" }],
  },
  {
    type: "ssh_key", label: "SSH key", plural: "SSH keys", icon: "Terminal", subtitle: "fingerprint",
    fields: [
      { key: "private_key", label: "Private key", kind: "multiline-hidden" },
      { key: "public_key", label: "Public key", kind: "multiline" },
      { key: "passphrase", label: "Passphrase", kind: "hidden", generate: "passphrase" },
      { key: "key_type", label: "Key type", kind: "select", options: ["ed25519", "ecdsa", "rsa-4096", "rsa-2048", "other"] },
      { key: "fingerprint", label: "Fingerprint", kind: "text" },
      { key: "hosts", label: "Hosts", kind: "text" },
    ],
  },
  {
    type: "pgp_key", label: "PGP key", plural: "PGP keys", icon: "Fingerprint", subtitle: "user_ids",
    fields: [
      { key: "private_key", label: "Private key", kind: "multiline-hidden" },
      { key: "public_key", label: "Public key", kind: "multiline" },
      { key: "passphrase", label: "Passphrase", kind: "hidden", generate: "passphrase" },
      { key: "fingerprint", label: "Fingerprint", kind: "text" },
      { key: "user_ids", label: "User IDs", kind: "text" },
    ],
  },
  {
    type: "certificate", label: "Certificate", plural: "Certificates", icon: "FileBadge", subtitle: "expires",
    fields: [
      { key: "certificate", label: "Certificate chain (PEM)", kind: "multiline" },
      { key: "private_key", label: "Private key", kind: "multiline-hidden" },
      { key: "expires", label: "Expires", kind: "date", expiry: true },
    ],
  },
  {
    type: "database", label: "Database", plural: "Databases", icon: "Database", subtitle: "host",
    fields: [
      { key: "db_type", label: "Type", kind: "select", options: ["PostgreSQL", "MySQL", "MariaDB", "SQL Server", "MongoDB", "Redis", "SQLite", "Other"] },
      { key: "host", label: "Host", kind: "text" },
      { key: "port", label: "Port", kind: "number" },
      { key: "database", label: "Database", kind: "text" },
      { key: "username", label: "Username", kind: "text" },
      { key: "password", label: "Password", kind: "hidden", generate: "password" },
      { key: "connection_string", label: "Connection string", kind: "hidden" },
    ],
  },
  {
    type: "server", label: "Server", plural: "Servers", icon: "Server", subtitle: "host",
    fields: [
      { key: "host", label: "Host", kind: "text" },
      { key: "port", label: "Port", kind: "number" },
      { key: "username", label: "Username", kind: "text" },
      { key: "password", label: "Password", kind: "hidden", generate: "password" },
    ],
  },
  {
    type: "crypto_wallet", label: "Crypto wallet", plural: "Crypto wallets", icon: "Wallet",
    fields: [
      { key: "seed_phrase", label: "Seed phrase", kind: "multiline-hidden", reprompt: true },
      { key: "derivation_path", label: "Derivation path", kind: "text" },
      { key: "addresses", label: "Addresses", kind: "multiline" },
    ],
  },
  {
    type: "card", label: "Card", plural: "Cards", icon: "CreditCard", subtitle: "cardholder",
    fields: [
      { key: "cardholder", label: "Cardholder name", kind: "text" },
      { key: "number", label: "Number", kind: "hidden" },
      { key: "brand", label: "Brand", kind: "select", options: ["Visa", "Mastercard", "American Express", "Discover", "UnionPay", "Other"] },
      { key: "expiry", label: "Expiry (MM/YY)", kind: "month", expiry: true },
      { key: "cvv", label: "Security code", kind: "hidden" },
      { key: "pin", label: "PIN", kind: "hidden" },
    ],
  },
  {
    type: "identity", label: "Identity", plural: "Identities", icon: "IdCard", subtitle: "full_name",
    fields: [
      { key: "full_name", label: "Full name", kind: "text" },
      { key: "email", label: "Email", kind: "email" },
      { key: "phone", label: "Phone", kind: "text" },
      { key: "address", label: "Address", kind: "multiline" },
      { key: "date_of_birth", label: "Date of birth", kind: "date" },
      { key: "id_number", label: "ID number", kind: "hidden" },
      { key: "passport_number", label: "Passport number", kind: "hidden" },
      { key: "passport_expires", label: "Passport expires", kind: "date", expiry: true },
    ],
  },
  {
    type: "wifi", label: "Wi-Fi", plural: "Wi-Fi networks", icon: "Wifi", subtitle: "ssid",
    fields: [
      { key: "ssid", label: "Network name (SSID)", kind: "text" },
      { key: "password", label: "Password", kind: "hidden", generate: "password" },
      { key: "security", label: "Security", kind: "select", options: ["WPA3", "WPA2", "WPA", "WEP", "Open"] },
    ],
  },
  { type: "note", label: "Secure note", plural: "Secure notes", icon: "FileText", fields: [] },
  {
    type: "recovery_codes", label: "Recovery codes", plural: "Recovery codes", icon: "ListChecks",
    fields: [{ key: "codes", label: "Codes (one per line)", kind: "multiline-hidden" }],
  },
];

export const TEMPLATE_BY_TYPE: Record<string, ItemTemplate> = Object.fromEntries(TEMPLATES.map((t) => [t.type, t]));

/** Unknown types (from a newer client) still show, as generic items. */
export function templateFor(type: string): ItemTemplate {
  return TEMPLATE_BY_TYPE[type] ?? { type, label: type, plural: type, icon: "KeyRound", fields: [] };
}

export type CustomFieldKind = "text" | "hidden" | "boolean" | "date" | "url";

export interface CustomField {
  name: string;
  value: string;
  kind: CustomFieldKind;
}

export interface AttachmentRef {
  id: string;
  name: string;
  size: number;
  mime: string;
  /** base64url 32-byte attachment key; protected because the whole item is encrypted */
  key: string;
}

/** The decrypted item document (version 2). */
export interface Item {
  v?: 2;
  type: string;
  name: string;
  notes?: string;
  favorite?: boolean;
  fields?: Record<string, string>;
  urls?: string[];
  custom?: CustomField[];
  attachments?: AttachmentRef[];
  tags?: string[];
  /** Only in the web vault: the browser extension never lists, fills or offers it. */
  vault_only?: boolean;
  /** Archived: left out of the main lists, still found by search and still offered on its website. */
  archived?: boolean;
  /** Vault health warnings dismissed for this item (HealthIssue.key values). */
  health_ignore?: string[];
  /** Previous passwords of a login, newest first. */
  password_history?: { password: string; changed: string }[];
  /** M1 shape, read-only for compatibility. */
  login?: { username?: string; password?: string; urls?: string[]; totp?: string };
}

/** Converts older shapes to the current one. */
export function normalizeItem(p: Item): Item {
  const out: Item = { ...p, v: 2, fields: { ...(p.fields ?? {}) } };
  if (p.login) {
    const l = p.login;
    if (l.username && !out.fields!.username) out.fields!.username = l.username;
    if (l.password && !out.fields!.password) out.fields!.password = l.password;
    if (l.totp && !out.fields!.totp) out.fields!.totp = l.totp;
    if (l.urls?.length && !out.urls?.length) out.urls = l.urls;
    delete out.login;
  }
  return out;
}

const DAY = 86_400_000;

/** The expiry date of an item, from any field marked expiry. */
export function itemExpiry(p: Item): Date | null {
  const t = templateFor(p.type);
  let best: Date | null = null;
  for (const f of t.fields) {
    if (!f.expiry) continue;
    const v = p.fields?.[f.key]?.trim();
    if (!v) continue;
    let d: Date | null = null;
    if (f.kind === "month") {
      const m = /^(\d{1,2})\s*\/\s*(\d{2}|\d{4})$/.exec(v);
      if (m) {
        const mo = Number(m[1]);
        const yr = m[2]!.length === 2 ? 2000 + Number(m[2]) : Number(m[2]);
        if (mo >= 1 && mo <= 12) d = new Date(yr, mo, 0, 23, 59, 59); // last day of month, local time
      }
    } else if (/^\d{4}-\d{2}-\d{2}$/.test(v)) {
      d = new Date(v + "T23:59:59"); // end of that day, local time
    }
    if (d && !isNaN(d.getTime()) && (!best || d < best)) best = d;
  }
  return best;
}

export type ExpiryState = "expired" | "1d" | "7d" | "30d" | null;

/** Reminder bucket: expired, or within 1, 7 or 30 days. */
export function expiryState(p: Item, now = Date.now()): ExpiryState {
  const d = itemExpiry(p);
  if (!d) return null;
  const left = d.getTime() - now;
  if (left < 0) return "expired";
  if (left <= DAY) return "1d";
  if (left <= 7 * DAY) return "7d";
  if (left <= 30 * DAY) return "30d";
  return null;
}

/** Text a search box matches against: name, notes, urls, non-secret fields. */
export function searchText(p: Item): string {
  const t = templateFor(p.type);
  const parts = [p.name, p.notes ?? "", ...(p.urls ?? []), ...(p.tags ?? [])];
  for (const f of t.fields) {
    if (f.kind === "hidden" || f.kind === "multiline-hidden" || f.kind === "totp") continue;
    const v = p.fields?.[f.key];
    if (v) parts.push(v);
  }
  for (const c of p.custom ?? []) if (c.kind !== "hidden") parts.push(c.name, c.value);
  else parts.push(c.name);
  return parts.join("\n").toLowerCase();
}

/** Secret custom fields and the value field exported as .env lines. */
export function toDotenv(p: Item): string {
  const lines: string[] = [];
  const quote = (v: string) => (/^[A-Za-z0-9_./:@+-]*$/.test(v) ? v : JSON.stringify(v));
  for (const c of p.custom ?? []) {
    const k = c.name.trim().replace(/[^A-Za-z0-9_]/g, "_").toUpperCase();
    if (k) lines.push(`${k}=${quote(c.value)}`);
  }
  return lines.join("\n") + (lines.length ? "\n" : "");
}
