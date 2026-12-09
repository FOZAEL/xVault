// SPDX-License-Identifier: AGPL-3.0-only
//
// The background service worker holds the session. Decrypted keys live in
// memory and in chrome.storage.session (memory-only, cleared when the browser
// closes, not readable by content scripts). Nothing decrypted is ever written
// to chrome.storage.local.
import {
  deriveLogin, unlockWithWrapKey, decryptItem, encryptItem, lockAccount, uuidv7, refreshWorkspaces, totpNow, parseTotp,
  fromB64url, toB64url, templateFor, wipe,
  type AccountBundle, type Item, type ItemRecord, type KdfParams, type UnlockedAccount,
} from "@xvault/crypto";
import { siteOf, urlMatches } from "./shared/match";
import type { ContentCommand, ContentRequest, ItemSummary, PageRequest, Reply, Status, WorkspaceSummary } from "./shared/messages";

const SESSION_KEY = "xv.session";
const DEFAULT_LOCK_MIN = 15;

interface Persisted {
  token: string;
  email: string;
  account: SerializedAccount;
}
interface SerializedAccount {
  userId: string;
  email: string;
  accountKey: string;
  xwingSecret: string;
  signSecret: string;
  publicKeys: UnlockedAccount["publicKeys"];
  workspaces: { id: string; role: string; keyVersion: number; key: string; meta: { name: string; kind: string } }[];
}

let session: { token: string; email: string; account: UnlockedAccount } | null = null;
let items: ItemRecord[] = [];
let lastSync = 0;
const menuFrames = new Map<number, { frameId: number; frameUrl: string }>();
const pendingSaves = new Map<number, { site: string; url: string; username: string; password: string; existingId?: string; frameId: number }>();

// --- persistence -------------------------------------------------------------

function serialize(a: UnlockedAccount): SerializedAccount {
  return {
    userId: a.userId,
    email: a.email,
    accountKey: toB64url(a.accountKey),
    xwingSecret: toB64url(a.xwingSecret),
    signSecret: toB64url(a.signSecret),
    publicKeys: a.publicKeys,
    workspaces: a.workspaces.map((w) => ({ id: w.id, role: w.role, keyVersion: w.keyVersion, key: toB64url(w.key), meta: w.meta })),
  };
}

function deserialize(s: SerializedAccount): UnlockedAccount {
  return {
    userId: s.userId,
    email: s.email,
    accountKey: fromB64url(s.accountKey),
    xwingSecret: fromB64url(s.xwingSecret),
    signSecret: fromB64url(s.signSecret),
    publicKeys: s.publicKeys,
    workspaces: s.workspaces.map((w) => ({ id: w.id, role: w.role as "owner", keyVersion: w.keyVersion, key: fromB64url(w.key), meta: w.meta as { name: string; kind: "personal" } })),
  };
}

async function restore() {
  if (session) return;
  const r = await chrome.storage.session.get(SESSION_KEY);
  const p = r[SESSION_KEY] as Persisted | undefined;
  if (p) session = { token: p.token, email: p.email, account: deserialize(p.account) };
}

async function persist() {
  if (!session) return chrome.storage.session.remove(SESSION_KEY);
  await chrome.storage.session.set({ [SESSION_KEY]: { token: session.token, email: session.email, account: serialize(session.account) } satisfies Persisted });
}

async function settings(): Promise<{ serverUrl: string | null; lockAfterMinutes: number }> {
  const r = await chrome.storage.local.get(["serverUrl", "lockAfterMinutes"]);
  return { serverUrl: (r.serverUrl as string) ?? null, lockAfterMinutes: (r.lockAfterMinutes as number) ?? DEFAULT_LOCK_MIN };
}

// --- API -----------------------------------------------------------------------

async function api<T>(method: string, path: string, body?: unknown): Promise<T> {
  const { serverUrl } = await settings();
  if (!serverUrl) throw new Error("Set your xVault server URL in the extension options first.");
  const res = await fetch(serverUrl + path, {
    method,
    headers: { "Content-Type": "application/json", ...(session ? { Authorization: `Bearer ${session.token}` } : {}) },
    body: body === undefined ? undefined : JSON.stringify(body),
    credentials: "omit",
    cache: "no-store",
  });
  const data = res.status === 204 ? null : await res.json().catch(() => ({}));
  if (!res.ok) {
    if (res.status === 401 && session) await lock();
    if (res.status === 503) throw new Error("Your xVault server is sealed. Unseal it in the web vault first.");
    throw new Error((data as { error?: string })?.error ?? `Request failed (${res.status})`);
  }
  return data as T;
}

async function sync(force = false) {
  if (!session) throw new Error("locked");
  if (!force && Date.now() - lastSync < 30_000 && items.length) return;
  const res = await api<{ account: AccountBundle; items: ItemRecord[] }>("GET", "/api/sync");
  const next = refreshWorkspaces(session.account, res.account);
  for (const w of session.account.workspaces) wipe(w.key);
  session.account.workspaces = next;
  items = res.items.filter((i) => !i.deleted_at);
  lastSync = Date.now();
  await persist();
}

function decrypt(rec: ItemRecord): Item | null {
  const ws = session?.account.workspaces.find((w) => w.id === rec.workspace_id);
  if (!ws) return null;
  try {
    return decryptItem(ws, rec);
  } catch {
    return null;
  }
}

function summarize(rec: ItemRecord, p: Item): ItemSummary {
  const t = templateFor(p.type);
  const ws = session!.account.workspaces.find((w) => w.id === rec.workspace_id);
  return {
    id: rec.id,
    workspaceId: rec.workspace_id,
    workspace: ws?.meta.name ?? "",
    type: p.type,
    name: p.name,
    subtitle: (t.subtitle && p.fields?.[t.subtitle]) || "",
    urls: p.urls ?? [],
    favorite: !!p.favorite,
    hasTotp: !!p.fields?.totp,
    canFill: p.type === "login" && !!(p.fields?.username || p.fields?.password),
  };
}

function matchesFor(pageUrl: string | undefined) {
  if (!pageUrl || !siteOf(pageUrl)) return [];
  const out: { rec: ItemRecord; item: Item }[] = [];
  for (const rec of items) {
    const p = decrypt(rec);
    if (p?.type === "login" && (p.urls ?? []).some((u) => urlMatches(u, pageUrl))) out.push({ rec, item: p });
  }
  return out;
}

// --- lock / unlock -------------------------------------------------------------

async function lock() {
  if (session) {
    const token = session.token;
    lockAccount(session.account);
    session = null;
    fetchLogout(token);
  }
  items = [];
  lastSync = 0;
  pendingSaves.clear();
  await chrome.storage.session.remove(SESSION_KEY);
  await chrome.alarms.clear("autolock");
  chrome.action.setBadgeText({ text: "" });
}

async function fetchLogout(token: string) {
  const { serverUrl } = await settings();
  if (serverUrl) fetch(serverUrl + "/api/accounts/logout", { method: "POST", headers: { Authorization: `Bearer ${token}` } }).catch(() => {});
}

async function touch() {
  const { lockAfterMinutes } = await settings();
  if (session) await chrome.alarms.create("autolock", { delayInMinutes: Math.max(1, lockAfterMinutes) });
}

chrome.alarms.onAlarm.addListener((a) => {
  if (a.name === "autolock") lock();
});
chrome.idle.onStateChanged.addListener((s) => {
  if (s === "locked") lock();
});

async function unlock(email: string, password: string) {
  const pre = await api<{ kdf: KdfParams; salt: string }>("POST", "/api/accounts/prelogin", { email });
  const { authKey, wrapKey } = await deriveLogin(password, pre.salt, pre.kdf);
  const res = await api<{ token: string; account: AccountBundle }>("POST", "/api/accounts/login", { email, auth_key: authKey });
  const account = unlockWithWrapKey(res.account, wrapKey);
  wipe(wrapKey);
  session = { token: res.token, email: res.account.email, account };
  await chrome.storage.local.set({ lastEmail: res.account.email });
  await persist();
  await sync(true);
  await touch();
}

// --- filling -------------------------------------------------------------------

async function fillTab(tabId: number, frameId: number, frameUrl: string, topUrl: string, rec: ItemRecord) {
  const p = decrypt(rec);
  if (!p || p.type !== "login") throw new Error("Only logins can be filled.");
  // Same-site rules: the frame must belong to the page's site, and the item must match it.
  if (siteOf(frameUrl) !== siteOf(topUrl)) throw new Error("This login form is inside a frame from another site, so xVault will not fill it.");
  if (!(p.urls ?? []).some((u) => urlMatches(u, topUrl))) throw new Error(`"${p.name}" is not saved for ${siteOf(topUrl) ?? "this site"}.`);
  let totp: string | undefined;
  if (p.fields?.totp) {
    try {
      totp = totpNow(parseTotp(p.fields.totp)).code;
    } catch {
      /* ignore bad key */
    }
  }
  const cmd: ContentCommand = { type: "fill", username: p.fields?.username, password: p.fields?.password, totp };
  await chrome.tabs.sendMessage(tabId, cmd, { frameId });
}

async function activeTab() {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  return tab;
}

chrome.commands.onCommand.addListener(async (cmd) => {
  if (cmd !== "autofill") return;
  await restore();
  const tab = await activeTab();
  if (!session || !tab?.id || !tab.url) return;
  await sync().catch(() => {});
  const m = matchesFor(tab.url);
  if (m.length >= 1) await fillTab(tab.id, 0, tab.url, tab.url, m[0]!.rec).catch(() => {});
  await touch();
});

// --- message handling --------------------------------------------------------------

const isExtensionPage = (s: chrome.runtime.MessageSender) => !!s.url && s.url.startsWith(chrome.runtime.getURL(""));

async function handlePage(msg: PageRequest, sender: chrome.runtime.MessageSender): Promise<unknown> {
  await restore();
  const needUnlocked = () => {
    if (!session) throw new Error("locked");
  };
  switch (msg.type) {
    case "status": {
      const s = await settings();
      return { configured: !!s.serverUrl, serverUrl: s.serverUrl, locked: !session, email: session?.email ?? ((await chrome.storage.local.get("lastEmail")).lastEmail as string) ?? null, lockAfterMinutes: s.lockAfterMinutes } satisfies Status;
    }
    case "setServer": {
      const u = new URL(msg.url.trim());
      if (u.protocol !== "https:" && !["localhost", "127.0.0.1"].includes(u.hostname)) throw new Error("Use an https:// server URL.");
      const origin = u.origin;
      const health = await fetch(origin + "/healthz").then((r) => r.json()).catch(() => null);
      if (!health || health.status !== "ok") throw new Error("That address does not answer like an xVault server.");
      await lock();
      await chrome.storage.local.set({ serverUrl: origin });
      return { origin, sealed: health.sealed };
    }
    case "setLockAfter":
      await chrome.storage.local.set({ lockAfterMinutes: Math.min(480, Math.max(1, Math.round(msg.minutes))) });
      await touch();
      return null;
    case "unlock":
      await unlock(msg.email, msg.password);
      return null;
    case "lock":
      await lock();
      return null;
    case "sync":
      needUnlocked();
      await sync(true);
      return null;
    case "list": {
      needUnlocked();
      await sync();
      await touch();
      const all: ItemSummary[] = [];
      for (const rec of items) {
        const p = decrypt(rec);
        if (p) all.push(summarize(rec, p));
      }
      all.sort((a, b) => a.name.localeCompare(b.name));
      const suggested = msg.pageUrl ? matchesFor(msg.pageUrl).map((m) => m.rec.id) : [];
      const workspaces: WorkspaceSummary[] = session!.account.workspaces
        .map((w) => ({ id: w.id, name: w.meta.name, kind: w.meta.kind, role: w.role }))
        .sort((a, b) => (a.kind === b.kind ? a.name.localeCompare(b.name) : a.kind === "personal" ? -1 : 1));
      return { all, suggested, site: siteOf(msg.pageUrl), workspaces };
    }
    case "get": {
      needUnlocked();
      await touch();
      const rec = items.find((i) => i.id === msg.id);
      const p = rec && decrypt(rec);
      if (!p) throw new Error("Item not found");
      return { item: p, summary: summarize(rec!, p) };
    }
    case "totp": {
      needUnlocked();
      const rec = items.find((i) => i.id === msg.id);
      const p = rec && decrypt(rec);
      if (!p?.fields?.totp) throw new Error("No authenticator key");
      return totpNow(parseTotp(p.fields.totp));
    }
    case "fillActiveTab": {
      needUnlocked();
      const tab = await activeTab();
      if (!tab?.id || !tab.url) throw new Error("No page to fill.");
      const rec = items.find((i) => i.id === msg.id);
      if (!rec) throw new Error("Item not found");
      await fillTab(tab.id, 0, tab.url, tab.url, rec);
      await touch();
      return null;
    }
    case "menuItems": {
      const tab = sender.tab;
      if (tab?.id === undefined || !menuFrames.has(tab.id)) throw new Error("This menu has expired.");
      if (!session) return { locked: true, items: [], site: siteOf(tab?.url), insecure: false };
      await sync();
      const m = matchesFor(tab?.url).map((x) => summarize(x.rec, x.item));
      return { locked: false, items: m, site: siteOf(tab?.url), insecure: tab?.url?.startsWith("http:") ?? false };
    }
    case "fillFromMenu": {
      needUnlocked();
      const tab = sender.tab;
      const mf = tab?.id !== undefined ? menuFrames.get(tab.id) : undefined;
      if (!tab?.id || !tab.url || !mf) throw new Error("This menu has expired.");
      const rec = items.find((i) => i.id === msg.id);
      if (!rec) throw new Error("Item not found");
      await fillTab(tab.id, mf.frameId, mf.frameUrl, tab.url, rec);
      menuFrames.delete(tab.id);
      await touch();
      return null;
    }
    case "closeMenu": {
      const tab = sender.tab;
      const mf = tab?.id !== undefined ? menuFrames.get(tab.id) : undefined;
      if (tab?.id && mf) chrome.tabs.sendMessage(tab.id, { type: "hideMenu" } satisfies ContentCommand, { frameId: mf.frameId });
      return null;
    }
    case "pendingSave": {
      const p = sender.tab?.id !== undefined ? pendingSaves.get(sender.tab.id) : undefined;
      if (!p) return null;
      return { site: p.site, username: p.username, update: !!p.existingId };
    }
    case "confirmSave":
    case "dismissSave": {
      const tabId = sender.tab?.id;
      const p = tabId !== undefined ? pendingSaves.get(tabId) : undefined;
      if (tabId === undefined || !p) return null;
      pendingSaves.delete(tabId);
      chrome.tabs.sendMessage(tabId, { type: "hideSave" } satisfies ContentCommand, { frameId: 0 });
      if (msg.type === "dismissSave") return null;
      needUnlocked();
      if (p.existingId) {
        const rec = items.find((i) => i.id === p.existingId)!;
        const old = decrypt(rec)!;
        const ws = session!.account.workspaces.find((w) => w.id === rec.workspace_id)!;
        const next: Item = {
          ...old,
          fields: { ...old.fields, password: p.password },
          password_history: old.fields?.password ? [{ password: old.fields.password, changed: new Date().toISOString() }, ...(old.password_history ?? [])].slice(0, 10) : old.password_history,
        };
        await api("PUT", `/api/items/${rec.id}`, { revision: rec.revision, ...encryptItem(ws, rec.id, next, rec.wrapped_item_key) });
      } else {
        await addLogin(p.site, new URL(p.url).origin, p.username, p.password);
      }
      await sync(true);
      return null;
    }
    case "addLogin":
      needUnlocked();
      await addLogin(msg.name, msg.url, msg.username, msg.password, msg.workspaceId);
      await sync(true);
      return null;
  }
}

async function addLogin(name: string, url: string, username: string, password: string, workspaceId?: string) {
  const all = session!.account.workspaces;
  const ws = (workspaceId ? all.find((w) => w.id === workspaceId) : undefined) ?? all.find((w) => w.meta.kind === "personal") ?? all[0]!;
  if (ws.role === "viewer") throw new Error(`You can only view "${ws.meta.name}".`);
  const id = uuidv7();
  const item: Item = { v: 2, type: "login", name, fields: { username, password }, urls: url ? [url] : [] };
  await api("POST", "/api/items", { id, workspace_id: ws.id, ...encryptItem(ws, id, item) });
}

async function handleContent(msg: ContentRequest, sender: chrome.runtime.MessageSender): Promise<unknown> {
  await restore();
  const tabId = sender.tab?.id;
  if (tabId === undefined) return null;
  switch (msg.type) {
    case "forms":
      if (session && sender.frameId === 0) {
        await sync().catch(() => {});
        const n = matchesFor(sender.tab?.url).length;
        chrome.action.setBadgeText({ tabId, text: n ? String(n) : "" });
        chrome.action.setBadgeBackgroundColor({ tabId, color: "#10b981" });
      }
      return null;
    case "openMenu":
      menuFrames.set(tabId, { frameId: sender.frameId ?? 0, frameUrl: sender.url ?? "" });
      return null;
    case "submitted": {
      if (!session || !sender.url || !sender.tab?.url) return null;
      if (siteOf(sender.url) !== siteOf(sender.tab.url)) return null;
      const site = siteOf(sender.url);
      if (!site || !msg.password) return null;
      await sync().catch(() => {});
      const same = matchesFor(sender.url).find((m) => (m.item.fields?.username ?? "") === msg.username);
      if (same && same.item.fields?.password === msg.password) return null;
      pendingSaves.set(tabId, { site, url: sender.url, username: msg.username, password: msg.password, existingId: same?.rec.id, frameId: sender.frameId ?? 0 });
      chrome.tabs.sendMessage(tabId, { type: "showSave" } satisfies ContentCommand, { frameId: 0 });
      return null;
    }
  }
}

chrome.runtime.onMessage.addListener((msg, sender, reply: (r: Reply) => void) => {
  if (sender.id !== chrome.runtime.id) return false;
  const handler = isExtensionPage(sender) ? handlePage(msg as PageRequest, sender) : handleContent(msg as ContentRequest, sender);
  handler.then(
    (data) => reply({ ok: true, data }),
    (e: unknown) => reply({ ok: false, error: e instanceof Error ? e.message : String(e) }),
  );
  return true;
});

chrome.tabs.onRemoved.addListener((tabId) => {
  menuFrames.delete(tabId);
  pendingSaves.delete(tabId);
});
