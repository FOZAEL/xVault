// SPDX-License-Identifier: AGPL-3.0-only
//
// The background service worker holds the session. Decrypted keys live in
// memory and in chrome.storage.session (memory-only, cleared when the browser
// closes, not readable by content scripts). Nothing decrypted is ever written
// to chrome.storage.local.
import {
  deriveLogin, unlockWithWrapKey, decryptItem, encryptItem, lockAccount, uuidv7, refreshWorkspaces, totpNow, parseTotp,
  fromB64url, toB64url, templateFor, wipe, TEMPLATE_BY_TYPE, unlockWithPasskey, newSendId, sealSend, sendLink,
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
// Login-page panel state, per tab.
const panelTabs = new Map<number, { frameId: number; frameUrl: string; site: string; topUrl: string; page?: string; signIn?: boolean }>();
const panelClosed = new Map<number, string>(); // tab -> site the user closed the panel on
// After a fill on a username-only step, the password is offered on the next step for 2 minutes.
const lastFill = new Map<number, { itemId: string; site: string; until: number }>();
// "Open and fill": tabs xVault opened for a login, filled once its login form shows up.
const openFill = new Map<number, { itemId: string; until: number }>();
const CLIPBOARD_CLEAR_SECONDS = 30;
const SITES_KEY = "xv.sites";
const PANEL_SNOOZE_KEY = "xv.panelSnoozed"; // sites where the user closed the panel, until the browser restarts
const SAVE_SNOOZE_KEY = "xv.saveSnoozed"; // hashes of saved sites, memory-only (storage.session); kept across lock so a locked panel knows when to appear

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

async function settings(): Promise<{ serverUrl: string | null; lockAfterMinutes: number; panelEnabled: boolean; panelNever: string[] }> {
  const r = await chrome.storage.local.get(["serverUrl", "lockAfterMinutes", "panelEnabled", "panelNever"]);
  return {
    serverUrl: (r.serverUrl as string) ?? null,
    lockAfterMinutes: (r.lockAfterMinutes as number) ?? DEFAULT_LOCK_MIN,
    panelEnabled: (r.panelEnabled as boolean) ?? true,
    panelNever: (r.panelNever as string[]) ?? [],
  };
}

async function siteHash(site: string): Promise<string> {
  const d = await crypto.subtle.digest("SHA-256", new TextEncoder().encode("xvault/site|" + site));
  return toB64url(new Uint8Array(d)).slice(0, 22);
}

/** Remember which sites have saved logins (as hashes), so the panel can offer Unlock while locked. */
async function rememberSites() {
  const sites = new Set<string>();
  for (const rec of items) {
    const p = decrypt(rec);
    if (p?.type === "login") for (const u of p.urls ?? []) {
      const s = siteOf(/^[a-z]+:\/\//i.test(u) ? u : `https://${u}`);
      if (s) sites.add(await siteHash(s));
    }
  }
  await chrome.storage.session.set({ [SITES_KEY]: [...sites] });
}

async function knownSite(site: string): Promise<boolean | null> {
  const r = await chrome.storage.session.get(SITES_KEY);
  const list = r[SITES_KEY] as string[] | undefined;
  if (!list) return null; // not unlocked since the browser started: unknown
  return list.includes(await siteHash(site));
}

/** The panel's login frame; the top frame if the service worker restarted since (it keeps no state while asleep). */
function panelFor(tab: chrome.tabs.Tab | undefined) {
  if (tab?.id === undefined || !tab.url) return undefined;
  const site = siteOf(tab.url);
  if (!site) return undefined;
  return panelTabs.get(tab.id) ?? { frameId: 0, frameUrl: tab.url, site, topUrl: tab.url };
}

async function panelSnoozed(): Promise<string[]> {
  return ((await chrome.storage.session.get(PANEL_SNOOZE_KEY))[PANEL_SNOOZE_KEY] as string[] | undefined) ?? [];
}

async function maybeShowPanel(tabId: number) {
  const pt = panelTabs.get(tabId);
  if (!pt?.signIn || panelClosed.get(tabId) === pt.site) return;
  const s = await settings();
  const h = await siteHash(pt.site);
  if (!s.panelEnabled || s.panelNever.includes(h) || (await panelSnoozed()).includes(h)) return;
  // No "tabs" permission: the page URL comes from the content script's message, not chrome.tabs.get.
  const tab = { url: pt.topUrl };
  let rows = 0;
  if (session) {
    await sync().catch(() => {});
    rows = matchesFor(tab.url).length;
    if (!rows) return;
  } else if ((await knownSite(pt.site)) === false) return;
  const height = session ? 58 + Math.min(rows, 4) * 52 + 36 : 150;
  await chrome.tabs.sendMessage(tabId, { type: "showPanel", height } satisfies ContentCommand, { frameId: 0 }).catch(() => {});
}

// --- API -----------------------------------------------------------------------

/** A random id for this browser profile, so the server can tell a new device from a known one. Not a secret. */
let deviceIdCache: string | undefined;
async function deviceId(): Promise<string> {
  if (deviceIdCache) return deviceIdCache;
  const got = (await chrome.storage.local.get("deviceId")).deviceId as string | undefined;
  if (got && /^[A-Za-z0-9_-]{16,64}$/.test(got)) return (deviceIdCache = got);
  const id = toB64url(crypto.getRandomValues(new Uint8Array(16)));
  await chrome.storage.local.set({ deviceId: id });
  return (deviceIdCache = id);
}

async function api<T>(method: string, path: string, body?: unknown): Promise<T> {
  const { serverUrl } = await settings();
  if (!serverUrl) throw new Error("Set your xVault server URL in the extension options first.");
  const res = await fetch(serverUrl + path, {
    method,
    headers: { "Content-Type": "application/json", "X-XVault-Client": "extension", "X-XVault-Device": await deviceId(), ...(session ? { Authorization: `Bearer ${session.token}` } : {}) },
    body: body === undefined ? undefined : JSON.stringify(body),
    credentials: "omit",
    cache: "no-store",
  });
  let data: unknown = null;
  if (res.status !== 204) {
    try {
      data = await res.json();
    } catch {
      if (res.ok) throw new Error(`Unexpected response from your xVault server (${res.status}). Check the server URL and version.`);
      data = {};
    }
  }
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
  await rememberSites();
}

function decrypt(rec: ItemRecord): Item | null {
  const ws = session?.account.workspaces.find((w) => w.id === rec.workspace_id);
  if (!ws) return null;
  try {
    const p = decryptItem(ws, rec);
    // "Vault only" items are never listed, filled, matched or offered by the extension.
    return p.vault_only ? null : p;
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
    archived: !!p.archived,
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
  // Most recently used first (the one you use is the one offered first), then by name.
  const used = (r: ItemRecord) => (r.last_used_at ? Date.parse(r.last_used_at) : 0);
  return out.sort((a, b) => used(b.rec) - used(a.rec) || a.item.name.localeCompare(b.item.name));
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
  lastFill.clear();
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
  if (a.name === "clipboard") clearClipboard();
});

/** Clear the clipboard through a short-lived offscreen document (service workers have no clipboard). */
async function clearClipboard() {
  try {
    if (!(await chrome.offscreen.hasDocument())) {
      await chrome.offscreen.createDocument({ url: "offscreen.html", reasons: [chrome.offscreen.Reason.CLIPBOARD], justification: "Clear a copied password from the clipboard" });
    }
    await chrome.runtime.sendMessage({ target: "offscreen", type: "clearClipboard" });
  } catch {
    /* best effort */
  } finally {
    chrome.offscreen.closeDocument().catch(() => {});
  }
}
chrome.idle.onStateChanged.addListener((s) => {
  if (s === "locked") lock();
});

async function unlock(email: string, password: string) {
  const pre = await api<{ kdf: KdfParams; salt: string }>("POST", "/api/accounts/prelogin", { email });
  const { authKey, wrapKey } = await deriveLogin(password, pre.salt, pre.kdf);
  const res = await api<{ token: string; account: AccountBundle }>("POST", "/api/accounts/login", { email, auth_key: authKey });
  const account = unlockWithWrapKey(res.account, wrapKey);
  wipe(wrapKey);
  await startSession(res.token, res.account, account);
}

/** Passkey unlock: the popup ran the WebAuthn ceremony; the server checks the signature, the PRF secret opens the keys. */
async function unlockWithPasskeyAssertion(msg: Extract<PageRequest, { type: "passkeyUnlock" }>) {
  const { prf, ...assertion } = msg;
  const { type: _t, ...body } = assertion;
  const res = await api<{ token: string; account: AccountBundle; passkey_wrapped_account_key: string }>("POST", "/api/passkeys/login/finish", body);
  const secret = fromB64url(prf);
  try {
    const account = unlockWithPasskey(res.account, res.passkey_wrapped_account_key, secret);
    await startSession(res.token, res.account, account);
  } finally {
    wipe(secret);
  }
}

async function startSession(token: string, bundle: AccountBundle, account: UnlockedAccount) {
  session = { token, email: bundle.email, account };
  await chrome.storage.local.set({ lastEmail: bundle.email });
  await persist();
  await sync(true);
  await touch();
  for (const tabId of panelTabs.keys()) maybeShowPanel(tabId);
}

// --- sends ---------------------------------------------------------------------

/** Encrypts text here and returns a link that opens it. The server never gets the link's key. */
async function createTextSend(msg: Extract<PageRequest, { type: "createSend" }>): Promise<{ link: string }> {
  if (!session) throw new Error("locked");
  const { serverUrl } = await settings();
  const id = newSendId();
  const name = msg.name.trim();
  const s = await sealSend(session.account, id, { v: 1, name: name || undefined, text: msg.text, hidden: msg.hidden || undefined }, { name: name || "Text", password: msg.password || undefined });
  await api("POST", "/api/sends", {
    id, kind: "text", access_key: s.access_key, has_password: !!msg.password, data: s.data, owner_data: s.owner_data,
    max_views: msg.maxViews, expires_at: new Date(Date.now() + msg.hours * 3_600_000).toISOString(),
  });
  await touch();
  return { link: sendLink(serverUrl!, id, s.secret) };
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
  lastFill.set(tabId, { itemId: rec.id, site: siteOf(topUrl)!, until: Date.now() + 120_000 });
  markUsed(rec.id);
}

/** Records "last used" on the server and locally, so the most used logins come first. */
function markUsed(id: string) {
  const rec = items.find((i) => i.id === id);
  if (rec) rec.last_used_at = new Date().toISOString();
  api("POST", `/api/items/${id}/used`).catch(() => {});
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
      return { configured: !!s.serverUrl, serverUrl: s.serverUrl, locked: !session, email: session?.email ?? ((await chrome.storage.local.get("lastEmail")).lastEmail as string) ?? null, lockAfterMinutes: s.lockAfterMinutes, panelEnabled: s.panelEnabled } satisfies Status;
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
    case "createSend":
      return createTextSend(msg);
    case "passkeyBegin":
      return api("POST", "/api/passkeys/login/begin", {});
    case "passkeyUnlock":
      await unlockWithPasskeyAssertion(msg);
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
    case "setPanelEnabled":
      await chrome.storage.local.set({ panelEnabled: msg.enabled });
      return null;
    case "panelState": {
      const tab = sender.tab;
      const pt = panelFor(tab);
      if (!tab?.url || !pt) throw new Error("This panel has expired.");
      if (!session) return { locked: true, site: pt.site, items: [] };
      await sync().catch(() => {});
      const list = matchesFor(tab.url).map((x) => summarize(x.rec, x.item));
      list.sort((x, y) => Number(x.archived) - Number(y.archived)); // archived last, otherwise most recently used first
      return { locked: false, site: pt.site, items: list };
    }
    case "fillFromPanel": {
      needUnlocked();
      const tab = sender.tab;
      const pt = panelFor(tab);
      if (!tab?.id || !tab.url || !pt) throw new Error("This panel has expired.");
      const rec = items.find((i) => i.id === msg.id);
      if (!rec) throw new Error("Item not found");
      await fillTab(tab.id, pt.frameId, pt.frameUrl, tab.url, rec);
      panelClosed.set(tab.id, pt.site);
      chrome.tabs.sendMessage(tab.id, { type: "hidePanel" } satisfies ContentCommand, { frameId: 0 });
      await touch();
      return null;
    }
    case "closePanel": {
      const tabId = sender.tab?.id;
      const pt = panelFor(sender.tab);
      if (tabId === undefined || !pt) return null;
      panelClosed.set(tabId, pt.site);
      // Closed: stay away from this site until the browser restarts. "Never": for good.
      const h = await siteHash(pt.site);
      await chrome.storage.session.set({ [PANEL_SNOOZE_KEY]: [...new Set([...(await panelSnoozed()), h])] });
      if (msg.never) {
        const s = await settings();
        await chrome.storage.local.set({ panelNever: [...new Set([...s.panelNever, h])] });
      }
      chrome.tabs.sendMessage(tabId, { type: "hidePanel" } satisfies ContentCommand, { frameId: 0 });
      return null;
    }
    case "scheduleClipboardClear":
      await chrome.alarms.create("clipboard", { delayInMinutes: CLIPBOARD_CLEAR_SECONDS / 60 });
      if (msg.id && session) markUsed(msg.id);
      return null;
    case "openAndFill": {
      needUnlocked();
      const rec = items.find((i) => i.id === msg.id);
      const p = rec && decrypt(rec);
      if (!p || p.type !== "login") throw new Error("Only logins can be opened and filled.");
      const raw = p.urls?.[0];
      if (!raw) throw new Error(`"${p.name}" has no website saved.`);
      const url = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(raw) ? raw : `https://${raw}`);
      if (url.protocol !== "https:" && url.protocol !== "http:") throw new Error("Only http and https websites can be opened.");
      const tab = await chrome.tabs.create({ url: url.href });
      if (tab.id !== undefined) openFill.set(tab.id, { itemId: rec!.id, until: Date.now() + 120_000 });
      await touch();
      return null;
    }
    case "openUnlock": {
      try {
        await chrome.action.openPopup();
      } catch {
        await chrome.windows.create({ url: chrome.runtime.getURL("popup.html"), type: "popup", width: 380, height: 580 });
      }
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
      if (msg.type === "dismissSave") {
        // "Not now": stop asking on this site until the browser restarts. "Never": stop for good.
        const h = await siteHash(p.site);
        const snoozed = ((await chrome.storage.session.get(SAVE_SNOOZE_KEY))[SAVE_SNOOZE_KEY] as string[] | undefined) ?? [];
        await chrome.storage.session.set({ [SAVE_SNOOZE_KEY]: [...new Set([...snoozed, h])] });
        if (msg.never) {
          const never = ((await chrome.storage.local.get("saveNever")).saveNever as string[] | undefined) ?? [];
          await chrome.storage.local.set({ saveNever: [...new Set([...never, h])] });
        }
      }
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
    case "trashItem": {
      needUnlocked();
      const rec = items.find((i) => i.id === msg.id);
      const ws = rec && session!.account.workspaces.find((w) => w.id === rec.workspace_id);
      if (!rec || !ws || !decrypt(rec)) throw new Error("Item not found");
      if (ws.role === "viewer") throw new Error(`You can only view "${ws.meta.name}".`);
      await api("DELETE", `/api/items/${rec.id}`);
      await sync(true);
      return null;
    }
    case "setArchived": {
      needUnlocked();
      const rec = items.find((i) => i.id === msg.id);
      const ws = rec && session!.account.workspaces.find((w) => w.id === rec.workspace_id);
      const p = rec && decrypt(rec);
      if (!rec || !ws || !p) throw new Error("Item not found");
      if (ws.role === "viewer") throw new Error(`You can only view "${ws.meta.name}".`);
      await api("PUT", `/api/items/${rec.id}`, { revision: rec.revision, ...encryptItem(ws, rec.id, { ...p, archived: msg.archived || undefined }, rec.wrapped_item_key) });
      await sync(true);
      return null;
    }
    case "addItem":
      needUnlocked();
      await addItem(msg.item, msg.workspaceId);
      await sync(true);
      return null;
    case "addLogin":
      needUnlocked();
      await addLogin(msg.name, msg.url, msg.username, msg.password, msg.workspaceId);
      await sync(true);
      return null;
    default:
      throw new Error(`Unsupported extension request "${(msg as { type?: string }).type ?? ""}". Reload the xVault extension in chrome://extensions.`);
  }
}

/** Create any item type from the popup. */
async function addItem(item: Item, workspaceId?: string) {
  if (!TEMPLATE_BY_TYPE[item.type]) throw new Error("Unknown item type.");
  if (!item.name?.trim()) throw new Error("Give the item a name.");
  const all = session!.account.workspaces;
  const ws = (workspaceId ? all.find((w) => w.id === workspaceId) : undefined) ?? all.find((w) => w.meta.kind === "personal") ?? all[0]!;
  if (ws.role === "viewer") throw new Error(`You can only view "${ws.meta.name}".`);
  const id = uuidv7();
  const clean: Item = { v: 2, type: item.type, name: item.name.trim(), fields: item.fields, urls: item.urls?.filter(Boolean), notes: item.notes || undefined, vault_only: item.vault_only || undefined };
  await api("POST", "/api/items", { id, workspace_id: ws.id, ...encryptItem(ws, id, clean) });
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
    case "forms": {
      if (session && sender.frameId === 0) {
        await sync().catch(() => {});
        const n = matchesFor(sender.tab?.url).length;
        chrome.action.setBadgeText({ tabId, text: n ? String(n) : "" });
        chrome.action.setBadgeBackgroundColor({ tabId, color: "#10b981" });
      }
      const site = siteOf(sender.tab?.url);
      if (msg.count > 0 && site && siteOf(sender.url) === site) {
        const had = panelTabs.get(tabId);
        const newPage = !had || had.site !== site || (sender.frameId === 0 && had.page !== msg.page);
        if (newPage) panelClosed.delete(tabId);
        if (had && had.site !== site) lastFill.delete(tabId);
        const frame = sender.frameId ?? 0;
        const appeared = msg.signIn && (newPage || !had?.signIn);
        const ended = !newPage && had?.frameId === frame && !!had.signIn && !msg.signIn;
        // Prefer a frame with a sign-in form, then the top frame, then the first same-site frame with fields.
        if (newPage || appeared || ended || (frame === 0 && (msg.signIn || !had?.signIn))) panelTabs.set(tabId, { frameId: sender.frameId ?? 0, frameUrl: sender.url ?? "", site, topUrl: sender.tab!.url!, page: sender.frameId === 0 ? msg.page : had?.page, signIn: msg.signIn });
        const of = openFill.get(tabId);
        if (of && session && of.until > Date.now()) {
          const rec = items.find((i) => i.id === of.itemId);
          // fillTab re-checks that the page and frame belong to the item's site; a redirect elsewhere fills nothing.
          if (rec) {
            const ok = await fillTab(tabId, sender.frameId ?? 0, sender.url ?? "", sender.tab!.url!, rec).then(() => true, () => false);
            if (ok) {
              openFill.delete(tabId);
              panelClosed.set(tabId, site);
              return null;
            }
          }
        }
        if (appeared) await maybeShowPanel(tabId);
        else if (ended) chrome.tabs.sendMessage(tabId, { type: "hidePanel" } satisfies ContentCommand, { frameId: 0 }).catch(() => {});
      } else if (msg.count === 0 && panelTabs.get(tabId)?.frameId === (sender.frameId ?? 0)) {
        panelTabs.delete(tabId);
        chrome.tabs.sendMessage(tabId, { type: "hidePanel" } satisfies ContentCommand, { frameId: 0 }).catch(() => {});
      }
      return null;
    }
    case "passwordStep": {
      const lf = lastFill.get(tabId);
      if (!session || !lf || lf.until < Date.now() || !sender.tab?.url || siteOf(sender.tab.url) !== lf.site || siteOf(sender.url) !== lf.site) return null;
      const rec = items.find((i) => i.id === lf.itemId);
      const p = rec && decrypt(rec);
      if (!p?.fields?.password) return null;
      lastFill.delete(tabId);
      await chrome.tabs.sendMessage(tabId, { type: "fill", password: p.fields.password } satisfies ContentCommand, { frameId: sender.frameId ?? 0 });
      return null;
    }
    case "openMenu":
      menuFrames.set(tabId, { frameId: sender.frameId ?? 0, frameUrl: sender.url ?? "" });
      return null;
    case "submitted": {
      if (!session || !sender.url || !sender.tab?.url) return null;
      if (siteOf(sender.url) !== siteOf(sender.tab.url)) return null;
      const site = siteOf(sender.url);
      if (!site || !msg.password) return null;
      {
        const h = await siteHash(site);
        const never = ((await chrome.storage.local.get("saveNever")).saveNever as string[] | undefined) ?? [];
        const snoozed = ((await chrome.storage.session.get(SAVE_SNOOZE_KEY))[SAVE_SNOOZE_KEY] as string[] | undefined) ?? [];
        if (never.includes(h) || snoozed.includes(h)) return null;
      }
      await sync().catch(() => {});
      // A "vault only" login for this site and username: stay quiet rather than offer a second copy.
      const hidden = items.some((rec) => {
        const ws = session!.account.workspaces.find((w) => w.id === rec.workspace_id);
        if (!ws) return false;
        try {
          const p = decryptItem(ws, rec);
          return !!p.vault_only && p.type === "login" && (p.fields?.username ?? "") === msg.username && (p.urls ?? []).some((u) => urlMatches(u, sender.url!));
        } catch {
          return false;
        }
      });
      if (hidden) return null;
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
  panelTabs.delete(tabId);
  panelClosed.delete(tabId);
  openFill.delete(tabId);
  lastFill.delete(tabId);
  pendingSaves.delete(tabId);
});

// First install: open the options page so people can enter their own server's address.
chrome.runtime.onInstalled.addListener(async ({ reason }) => {
  if (reason !== chrome.runtime.OnInstalledReason.INSTALL) return;
  const { serverUrl } = await chrome.storage.local.get("serverUrl");
  if (!serverUrl) chrome.runtime.openOptionsPage();
});
