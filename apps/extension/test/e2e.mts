// SPDX-License-Identifier: AGPL-3.0-only
// Extension end-to-end test: loads dist/ into Playwright's Chromium, connects to a
// running local server, unlocks, fills a login from the in-page menu and saves a
// changed password from the save prompt.
//   XVAULT_URL=http://localhost:8080 XV_EMAIL=... XV_PASSWORD=... pnpm --filter @xvault/extension test:e2e
import { chromium, type Frame } from "playwright";
import { cpSync, mkdtempSync, readFileSync, writeFileSync, rmSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  deriveLogin, unlockWithWrapKey, encryptItem, decryptItem, uuidv7, type AccountBundle, type ItemRecord, type KdfParams,
} from "@xvault/crypto";

const BASE = process.env.XVAULT_URL ?? "http://localhost:8080";
const EMAIL = process.env.XV_EMAIL ?? "owner@example.com";
const PASSWORD = process.env.XV_PASSWORD;
const SHOTS = process.env.XV_SHOTS; // optional folder for screenshots
if (!PASSWORD) throw new Error("set XV_PASSWORD");
const step = (s: string) => console.log("✓", s);
function assert(c: unknown, m: string): asserts c {
  if (!c) throw new Error("FAILED: " + m);
}

// --- seed a login for the test page through the API --------------------------
async function call<T>(method: string, path: string, body?: unknown, token?: string): Promise<T> {
  const r = await fetch(BASE + path, { method, headers: { "Content-Type": "application/json", ...(token ? { Authorization: `Bearer ${token}` } : {}) }, body: body ? JSON.stringify(body) : undefined });
  const d = r.status === 204 ? null : await r.json();
  if (!r.ok) throw new Error(`${path}: ${r.status} ${JSON.stringify(d)}`);
  return d as T;
}
const pre = await call<{ kdf: KdfParams; salt: string }>("POST", "/api/accounts/prelogin", { email: EMAIL });
const keys = await deriveLogin(PASSWORD, pre.salt, pre.kdf);
const login = await call<{ token: string; account: AccountBundle }>("POST", "/api/accounts/login", { email: EMAIL, auth_key: keys.authKey });
const acct = unlockWithWrapKey(login.account, keys.wrapKey);
const ws = acct.workspaces.find((w) => w.meta.kind === "personal")!;
const PAGE_PORT = 5179;
const PAGE = `http://127.0.0.1:${PAGE_PORT}`;
const itemId = uuidv7();
const user = `ext-${Date.now()}@example.test`;
await call("POST", "/api/items", { id: itemId, workspace_id: ws.id, ...encryptItem(ws, itemId, { v: 2, type: "login", name: "Test site", fields: { username: user, password: "old-password-1" }, urls: [PAGE] }) }, login.token);
step("seeded a login for the test page");

// --- a login page ------------------------------------------------------------------
const html = `<!doctype html><title>Login</title><form id=f onsubmit="event.preventDefault();document.title='submitted'">
<input id=u name=username autocomplete=username style="width:260px;height:30px"><br><br>
<input id=p name=password type=password autocomplete=current-password style="width:260px;height:30px"><br><br>
<button id=go>Sign in</button></form>`;
const srv = createServer((_, res) => res.writeHead(200, { "Content-Type": "text/html" }).end(html)).listen(PAGE_PORT);

// --- load the extension (test copy grants the local server origin up front) ---------
const dir = mkdtempSync(join(tmpdir(), "xv-ext-"));
cpSync(new URL("../dist", import.meta.url), dir, { recursive: true });
const m = JSON.parse(readFileSync(join(dir, "manifest.json"), "utf8"));
m.host_permissions = ["http://localhost/*"];
m.permissions = [...m.permissions, "privacy"]; // granted up front: tests cannot click Chrome's permission prompt
writeFileSync(join(dir, "manifest.json"), JSON.stringify(m));
const profile = mkdtempSync(join(tmpdir(), "xv-prof-"));
// Branded Chrome (137+) ignores --load-extension; load through CDP instead, which
// also works with Playwright's Chromium. XV_CHANNEL=chrome uses the installed Chrome.
const ctx = await chromium.launchPersistentContext(profile, {
  channel: process.env.XV_CHANNEL ?? "chromium",
  headless: process.env.HEADED ? false : true,
  ignoreDefaultArgs: ["--disable-extensions"],
  args: ["--enable-unsafe-extension-debugging"],
});
try {
  const cdp = await ctx.browser()!.newBrowserCDPSession();
  await cdp.send("Extensions.loadUnpacked" as never, { path: dir } as never);
  let sw = ctx.serviceWorkers().find((w) => w.url().endsWith("/background.js"));
  sw ??= await ctx.waitForEvent("serviceworker", { predicate: (w) => w.url().endsWith("/background.js") });
  const extId = new URL(sw.url()).host;
  step(`extension loaded (${extId})`);

  const opt = await ctx.newPage();
  await opt.goto(`chrome-extension://${extId}/options.html`);
  const send = (msg: unknown) => opt.evaluate((m) => chrome.runtime.sendMessage(m), msg) as Promise<{ ok: boolean; data?: any; error?: string }>;
  const set = await send({ type: "setServer", url: BASE });
  assert(set.ok, "setServer: " + set.error);
  const bad = await send({ type: "setServer", url: "http://example.com" });
  assert(!bad.ok, "plain http to a remote host must be refused");
  step("server configured, http to non-local hosts refused");

  await opt.reload();
  await opt.getByRole("button", { name: "Turn off browser password saving" }).click();
  await opt.getByText(/^Turned off/).waitFor();
  const saving = await sw.evaluate(() => chrome.privacy.services.passwordSavingEnabled.get({}));
  assert(saving.value === false, "browser password saving turned off");
  await opt.getByRole("button", { name: "Turn it back on" }).click();
  await opt.getByRole("button", { name: "Turn off browser password saving" }).waitFor();
  await sw.evaluate(() => chrome.storage.local.remove("browserPmHintDismissed"));
  step("options page turns the browser's password saving off and back on");

  const popup = await ctx.newPage();
  await popup.setViewportSize({ width: 360, height: 520 });
  await popup.goto(`chrome-extension://${extId}/popup.html`);
  await popup.getByLabel("Email").fill(EMAIL);
  await popup.getByLabel("Master password").fill(PASSWORD);
  await popup.getByRole("button", { name: "Unlock" }).click();
  await popup.getByPlaceholder("Search vault").waitFor({ timeout: 60_000 });
  await popup.getByText("Test site").first().waitFor();
  step("unlocked from the popup, items listed");
  if (SHOTS) await popup.screenshot({ path: join(SHOTS, "popup.png") });

  // Workspace switcher: shown when there is more than one workspace.
  if (acct.workspaces.length > 1) {
    const other = acct.workspaces.find((w) => w.id !== ws.id)!;
    await popup.getByRole("button", { name: "All workspaces" }).click();
    if (SHOTS) await popup.screenshot({ path: join(SHOTS, "popup-workspaces.png") });
    await popup.getByRole("option", { name: other.meta.name }).click();
    await popup.waitForTimeout(200);
    assert((await popup.getByText("Test site").count()) === 0, "other workspace hides personal items");
    await popup.getByRole("button", { name: other.meta.name }).click();
    await popup.getByRole("option", { name: "All workspaces" }).click();
    await popup.getByText("Test site").first().waitFor();
    step("workspace switcher filters the popup");
  }

  const st = await send({ type: "status" });
  assert(st.ok && !st.data.locked, "status unlocked");
  const stored = await sw.evaluate(() => chrome.storage.local.get(null));
  assert(!JSON.stringify(stored).includes("old-password-1") && !("xv.session" in stored), "nothing decrypted in storage.local");
  step("no secrets in chrome.storage.local");

  // In-page menu fill.
  const page = await ctx.newPage();
  await page.goto(PAGE);
  await page.click("#u");
  const box = (await page.locator("#u").boundingBox())!;
  await page.mouse.click(box.x + box.width - 14, box.y + box.height / 2); // the xVault button
  let menu: Frame | undefined;
  for (let i = 0; i < 50 && !menu; i++) {
    menu = page.frames().find((f) => f.url().includes("frame.html"));
    if (!menu) await page.waitForTimeout(100);
  }
  assert(menu, "menu iframe opened");
  if (SHOTS) {
    await menu.getByText("Test site").waitFor();
    await page.screenshot({ path: join(SHOTS, "menu.png"), clip: { x: 0, y: 0, width: 420, height: 320 } });
  }
  await menu.getByText("Test site").click();
  await page.waitForFunction(() => (document.querySelector("#p") as HTMLInputElement).value !== "");
  assert((await page.inputValue("#u")) === user, "username filled");
  assert((await page.inputValue("#p")) === "old-password-1", "password filled");
  step("filled from the in-page menu");

  // Changed password -> save prompt -> update.
  await page.fill("#p", "new-password-2");
  await page.click("#go");
  let save: Frame | undefined;
  for (let i = 0; i < 50 && !save; i++) {
    save = page.frames().find((f) => f.url().includes("frame.html#save"));
    if (!save) await page.waitForTimeout(100);
  }
  assert(save, "save prompt shown");
  if (SHOTS) {
    await save.getByRole("button", { name: "Update" }).waitFor();
    await page.screenshot({ path: join(SHOTS, "save.png") });
  }
  // The prompt removes its own frame on success, which can leave a normal click waiting on a detached frame.
  await save.getByRole("button", { name: "Update" }).dispatchEvent("click");
  let updated = "";
  for (let i = 0; i < 50 && updated !== "new-password-2"; i++) {
    await page.waitForTimeout(200);
    const sync = await call<{ items: ItemRecord[] }>("GET", "/api/sync", undefined, login.token);
    const rec = sync.items.find((x) => x.id === itemId)!;
    const item = decryptItem(ws, rec);
    updated = item.fields?.password ?? "";
    if (updated === "new-password-2") assert(item.password_history?.[0]?.password === "old-password-1", "old password kept in history");
  }
  assert(updated === "new-password-2", "password updated on the server");
  step("save prompt updated the password (old one kept in history)");

  // Lock wipes the session.
  await send({ type: "lock" });
  const after = await send({ type: "status" });
  assert(after.data.locked, "locked");
  const sess = await sw.evaluate(() => chrome.storage.session.get(null));
  assert(Object.keys(sess).length === 0, "session storage cleared");
  step("lock clears the session");

  // A locked menu shows no items.
  await page.reload();
  await page.click("#u");
  await page.mouse.click(box.x + box.width - 14, box.y + box.height / 2);
  await page.waitForTimeout(800);
  const m2 = page.frames().find((f) => f.url().includes("frame.html#menu"));
  assert(m2 && (await m2.getByText("Vault locked").count()) === 1, "locked menu");
  step("menu shows locked state when locked");
  console.log("\nAll extension checks passed.");
} finally {
  await call("DELETE", `/api/items/${itemId}`, undefined, login.token).catch(() => {});
  await call("DELETE", `/api/items/${itemId}/permanent`, undefined, login.token).catch(() => {});
  await ctx.close();
  srv.close();
  rmSync(dir, { recursive: true, force: true });
  rmSync(profile, { recursive: true, force: true });
}
