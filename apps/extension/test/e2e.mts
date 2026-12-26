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
const createdIds: string[] = [];
const PAGE = `http://127.0.0.1:${PAGE_PORT}`;
const LOCAL = `http://localhost:${PAGE_PORT}`; // a second site, for closing the panel
const itemId = uuidv7();
const user = `ext-${Date.now()}@example.test`;
await call("POST", "/api/items", { id: itemId, workspace_id: ws.id, ...encryptItem(ws, itemId, { v: 2, type: "login", name: "Test site", fields: { username: user, password: "old-password-1" }, urls: [PAGE, LOCAL] }) }, login.token);
const hiddenId = uuidv7();
await call("POST", "/api/items", { id: hiddenId, workspace_id: ws.id, ...encryptItem(ws, hiddenId, { v: 2, type: "login", name: "Hidden site", vault_only: true, fields: { username: "hidden@example.test", password: "hidden-pw" }, urls: [PAGE] }) }, login.token);
const archivedId = uuidv7();
await call("POST", "/api/items", { id: archivedId, workspace_id: ws.id, ...encryptItem(ws, archivedId, { v: 2, type: "login", name: "Archived site", archived: true, fields: { username: "old@example.test", password: "old-pw" }, urls: [PAGE] }) }, login.token);
step("seeded a login for the test page (and a vault-only and an archived one)");

// --- a login page ------------------------------------------------------------------
const html = `<!doctype html><title>Login</title><form id=f onsubmit="event.preventDefault();document.title='submitted'">
<input id=u name=username autocomplete=username style="width:260px;height:30px"><br><br>
<input id=p name=password type=password autocomplete=current-password style="width:260px;height:30px"><br><br>
<button id=go>Sign in</button></form>`;
// Like x.com: a username-first step in a modal dialog over a page that has its own (covered) login form.
const modalHtml = `<!doctype html><title>Modal login</title><style>#ov{position:fixed;inset:0;background:rgba(0,0,0,.5);display:grid;place-items:center}#dlg{background:#fff;padding:24px;width:320px}</style>
<form id=bg><input id=bgu name=username autocomplete=username style="width:260px;height:30px"><input id=bgp type=password style="width:260px;height:30px"></form>
<div id=ov><div id=dlg role=dialog aria-modal=true><div id=step><input id=mu name=text autocomplete=username style="width:260px;height:30px"><button id=next type=button>Next</button></div></div></div>
<script>document.getElementById("next").onclick=()=>{document.getElementById("step").innerHTML='<input id=mp type=password name=password autocomplete=current-password style="width:260px;height:30px">';};</script>`;
// Pages with inputs where the panel must stay away.
const f = (inner: string) => `<!doctype html><title>Page</title>${inner}`;
const quiet: Record<string, string> = {
  "/home": f('<h1>Dashboard</h1><form><input name=email type=email style="width:260px;height:30px"><button>Subscribe</button></form>'),
  "/settings/profile": f('<form><input name=username autocomplete=username style="width:260px;height:30px"><input name=password type=password style="width:260px;height:30px"><button>Save</button></form>'),
  "/change": f('<form><input type=password name=a style="width:260px;height:30px"><input type=password name=b style="width:260px;height:30px"><button>Change password</button></form>'),
  "/signed-in": f('<a href="/logout">Log out</a><form><input name=username autocomplete=username style="width:260px;height:30px"><input name=password type=password style="width:260px;height:30px"><button>Go</button></form>'),
};
const loud: Record<string, string> = {
  "/start": f('<form><h1>Sign in</h1><input name=email type=email style="width:260px;height:30px"><button>Continue</button></form>'),
  // Single-page app: signing in swaps the form for a page that has inputs of its own.
  "/spa": f('<div id=app><form><input name=username autocomplete=username style="width:260px;height:30px"><input name=password type=password style="width:260px;height:30px"></form></div><button id=in onclick="app.innerHTML=\'<form><input name=email type=email style=width:260px;height:30px><button>Invite</button></form>\'">x</button>'),
};
const srv = createServer((req, res) => res.writeHead(200, { "Content-Type": "text/html" }).end(req.url?.startsWith("/modal") ? modalHtml : quiet[req.url ?? ""] ?? loud[req.url ?? ""] ?? html)).listen(PAGE_PORT);
async function frameOf(p: import("playwright").Page, hash: string) {
  for (let i = 0; i < 60; i++) {
    const f = p.frames().find((x) => x.url().includes("frame.html" + hash));
    if (f) return f;
    await p.waitForTimeout(100);
  }
  return undefined;
}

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
  await popup.getByRole("button", { name: "Unlock", exact: true }).click();
  await popup.getByPlaceholder("Search vault").waitFor({ timeout: 60_000 });
  await popup.getByText("Test site").first().waitFor();
  step("unlocked from the popup, items listed");
  assert((await popup.getByText("Hidden site").count()) === 0, "vault-only item hidden from the extension");
  step("vault-only items are not shown in the extension");
  assert((await popup.getByText("Archived site").count()) === 0, "archived item left out of the list");
  await popup.getByPlaceholder("Search vault").fill("Archived site");
  await popup.getByText("Archived site").first().waitFor();
  await popup.getByPlaceholder("Search vault").fill("");
  step("archived items: out of the list, found by search");

  // Any item type can be created from the popup.
  await popup.getByRole("button", { name: "Add item" }).click();
  await popup.getByRole("button", { name: "API key" }).click();
  const apiName = `Popup API key ${Date.now()}`;
  await popup.getByLabel("Name").fill(apiName);
  await popup.getByLabel("Key ID").fill("AKIA-TEST");
  await popup.getByLabel("Secret", { exact: true }).fill("s3cr3t-value");
  await popup.getByRole("button", { name: /^Save to/ }).click();
  await popup.getByText(apiName).first().waitFor();
  {
    const sync = await call<{ items: ItemRecord[] }>("GET", "/api/sync", undefined, login.token);
    const rec = sync.items.find((r) => { try { return decryptItem(ws, r).name === apiName; } catch { return false; } });
    assert(rec && decryptItem(ws, rec).fields?.secret === "s3cr3t-value", "API key saved with its secret");
    createdIds.push(rec.id);
  }
  step("popup creates other item types (API key)");

  // Deleting needs a full slide: a click does nothing, dragging all the way moves it to trash.
  await popup.getByText(apiName).first().click();
  await popup.getByRole("button", { name: "Move to trash" }).click();
  const slider = popup.getByRole("slider", { name: "Slide to move to trash" });
  await slider.click();
  await popup.waitForTimeout(400);
  assert((await slider.count()) === 1, "a click alone does not delete");
  const sb = (await slider.boundingBox())!;
  const track = (await slider.locator("..").boundingBox())!;
  await popup.mouse.move(sb.x + sb.width / 2, sb.y + sb.height / 2);
  await popup.mouse.down();
  await popup.mouse.move(track.x + track.width + 20, sb.y + sb.height / 2, { steps: 12 });
  await popup.mouse.up();
  await popup.getByPlaceholder("Search vault").waitFor();
  {
    const sync = await call<{ items: ItemRecord[] }>("GET", "/api/sync", undefined, login.token);
    assert(!!sync.items.find((r) => r.id === createdIds[0])?.deleted_at, "slid item moved to trash");
  }
  step("slide to confirm: a click does nothing, a full slide moves the item to trash");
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

  // Open and fill: the popup opens the saved site in a new tab and fills its login form.
  {
    const pop = await ctx.newPage();
    await pop.goto(`chrome-extension://${extId}/popup.html`);
    const opened = ctx.waitForEvent("page");
    await pop.getByRole("button", { name: "Open Test site and fill" }).first().click();
    const site = await opened;
    await site.waitForLoadState();
    await site.waitForFunction(() => (document.querySelector("#p") as HTMLInputElement)?.value !== "", undefined, { timeout: 10000 });
    assert((await site.inputValue("#u")) === user, "open-and-fill filled the username");
    await site.close();
    step("open and fill: opens the site and fills the login");
  }

  // Login-page panel: appears on its own when the site has a saved login, and fills.
  {
    const p2 = await ctx.newPage();
    await p2.goto(PAGE);
    const panel = await frameOf(p2, "#panel");
    assert(panel, "panel shown on a login page with a saved login");
    await panel.getByText("Archived site").waitFor();
    if (SHOTS) {
      await panel.getByText("Test site").waitFor();
      await p2.screenshot({ path: join(SHOTS, "panel.png"), clip: { x: 860, y: 0, width: 420, height: 180 } });
    }
    await panel.getByRole("button", { name: "Fill" }).first().dispatchEvent("click");
    await p2.waitForFunction(() => (document.querySelector("#p") as HTMLInputElement).value !== "");
    assert((await p2.inputValue("#u")) === user, "panel filled the username");
    step("login panel appears and fills");

    // Modal, username-first flow: fill the dialog, never the covered form behind it; password follows on step 2.
    await p2.goto(PAGE + "/modal");
    const mpanel = await frameOf(p2, "#panel");
    assert(mpanel, "panel shown on the username step");
    await mpanel.getByRole("button", { name: "Fill" }).first().dispatchEvent("click");
    await p2.waitForFunction(() => (document.querySelector("#mu") as HTMLInputElement)?.value !== "");
    assert((await p2.inputValue("#mu")) === user, "dialog username filled");
    assert((await p2.inputValue("#bgu")) === "" && (await p2.inputValue("#bgp")) === "", "covered form left alone");
    await p2.click("#next");
    await p2.waitForFunction(() => (document.querySelector("#mp") as HTMLInputElement)?.value !== "", undefined, { timeout: 5000 });
    assert((await p2.inputValue("#mp")) === "old-password-1", "password filled on the next step");
    assert((await p2.inputValue("#bgp")) === "", "covered password left alone");
    step("modal username-first login: fills the dialog, then the password step");
    await p2.close();
  }

  // The panel stays away from pages that merely have inputs, and remembers being closed.
  {
    const p4 = await ctx.newPage();
    const shown = () => p4.frames().some((x) => x.url().includes("frame.html#panel"));
    for (const path of Object.keys(quiet)) {
      await p4.goto(PAGE + path);
      await p4.waitForTimeout(1200);
      assert(!shown(), `no panel on ${path}`);
    }
    step("no panel on newsletter, profile, change-password and signed-in pages");
    await p4.goto(PAGE + "/start");
    assert(await frameOf(p4, "#panel"), "panel shown on an email-first sign-in step");
    await p4.goto(PAGE + "/spa");
    assert(await frameOf(p4, "#panel"), "panel shown on the single-page login");
    await p4.click("#in");
    await p4.waitForTimeout(1200);
    assert(!shown(), "panel gone once signed in without a page load");
    step("panel on an email-first step; leaves after a single-page sign-in");
    await p4.goto(LOCAL);
    const cp = await frameOf(p4, "#panel");
    assert(cp, "panel shown on the second site");
    await cp.getByRole("button", { name: "Never on this site" }).waitFor();
    await cp.getByRole("button", { name: "Close" }).dispatchEvent("click").catch((e: Error) => {
      if (!/detached/i.test(e.message)) throw e;
    });
    await p4.waitForTimeout(500);
    await p4.goto(LOCAL + "/again");
    await p4.waitForTimeout(1200);
    assert(!shown(), "closed panel stays closed on that site");
    await p4.goto(PAGE);
    assert(await frameOf(p4, "#panel"), "other sites still get the panel");
    await p4.close();
    step("closing the panel is remembered for that site only");
  }

  // In-page menu fill.
  const page = await ctx.newPage();
  await page.goto(PAGE);
  await page.click("#u");
  const box = (await page.locator("#u").boundingBox())!;
  await page.mouse.click(box.x + box.width - 14, box.y + box.height / 2); // the xVault button
  let menu: Frame | undefined;
  for (let i = 0; i < 50 && !menu; i++) {
    menu = page.frames().find((f) => f.url().includes("frame.html#menu"));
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
  await save.getByRole("button", { name: "Update" }).dispatchEvent("click").catch((e: Error) => {
    if (!/detached/i.test(e.message)) throw e; // the click landed and the prompt closed itself first
  });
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

  // "Never for this site" stops the prompt for good.
  await page.fill("#p", "another-password-3");
  await page.click("#go");
  const save2 = await frameOf(page, "#save");
  assert(save2, "prompt shown for a changed password");
  await save2.getByRole("button", { name: "Never for this site" }).dispatchEvent("click").catch((e: Error) => {
    if (!/detached/i.test(e.message)) throw e;
  });
  await page.waitForTimeout(500);
  await page.fill("#p", "yet-another-4");
  await page.click("#go");
  await page.waitForTimeout(1500);
  assert(!page.frames().some((fr) => fr.url().includes("frame.html#save")), "no prompt after Never");
  step("save prompt: Never for this site is remembered");

  // Lock wipes the session.
  await send({ type: "lock" });
  const after = await send({ type: "status" });
  assert(after.data.locked, "locked");
  const sess = await sw.evaluate(() => chrome.storage.session.get(null));
  assert(Object.keys(sess).every((k) => k === "xv.sites" || k === "xv.panelSnoozed" || k === "xv.saveSnoozed"), "keys wiped from session storage (only site hashes kept)");
  step("lock clears the session");

  // Locked: the panel still appears on a site with a saved login and offers Unlock.
  {
    const p3 = await ctx.newPage();
    await p3.goto(PAGE);
    const lp = await frameOf(p3, "#panel");
    assert(lp && (await lp.getByText("Log in with xVault").count()) === 1, "locked panel offers unlock");
    if (SHOTS) await p3.screenshot({ path: join(SHOTS, "panel-locked.png"), clip: { x: 860, y: 0, width: 420, height: 180 } });
    await p3.close();
    step("locked panel offers Unlock");
  }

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
  for (const id of [itemId, hiddenId, archivedId, ...createdIds]) {
    await call("DELETE", `/api/items/${id}`, undefined, login.token).catch(() => {});
    await call("DELETE", `/api/items/${id}/permanent`, undefined, login.token).catch(() => {});
  }
  await ctx.close();
  srv.close();
  rmSync(dir, { recursive: true, force: true });
  rmSync(profile, { recursive: true, force: true });
}
