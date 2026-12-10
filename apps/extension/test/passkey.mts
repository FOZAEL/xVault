// SPDX-License-Identifier: AGPL-3.0-only
// Passkey unlock in the extension, with Chrome's virtual authenticator (PRF on).
// The passkey is added in the web vault; the same tab then opens the extension's
// passkey window, so the same (virtual) security key answers both.
import { chromium } from "playwright";
import { cpSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { deriveLogin, type KdfParams } from "@xvault/crypto";

const BASE = process.env.XVAULT_URL ?? "http://localhost:8080";
const EMAIL = process.env.XV_EMAIL ?? "owner@example.com";
const PASSWORD = process.env.XV_PASSWORD;
if (!PASSWORD) throw new Error("set XV_PASSWORD");
const step = (s: string) => console.log("✓", s);
function assert(c: unknown, m: string): asserts c {
  if (!c) throw new Error("FAILED: " + m);
}

const dir = mkdtempSync(join(tmpdir(), "xv-ext-"));
cpSync(new URL("../dist", import.meta.url), dir, { recursive: true });
const m = JSON.parse(readFileSync(join(dir, "manifest.json"), "utf8"));
m.host_permissions = ["http://localhost/*"];
writeFileSync(join(dir, "manifest.json"), JSON.stringify(m));
const ctx = await chromium.launchPersistentContext(mkdtempSync(join(tmpdir(), "xv-prof-")), {
  channel: process.env.XV_CHANNEL ?? "chromium",
  headless: !process.env.HEADED,
  ignoreDefaultArgs: ["--disable-extensions"],
  args: ["--enable-unsafe-extension-debugging"],
});
let token = "";
try {
  const cdpB = await ctx.browser()!.newBrowserCDPSession();
  await cdpB.send("Extensions.loadUnpacked" as never, { path: dir } as never);
  let sw = ctx.serviceWorkers().find((w) => w.url().endsWith("/background.js"));
  sw ??= await ctx.waitForEvent("serviceworker", { predicate: (w) => w.url().endsWith("/background.js") });
  const extId = new URL(sw.url()).host;
  const opt = await ctx.newPage();
  await opt.goto(`chrome-extension://${extId}/options.html`);
  const send = (msg: unknown) => opt.evaluate((x) => chrome.runtime.sendMessage(x), msg) as Promise<{ ok: boolean; data?: any; error?: string }>;
  assert((await send({ type: "setServer", url: BASE })).ok, "setServer");
  step(`extension loaded and pointed at ${BASE}`);

  const p = await ctx.newPage();
  const cdp = await ctx.newCDPSession(p);
  await cdp.send("WebAuthn.enable");
  await cdp.send("WebAuthn.addVirtualAuthenticator", {
    options: { protocol: "ctap2", ctap2Version: "ctap2_1", transport: "usb", hasResidentKey: true, hasUserVerification: true, isUserVerified: true, hasPrf: true, automaticPresenceSimulation: true },
  });
  await p.goto(BASE);
  await p.getByLabel(/email/i).first().fill(EMAIL);
  await p.getByLabel(/master password/i).first().fill(PASSWORD);
  await p.getByRole("button", { name: /^Unlock$/ }).click();
  await p.getByRole("button", { name: "Security" }).click({ timeout: 60000 });
  await p.getByRole("tab", { name: "Passkeys" }).click();
  await p.getByRole("button", { name: "Add a passkey" }).click();
  await p.getByLabel("Name").fill("Extension test key");
  await p.getByLabel("Master password").fill(PASSWORD);
  await p.getByRole("button", { name: "Add passkey" }).click();
  await p.getByText("Extension test key").waitFor({ timeout: 30000 });
  step("passkey added in the web vault");

  assert((await send({ type: "status" })).data?.locked, "extension starts locked");
  await p.goto(`chrome-extension://${extId}/popup.html#passkey`);
  let unlocked = false;
  for (let i = 0; i < 100 && !unlocked; i++) {
    unlocked = (await send({ type: "status" })).data?.locked === false;
    if (!unlocked) await opt.waitForTimeout(200);
  }
  const err = await p.locator("text=/passkey|PRF|origin|rejected|not/i").allInnerTexts().catch(() => []);
  assert(unlocked, "extension unlocked with the passkey; page says: " + err.join(" | "));
  const list = await send({ type: "list" });
  assert(list.ok && list.data.all.length > 0, "items decrypted after passkey unlock");
  step(`extension unlocked with the passkey (${list.data.all.length} items)`);
} finally {
  // Remove the test passkey.
  try {
    const call = async (method: string, path: string, body?: unknown) => {
      const r = await fetch(BASE + path, { method, headers: { "Content-Type": "application/json", ...(token ? { Authorization: `Bearer ${token}` } : {}) }, body: body ? JSON.stringify(body) : undefined });
      return r.status === 204 ? null : r.json();
    };
    const pre = (await call("POST", "/api/accounts/prelogin", { email: EMAIL })) as { kdf: KdfParams; salt: string };
    const keys = await deriveLogin(PASSWORD, pre.salt, pre.kdf);
    token = ((await call("POST", "/api/accounts/login", { email: EMAIL, auth_key: keys.authKey })) as { token: string }).token;
    const pks = (await call("GET", "/api/passkeys")) as { passkeys: { id: string; name: string }[] };
    for (const pk of pks.passkeys.filter((x) => x.name === "Extension test key")) await call("DELETE", `/api/passkeys/${pk.id}`);
  } catch (e) {
    console.error("cleanup:", e);
  }
  await ctx.close();
}
console.log("Passkey checks passed.");
