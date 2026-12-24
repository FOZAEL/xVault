// SPDX-License-Identifier: AGPL-3.0-only
// Send links end to end: made in the web vault and in the extension, opened by
// a recipient in a separate browser profile that never signed in.
import { chromium } from "playwright";
import { createHash, randomBytes } from "node:crypto";
import { cpSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { deriveSendKeys, parseSendHash } from "@xvault/crypto";

const BASE = process.env.XVAULT_URL ?? "http://localhost:8080";
const EMAIL = process.env.XV_EMAIL ?? "owner@example.com";
const PASSWORD = process.env.XV_PASSWORD;
const SHOTS = process.env.XV_SHOTS;
if (!PASSWORD) throw new Error("set XV_PASSWORD");
const step = (s: string) => console.log("✓", s);
function assert(c: unknown, m: string): asserts c {
  if (!c) throw new Error("FAILED: " + m);
}
const sha = (b: Uint8Array) => createHash("sha256").update(b).digest("hex");

const dir = mkdtempSync(join(tmpdir(), "xv-ext-"));
cpSync(new URL("../dist", import.meta.url), dir, { recursive: true });
const m = JSON.parse(readFileSync(join(dir, "manifest.json"), "utf8"));
m.host_permissions = ["http://localhost/*"];
writeFileSync(join(dir, "manifest.json"), JSON.stringify(m));
const channel = process.env.XV_CHANNEL ?? "chromium";
const ctx = await chromium.launchPersistentContext(mkdtempSync(join(tmpdir(), "xv-prof-")), {
  channel, headless: !process.env.HEADED, ignoreDefaultArgs: ["--disable-extensions"], args: ["--enable-unsafe-extension-debugging"], viewport: { width: 1200, height: 860 },
});
const other = await chromium.launch({ channel, headless: !process.env.HEADED });
try {
  const p = await ctx.newPage();
  await p.goto(BASE);
  await p.getByLabel(/email/i).first().fill(EMAIL);
  await p.getByLabel(/master password/i).first().fill(PASSWORD);
  await p.getByRole("button", { name: /^Unlock$/ }).click();
  await p.getByRole("button", { name: "Send", exact: true }).click({ timeout: 60000 });
  const dlg = p.getByRole("dialog");
  const start = () => p.getByRole("button", { name: "New send" }).click();
  const finish = async () => {
    await dlg.getByRole("button", { name: "Create link" }).click();
    const link = await p.getByLabel("Send link").inputValue({ timeout: 60000 });
    if (SHOTS) await p.screenshot({ path: join(SHOTS, "send-link.png") });
    await dlg.getByRole("button", { name: "Done" }).click();
    return link;
  };
  const row = (name: string) => p.getByTestId("send-row").filter({ hasText: name });
  /** A recipient: their own context, and every URL the browser asked for. */
  const visit = async (link: string) => {
    const c = await other.newContext({ acceptDownloads: true, viewport: { width: 900, height: 700 } });
    const q = await c.newPage();
    const urls: string[] = [];
    const bodies: string[] = [];
    q.on("request", (r) => (urls.push(r.url()), bodies.push(r.postData() ?? "")));
    await q.goto(link);
    return { q, urls, bodies, close: () => c.close() };
  };
  const post = (path: string, body: unknown) => fetch(BASE + path, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });

  // One-time text, covered.
  await start();
  await dlg.getByLabel("Text", { exact: true }).fill("correct horse\nbattery staple");
  await dlg.getByLabel(/Keep the text covered/).check();
  await dlg.getByLabel(/^Name/).fill("Wi-Fi at home");
  await dlg.getByLabel(/^View limit/).fill("1");
  if (SHOTS) await p.screenshot({ path: join(SHOTS, "send-new.png") });
  const once = await finish();
  const parsed = parseSendHash(new URL(once).hash)!;
  const secret = once.split("/").pop()!;
  assert((await post(`/api/sends/${parsed.id}/open`, { access_key: randomBytes(32).toString("base64url") })).status === 403, "an id without the key is refused");
  {
    const { q, urls, bodies, close } = await visit(once);
    await q.getByText("Someone sent you a message").waitFor();
    await q.getByRole("button", { name: "Open" }).click();
    await q.getByText("Wi-Fi at home").waitFor();
    assert(!(await q.getByTestId("send-text").innerText()).includes("horse"), "covered text is not on the page at first");
    await q.getByRole("button", { name: "Show" }).click();
    assert((await q.getByTestId("send-text").innerText()) === "correct horse\nbattery staple", "recipient reads the text");
    await q.getByText(/last time this link could be opened/).waitFor();
    if (SHOTS) await q.screenshot({ path: join(SHOTS, "send-open.png") });
    assert(![...urls.map((u) => u.split("#")[0]), ...bodies].some((u) => u!.includes(secret)), "the link's key never leaves the browser");
    await close();
  }
  {
    const { q, close } = await visit(once);
    await q.getByText("This link is no longer available").waitFor();
    await close();
  }
  step("a one-time text opens once, wrong keys do not use it up, and its key never reaches the server");

  // Password.
  await start();
  await dlg.getByLabel("Text", { exact: true }).fill("behind a password");
  await dlg.getByLabel(/^Name/).fill("Locked note");
  await dlg.getByLabel(/^Password/).fill("open sesame");
  const locked = await finish();
  {
    const { q, close } = await visit(locked);
    await q.getByLabel("Password").fill("wrong");
    await q.getByRole("button", { name: "Open" }).click();
    await q.getByText("Wrong password.").waitFor({ timeout: 30000 });
    if (SHOTS) await q.screenshot({ path: join(SHOTS, "send-password.png") });
    await q.getByLabel("Password").fill("open sesame");
    await q.getByRole("button", { name: "Open" }).click();
    await q.getByText("behind a password").waitFor({ timeout: 30000 });
    await close();
  }
  step("a password is asked for and checked");

  // Pause, resume, delete.
  await row("Locked note").getByRole("button", { name: "Pause the link" }).click();
  await row("Locked note").getByText("Paused").waitFor();
  {
    const { q, close } = await visit(locked);
    await q.getByText("This link is no longer available").waitFor();
    await close();
  }
  await row("Locked note").getByRole("button", { name: "Turn the link back on" }).click();
  await row("Locked note").getByText("Active").waitFor();
  await row("Locked note").getByRole("button", { name: "Delete send" }).click();
  await dlg.getByRole("slider").press("End");
  await row("Locked note").waitFor({ state: "detached" });
  const lk = parseSendHash(new URL(locked).hash)!;
  assert((await post(`/api/sends/${lk.id}/open`, { access_key: (await deriveSendKeys(lk.secret, "open sesame")).accessKey })).status === 404, "a deleted send is gone");
  step("a send can be paused, resumed and deleted");

  // A file over 4 MB (the limit for ordinary requests), one download.
  const file = randomBytes(6 * 1024 * 1024 + 123);
  await start();
  await dlg.getByRole("button", { name: "File" }).click();
  await dlg.locator("input[type=file]").setInputFiles({ name: "photo ünï.bin", mimeType: "application/octet-stream", buffer: file });
  await dlg.getByLabel(/^Download limit/).fill("1");
  const flink = await finish();
  {
    const { q, close } = await visit(flink);
    await q.getByText("Someone sent you a file").waitFor();
    await q.getByRole("button", { name: "Open" }).click();
    await q.getByText("6.0 MB").waitFor();
    const [d] = await Promise.all([q.waitForEvent("download"), q.getByRole("button", { name: "Download" }).click()]);
    assert(d.suggestedFilename() === "photo ünï.bin", "file name: " + d.suggestedFilename());
    assert(sha(readFileSync((await d.path())!)) === sha(file), "the file arrives unchanged");
    await q.getByText(/last download this link allowed/).waitFor();
    await close();
    const again = await visit(flink);
    await again.q.getByText("This link is no longer available").waitFor();
    await again.close();
  }
  step("a 6 MB file arrives unchanged, once");

  // Cut-off link.
  {
    const { q, close } = await visit(flink.slice(0, -5));
    await q.getByText("This link is not complete").waitFor();
    await close();
  }
  step("a cut-off link says so");

  // Extension.
  const cdp = await ctx.browser()!.newBrowserCDPSession();
  await cdp.send("Extensions.loadUnpacked" as never, { path: dir } as never);
  let sw = ctx.serviceWorkers().find((w) => w.url().endsWith("/background.js"));
  sw ??= await ctx.waitForEvent("serviceworker", { predicate: (w) => w.url().endsWith("/background.js") });
  const ext = `chrome-extension://${new URL(sw.url()).host}`;
  const x = await ctx.newPage();
  await x.setViewportSize({ width: 360, height: 520 });
  await x.goto(`${ext}/options.html`);
  const msg = (v: unknown) => x.evaluate((y) => chrome.runtime.sendMessage(y), v) as Promise<{ ok: boolean; error?: string }>;
  assert((await msg({ type: "setServer", url: BASE })).ok, "setServer");
  const un = await msg({ type: "unlock", email: EMAIL, password: PASSWORD });
  assert(un.ok, "unlock: " + un.error);
  await x.goto(`${ext}/popup.html`);
  await x.getByRole("button", { name: "Send text by link" }).click();
  await x.getByLabel("Text", { exact: true }).fill("from the extension");
  await x.getByLabel(/only once/).check();
  if (SHOTS) await x.screenshot({ path: join(SHOTS, "send-popup.png") });
  await x.getByRole("button", { name: "Create link" }).click();
  const elink = await x.getByTestId("send-link").innerText();
  {
    const { q, close } = await visit(elink);
    await q.getByRole("button", { name: "Open" }).click();
    await q.getByText("from the extension").waitFor();
    await close();
  }
  step("a text send made in the extension opens");

  // The sender's list and activity log.
  await p.getByRole("button", { name: "Back to vault" }).click();
  await p.getByRole("button", { name: "Send", exact: true }).click();
  await row("Wi-Fi at home").getByText("View limit reached").waitFor();
  await row("photo").getByText("1 of 1 downloads").waitFor();
  if (SHOTS) await p.screenshot({ path: join(SHOTS, "send-list.png") });
  await p.getByRole("button", { name: "Security" }).click();
  await p.getByText("Send link opened").first().waitFor();
  step("the sender sees view counts and the activity log shows each opening");

  await p.getByRole("button", { name: "Send", exact: true }).click();
  await p.getByTestId("send-row").first().waitFor();
  for (let n = await p.getByTestId("send-row").count(); n > 0; n--) {
    await p.getByRole("button", { name: "Delete send" }).first().click();
    await dlg.getByRole("slider").press("End");
    await dlg.waitFor({ state: "detached" });
  }
} catch (e) {
  if (SHOTS) for (const [i, pg] of ctx.pages().entries()) await pg.screenshot({ path: join(SHOTS, `fail-${i}.png`) }).catch(() => {});
  throw e;
} finally {
  await ctx.close();
  await other.close();
}
console.log("Send checks passed.");
