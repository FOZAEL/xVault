// SPDX-License-Identifier: AGPL-3.0-only
// End-to-end test against a running stack (docker-compose.local.yml).
//   XVAULT_URL=http://127.0.0.1:8080 XVAULT_SETUP_TOKEN=... pnpm e2e
// It initializes a FRESH server, so run it only against a throwaway database.
import { execSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import {
  createAccount, deriveLogin, unlockWithWrapKey, wrapUnsealShare, encryptItem, decryptItem, uuidv7,
  recoveryAuthKey, unlockWithRecovery, rewrapForNewPassword, randomBytes, encryptAttachment, decryptAttachment,
  createWorkspace, newGrant, wrapWorkspaceKeyFor, refreshWorkspaces, verifyMembers, rotateWorkspace, type KdfParams,
} from "../packages/crypto/src/index.js";

const BASE = process.env.XVAULT_URL ?? "http://127.0.0.1:8080";
const SETUP = process.env.XVAULT_SETUP_TOKEN ?? "local-setup-token";
const KDF: KdfParams = { alg: "argon2id", m: 65536, t: 2, p: 1 };
let token: string | null = null;

async function call(method: string, path: string, body?: unknown, expect = 200) {
  const res = await fetch(BASE + path, {
    method,
    headers: { "Content-Type": "application/json", ...(token ? { Authorization: `Bearer ${token}` } : {}) },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const data = res.status === 204 ? null : await res.json();
  if (res.status !== expect) throw new Error(`${method} ${path}: expected ${expect}, got ${res.status} ${JSON.stringify(data)}`);
  return data;
}
const step = (s: string) => console.log("✓", s);

async function unseal(shares: string[]) {
  let st: any;
  for (const s of shares) {
    st = await call("GET", "/sys/seal-status");
    st = await call("POST", "/sys/unseal", { key_id: st.unseal_key.id, share: wrapUnsealShare(st.unseal_key.public_key, st.unseal_key.id, s) });
  }
  return st;
}

async function waitHealthy() {
  for (let i = 0; i < 60; i++) {
    try {
      const r = await fetch(BASE + "/healthz");
      if (r.ok) return;
    } catch {}
    await new Promise((r) => setTimeout(r, 1000));
  }
  throw new Error("server did not come back");
}

let st = await call("GET", "/sys/seal-status");
if (st.initialized) throw new Error("server already initialized; run against a fresh database");
await call("GET", "/api/config", undefined, 503);
await call("POST", "/sys/init", { setup_token: "wrong", shares: 3, threshold: 2 }, 403);
const init = await call("POST", "/sys/init", { setup_token: SETUP, shares: 3, threshold: 2 });
const shares: string[] = init.shares;
await call("POST", "/sys/init", { setup_token: SETUP, shares: 3, threshold: 2 }, 409);
step("init returned 3 shares and refuses a second init");

st = await call("GET", "/sys/seal-status");
await call("POST", "/sys/unseal", { key_id: st.unseal_key.id, share: wrapUnsealShare(st.unseal_key.public_key, st.unseal_key.id, shares[0]!) });
await call("POST", "/sys/unseal", { key_id: st.unseal_key.id, share: wrapUnsealShare(st.unseal_key.public_key, st.unseal_key.id, shares[1]!) }, 409);
step("a share wrapped to a used transport key is refused (no replay)");
st = await unseal([shares[1]!]);
if (st.sealed) throw new Error("still sealed");
step("unsealed with 2 of 3 shares");

const cfg = await call("GET", "/api/config");
if (!cfg.setup_required) throw new Error("expected setup_required");
const n = await createAccount("owner@example.com", "correct horse battery staple", KDF);
await call("POST", "/api/accounts/register", { ...n.request, setup_token: "nope" }, 403);
const reg = await call("POST", "/api/accounts/register", { ...n.request, setup_token: SETUP }, 201);
if (!reg.account.is_owner) throw new Error("first account should be owner");
step("owner registered (setup token required)");

const other = await createAccount("other@example.com", "another long password here", KDF);
await call("POST", "/api/accounts/register", other.request, 403);
step("sign-up closed for a second account");

const pre = await call("POST", "/api/accounts/prelogin", { email: "owner@example.com" });
const fake1 = await call("POST", "/api/accounts/prelogin", { email: "nobody@example.com" });
const fake2 = await call("POST", "/api/accounts/prelogin", { email: "nobody@example.com" });
if (fake1.salt !== fake2.salt || fake1.salt === pre.salt) throw new Error("prelogin enumeration protection failed");
const bad = await deriveLogin("wrong password", pre.salt, pre.kdf);
await call("POST", "/api/accounts/login", { email: "owner@example.com", auth_key: bad.authKey }, 401);
const good = await deriveLogin("correct horse battery staple", pre.salt, pre.kdf);
const login = await call("POST", "/api/accounts/login", { email: "owner@example.com", auth_key: good.authKey });
token = login.token;
const acct = unlockWithWrapKey(login.account, good.wrapKey);
const ws = acct.workspaces[0]!;
step("login with master password; wrong password refused; unknown emails get stable fake salt");

const id = uuidv7();
let enc = encryptItem(ws, id, { type: "login", name: "GitHub", login: { username: "ahmad", password: "s3cret!", urls: ["https://github.com"] } });
let item = await call("POST", "/api/items", { id, workspace_id: ws.id, ...enc }, 201);
enc = encryptItem(ws, id, { type: "login", name: "GitHub (work)", login: { username: "ahmad", password: "n3w!" } }, enc.wrapped_item_key);
await call("PUT", `/api/items/${id}`, { revision: item.revision + 5, ...enc }, 409);
item = await call("PUT", `/api/items/${id}`, { revision: item.revision, ...enc });
const noteId = uuidv7();
await call("POST", "/api/items", { id: noteId, workspace_id: ws.id, ...encryptItem(ws, noteId, { type: "note", name: "Wi-Fi", notes: "hunter2" }) }, 201);
await call("DELETE", `/api/items/${noteId}`);
await call("POST", `/api/items/${noteId}/restore`);
let sync = await call("GET", "/api/sync");
if (sync.items.length !== 2 || decryptItem(ws, sync.items.find((i: any) => i.id === id)).fields?.password !== "n3w!") throw new Error("sync mismatch");
step("items: create, update with revision check, trash, restore, sync and decrypt");

// M2: history, attachments, permanent delete
const hist = await call("GET", `/api/items/${id}/versions`);
if (hist.versions.length !== 1 || decryptItem(ws, { ...item, ...hist.versions[0] }).name !== "GitHub") throw new Error("history mismatch");
const attId = uuidv7();
const attKey = randomBytes(32);
const file = randomBytes(200_000);
const blob = encryptAttachment(attKey, attId, file);
const up = await fetch(BASE + `/api/attachments/${attId}?item_id=${id}`, { method: "PUT", headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/octet-stream" }, body: blob });
if (up.status !== 201) throw new Error("upload failed " + up.status + " " + (await up.text()));
const badUp = await fetch(BASE + `/api/attachments/${uuidv7()}?item_id=${id}`, { method: "PUT", headers: { Authorization: `Bearer ${token}` }, body: new Uint8Array(100) });
if (badUp.status !== 400) throw new Error("non-attachment body accepted");
const down = new Uint8Array(await (await fetch(BASE + `/api/attachments/${attId}`, { headers: { Authorization: `Bearer ${token}` } })).arrayBuffer());
if (Buffer.compare(Buffer.from(decryptAttachment(attKey, attId, down)), Buffer.from(file)) !== 0) throw new Error("attachment round trip failed");
await call("DELETE", `/api/items/${noteId}/permanent`, undefined, 409);
await call("DELETE", `/api/items/${noteId}`);
await call("DELETE", `/api/items/${noteId}/permanent`, undefined, 204);
await call("GET", `/api/items/${noteId}/versions`, undefined, 404);
step("M2: version history, 200 KB encrypted attachment round trip, delete forever only from trash");

token = null;
const words = n.recoveryWords.join(" ");
await call("POST", "/api/accounts/recover", { email: "owner@example.com", recovery_auth_key: recoveryAuthKey(other.recoveryWords.join(" ")) }, 401);
const rec = await call("POST", "/api/accounts/recover", { email: "owner@example.com", recovery_auth_key: recoveryAuthKey(words) });
token = rec.token;
await call("GET", "/api/sync", undefined, 403);
const racct = unlockWithRecovery(rec.account, rec.recovery_wrapped_account_key, words);
const np = await rewrapForNewPassword(racct, "a brand new master password", KDF);
const changed = await call("POST", "/api/accounts/password", np);
token = changed.token;
await call("GET", "/api/sync");
token = login.token;
await call("GET", "/api/sync", undefined, 401);
step("recovery words reset the password; recovery session is limited; old sessions revoked");

token = changed.token;
const pre2 = await call("POST", "/api/accounts/prelogin", { email: "owner@example.com" });
const g2 = await deriveLogin("a brand new master password", pre2.salt, pre2.kdf);
await call("POST", "/sys/seal", { auth_key: bad.authKey }, 401);
await call("POST", "/sys/seal", { auth_key: g2.authKey });
st = await call("GET", "/sys/seal-status");
if (!st.sealed) throw new Error("not sealed");
await call("GET", "/api/config", undefined, 503);
step("owner sealed the server; API answers 503");

execSync("docker compose -f docker-compose.yml -f docker-compose.local.yml restart api", { stdio: "ignore", cwd: fileURLToPath(new URL("..", import.meta.url)) });
await waitHealthy();
st = await call("GET", "/sys/seal-status");
if (!st.sealed || st.progress !== 0) throw new Error("restart must come back sealed");
await unseal([shares[2]!, shares[0]!]);
token = null;
const l3 = await call("POST", "/api/accounts/login", { email: "owner@example.com", auth_key: g2.authKey });
token = l3.token;
const a3 = unlockWithWrapKey(l3.account, g2.wrapKey);
sync = await call("GET", "/api/sync");
if (decryptItem(a3.workspaces[0]!, sync.items.find((i: any) => i.id === id)).name !== "GitHub (work)") throw new Error("data lost after restart");
step("M1 gate: restart comes back sealed, unseals with a different pair of shares, data intact");
// --- M3: workspaces and sharing (needs a second account: recreate the API with sign-up open)
const compose = (extra: Record<string, string>) =>
  execSync("docker compose -f docker-compose.yml -f docker-compose.local.yml up -d --wait api", {
    stdio: "ignore", cwd: fileURLToPath(new URL("..", import.meta.url)), env: { ...process.env, ...extra },
  });
compose({ XVAULT_SIGNUP_OPEN: "true" });
await waitHealthy();
await unseal([shares[1]!, shares[2]!]);
const loginAs = async (email: string, pw: string) => {
  token = null;
  const p = await call("POST", "/api/accounts/prelogin", { email });
  const k = await deriveLogin(pw, p.salt, p.kdf);
  const r = await call("POST", "/api/accounts/login", { email, auth_key: k.authKey });
  token = r.token;
  return { token: r.token as string, acct: unlockWithWrapKey(r.account, k.wrapKey) };
};
token = null;
const bob = await createAccount("bob@example.com", "bob has a long password too", KDF);
const bobReg = await call("POST", "/api/accounts/register", bob.request, 201);
if (bobReg.account.is_owner) throw new Error("second account must not be owner");
const owner = await loginAs("owner@example.com", "a brand new master password");
const { request: wsReq, workspace: fam } = createWorkspace(owner.acct, "Family");
await call("POST", "/api/workspaces", wsReq, 201);
const found = await call("POST", "/api/users/lookup", { email: "bob@example.com" });
const grantB = newGrant(owner.acct, fam.id, found.user_id, "editor", 1);
const wrapB = wrapWorkspaceKeyFor(found.public_keys, fam.id, found.user_id, 1, fam.key);
await call("POST", `/api/workspaces/${fam.id}/members`, { user_id: found.user_id, role: "admin", key_version: 1, wrapped_key: wrapB, ...grantB }, 400);
await call("POST", `/api/workspaces/${fam.id}/members`, { user_id: found.user_id, role: "editor", key_version: 1, wrapped_key: wrapB, ...grantB }, 204);
const famItem = uuidv7();
await call("POST", "/api/items", { id: famItem, workspace_id: fam.id, ...encryptItem(fam, famItem, { type: "wifi", name: "Home Wi-Fi", fields: { ssid: "home", password: "pw" } }) }, 201);
step("M3: owner created a shared workspace and invited Bob with a signed grant (forged role refused)");

const b1 = await loginAs("bob@example.com", "bob has a long password too");
let bsync = await call("GET", "/api/sync");
const bWs = b1.acct.workspaces.find((w) => w.id === fam.id)!;
if (bWs.meta.name !== "Family" || bWs.role !== "editor") throw new Error("bob cannot open Family");
if (decryptItem(bWs, bsync.items.find((i: any) => i.id === famItem)).fields?.ssid !== "home") throw new Error("bob cannot read shared item");
const mem = await call("GET", `/api/workspaces/${fam.id}/members`);
const vs = verifyMembers(fam.id, mem.members, b1.acct.userId);
if (Object.values(vs).some((x) => x === "unverified")) throw new Error("grant chain did not verify: " + JSON.stringify(vs));
const bobItem = uuidv7();
await call("POST", "/api/items", { id: bobItem, workspace_id: fam.id, ...encryptItem(bWs, bobItem, { type: "note", name: "Bob note", notes: "hi" }) }, 201);
await call("POST", `/api/workspaces/${fam.id}/members`, { user_id: b1.acct.userId, role: "admin", key_version: 1, wrapped_key: wrapB, grant: "{}", grant_sig: "x" }, 403);
step("M3: Bob opened Family, verified every grant, read and wrote items; editors cannot manage members");

const o2 = await loginAs("owner@example.com", "a brand new master password");
await call("PUT", `/api/workspaces/${fam.id}/members/${b1.acct.userId}`, { role: "viewer", ...newGrant(o2.acct, fam.id, b1.acct.userId, "viewer", 1) }, 204);
const pers = o2.acct.workspaces.find((w) => w.meta.kind === "personal")!;
let osync = await call("GET", "/api/sync");
const gh = osync.items.find((i: any) => i.id === id);
const moved = await call("POST", `/api/items/${id}/move`, {
  workspace_id: fam.id, revision: gh.revision, ...encryptItem(o2.acct.workspaces.find((w) => w.id === fam.id)!, id, decryptItem(pers, gh)),
});
if (moved.workspace_id !== fam.id) throw new Error("move failed");
await loginAs("bob@example.com", "bob has a long password too");
const vId = uuidv7();
await call("POST", "/api/items", { id: vId, workspace_id: fam.id, ...encryptItem(bWs, vId, { type: "note", name: "x" }) }, 403);
step("M3: role changed to viewer (writes refused); item moved from Personal into Family");

const o3 = await loginAs("owner@example.com", "a brand new master password");
const famNow = o3.acct.workspaces.find((w) => w.id === fam.id)!;
osync = await call("GET", "/api/sync");
const famItems = osync.items.filter((i: any) => i.workspace_id === fam.id);
const famMembers = (await call("GET", `/api/workspaces/${fam.id}/members`)).members;
const { request: rot } = rotateWorkspace(o3.acct, famNow, famMembers.filter((m: any) => m.user_id !== b1.acct.userId), [b1.acct.userId], famItems);
await call("POST", `/api/workspaces/${fam.id}/rotate`, { ...rot, items: rot.items.slice(1) }, 409);
await call("POST", `/api/workspaces/${fam.id}/rotate`, rot, 204);
osync = await call("GET", "/api/sync");
const famV2 = refreshWorkspaces(o3.acct, osync.account).find((w) => w.id === fam.id)!;
if (famV2.keyVersion !== 2) throw new Error("rotation did not bump key version");
for (const it of osync.items.filter((i: any) => i.workspace_id === fam.id)) decryptItem(famV2, it);
await loginAs("bob@example.com", "bob has a long password too");
bsync = await call("GET", "/api/sync");
if (bsync.account.workspaces.some((w: any) => w.id === fam.id) || bsync.items.some((i: any) => i.workspace_id === fam.id)) throw new Error("removed member still sees Family");
step("M3: removing Bob rotated the key (partial rotation refused); Bob lost access; owner decrypts every item with key v2");

compose({});

console.log("\nAll end-to-end checks passed.");
