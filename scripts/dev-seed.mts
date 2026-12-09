// SPDX-License-Identifier: AGPL-3.0-only
// Development only: initializes a FRESH local server, unseals it and creates
// a test owner. Prints the unseal shares for local testing.
//   XVAULT_URL=http://127.0.0.1:8080 XVAULT_SETUP_TOKEN=local-setup-token \
//   DEV_EMAIL=owner@example.test DEV_PASSWORD=... pnpm dev-seed
import { createAccount, wrapUnsealShare, type KdfParams } from "../packages/crypto/src/index.js";

const BASE = process.env.XVAULT_URL ?? "http://127.0.0.1:8080";
const SETUP = process.env.XVAULT_SETUP_TOKEN ?? "local-setup-token";
const email = process.env.DEV_EMAIL ?? "owner@example.test";
const password = process.env.DEV_PASSWORD;
if (!password) throw new Error("set DEV_PASSWORD");
const KDF: KdfParams = { alg: "argon2id", m: 65536, t: 2, p: 1 };

async function call(method: string, path: string, body?: unknown) {
  const res = await fetch(BASE + path, { method, headers: { "Content-Type": "application/json" }, body: body ? JSON.stringify(body) : undefined });
  const data = await res.json();
  if (!res.ok) throw new Error(`${path}: ${res.status} ${JSON.stringify(data)}`);
  return data;
}

const { shares } = await call("POST", "/sys/init", { setup_token: SETUP, shares: 3, threshold: 2 });
for (const s of shares.slice(0, 2)) {
  const st = await call("GET", "/sys/seal-status");
  await call("POST", "/sys/unseal", { key_id: st.unseal_key.id, share: wrapUnsealShare(st.unseal_key.public_key, st.unseal_key.id, s) });
}
const n = await createAccount(email, password, KDF);
await call("POST", "/api/accounts/register", { ...n.request, setup_token: SETUP });
console.log(JSON.stringify({ email, shares, recovery: n.recoveryWords.join(" ") }, null, 2));
