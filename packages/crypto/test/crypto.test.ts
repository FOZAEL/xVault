// SPDX-License-Identifier: AGPL-3.0-only
import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, resolve } from "node:path";
import {
  createAccount, deriveLogin, unlockWithWrapKey, unlockWithRecovery, recoveryAuthKey,
  encryptItem, decryptItem, seal, open, sealTo, openWith, xwingKeygen, deriveMasterKey,
  splitMasterKey, toHex, fromHex, fromB64url, splitRecoveryKey, wordsToRecoveryKey,
  hybridVerify, signingKeygen, wrapUnsealShare, uuidv7, rewrapForNewPassword, toB64url,
  type AccountBundle, type KdfParams, type ItemRecord,
} from "../src/index.js";

const here = dirname(fileURLToPath(import.meta.url));
const V = JSON.parse(readFileSync(resolve(here, "../../../testvectors/v1.json"), "utf8"));
const FAST: KdfParams = { alg: "argon2id", m: 1024, t: 1, p: 1 };

describe("test vectors", () => {
  it("argon2id + hkdf", async () => {
    const mk = await deriveMasterKey(V.argon2id.password, fromHex(V.argon2id.salt), {
      alg: "argon2id", m: V.argon2id.m, t: V.argon2id.t, p: V.argon2id.p,
    });
    expect(toHex(mk)).toBe(V.argon2id.master_key);
    const s = splitMasterKey(mk);
    expect(toHex(s.authKey)).toBe(V.argon2id.auth_key);
    expect(toHex(s.wrapKey)).toBe(V.argon2id.wrap_key);
  });
  it("recovery words", () => {
    expect(toHex(wordsToRecoveryKey(V.recovery.words))).toBe(V.recovery.recovery_key);
    const s = splitRecoveryKey(fromHex(V.recovery.recovery_key));
    expect(toHex(s.authKey)).toBe(V.recovery.auth_key);
    expect(toHex(s.wrapKey)).toBe(V.recovery.wrap_key);
  });
  it("xc20p envelope", () => {
    const pt = open(fromHex(V.xc20p.key), V.xc20p.envelope, { context: V.xc20p.context });
    expect(toHex(pt)).toBe(V.xc20p.plaintext);
    expect(() => open(fromHex(V.xc20p.key), V.xc20p.envelope, { context: "other" })).toThrow();
  });
  it("xwing envelope", () => {
    const kp = xwingKeygen(fromHex(V.xwing.seed));
    expect(toB64url(kp.publicKey)).toBe(V.xwing.public_key);
    const pt = openWith(kp.secretKey, V.xwing.envelope, { context: V.xwing.context });
    expect(toHex(pt)).toBe(V.xwing.plaintext);
  });
  it("hybrid signature", () => {
    const kp = signingKeygen(fromHex(V.hybrid_sign.seed));
    expect(toB64url(kp.publicKey)).toBe(V.hybrid_sign.public_key);
    const msg = fromHex(V.hybrid_sign.message);
    const sig = fromB64url(V.hybrid_sign.signature);
    expect(hybridVerify(kp.publicKey, msg, sig)).toBe(true);
    const bad = sig.slice(); bad[bad.length - 1]! ^= 1;
    expect(hybridVerify(kp.publicKey, msg, bad)).toBe(false);
  });
});

describe("envelopes", () => {
  it("rejects tampering and wrong keys", () => {
    const k = new Uint8Array(32).fill(7);
    const env = seal(k, new Uint8Array([1, 2, 3]), { kid: "x", context: "c" });
    expect(open(k, env, { context: "c" })).toEqual(new Uint8Array([1, 2, 3]));
    expect(() => open(new Uint8Array(32), env, { context: "c" })).toThrow();
    expect(() => open(k, env.replace(".x.", ".y."), { context: "c" })).toThrow();
    expect(() => open(k, env, { context: "c", kid: "z" })).toThrow();
  });
  it("x-wing round trip", () => {
    const kp = xwingKeygen();
    const env = sealTo(kp.publicKey, new Uint8Array([9]), { kid: "k", context: "c" });
    expect(openWith(kp.secretKey, env, { context: "c" })).toEqual(new Uint8Array([9]));
    expect(() => openWith(xwingKeygen().secretKey, env, { context: "c" })).toThrow();
  });
  it("uuidv7 format", () => {
    expect(uuidv7()).toMatch(/^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
  });
});

describe("account lifecycle", () => {
  it("register, login, recover, change password, items", async () => {
    const n = await createAccount("Me@Example.com ", "hunter2-but-long", FAST);
    expect(n.recoveryWords).toHaveLength(24);
    expect(n.request.email).toBe("me@example.com");

    const bundle: AccountBundle = {
      user_id: n.request.user_id,
      email: n.request.email,
      wrapped_account_key: n.request.wrapped_account_key,
      public_keys: n.request.public_keys,
      wrapped_private_keys: n.request.wrapped_private_keys,
      workspaces: [{ ...n.request.personal_workspace, role: "owner" }],
    };

    const login = await deriveLogin("hunter2-but-long", n.request.salt, FAST);
    expect(login.authKey).toBe(n.request.auth_key);
    const acct = unlockWithWrapKey(bundle, login.wrapKey);
    expect(acct.workspaces[0]!.meta.name).toBe("Personal");

    const bad = await deriveLogin("wrong", n.request.salt, FAST);
    expect(() => unlockWithWrapKey(bundle, bad.wrapKey)).toThrow();

    const words = n.recoveryWords.join(" ");
    expect(recoveryAuthKey(words)).toBe(n.request.recovery_auth_key);
    const rec = unlockWithRecovery(bundle, n.request.recovery_wrapped_account_key, words);
    expect(toHex(rec.accountKey)).toBe(toHex(acct.accountKey));

    const np = await rewrapForNewPassword(rec, "new password!", FAST);
    const login2 = await deriveLogin("new password!", np.salt, FAST);
    expect(login2.authKey).toBe(np.auth_key);
    const acct2 = unlockWithWrapKey({ ...bundle, wrapped_account_key: np.wrapped_account_key }, login2.wrapKey);

    const ws = acct2.workspaces[0]!;
    const id = uuidv7();
    const enc = encryptItem(ws, id, { type: "login", name: "GitHub", login: { username: "me", password: "pw" } });
    const rec1: ItemRecord = { id, workspace_id: ws.id, revision: 1, created_at: "", updated_at: "", ...enc };
    expect(decryptItem(ws, rec1).fields?.password).toBe("pw");
    // An item moved to another id must not decrypt.
    expect(() => decryptItem(ws, { ...rec1, id: uuidv7() })).toThrow();
    // Editing keeps the item key.
    const enc2 = encryptItem(ws, id, { type: "login", name: "GitHub 2" }, enc.wrapped_item_key);
    expect(enc2.wrapped_item_key).toBe(enc.wrapped_item_key);
    expect(decryptItem(ws, { ...rec1, ...enc2 }).name).toBe("GitHub 2");
  });

  it("wraps unseal shares to a server key", () => {
    const kp = xwingKeygen();
    const share = "xvs1_" + toB64url(new Uint8Array(33).fill(3));
    const env = wrapUnsealShare(toB64url(kp.publicKey), "kid1", share);
    expect(openWith(kp.secretKey, env, { context: "unseal:kid1" })).toEqual(new Uint8Array(33).fill(3));
    expect(() => wrapUnsealShare(toB64url(kp.publicKey), "kid1", "nope")).toThrow();
  });
});
