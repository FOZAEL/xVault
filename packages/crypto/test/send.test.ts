// SPDX-License-Identifier: AGPL-3.0-only
import { describe, expect, it } from "vitest";
import {
  createAccount, deriveSendKeys, fromB64url, newSendId, openSend, openSendOwnerData, parseSendHash, sealSend, sendLink, type KdfParams,
} from "../src/index.js";

const FAST: KdfParams = { alg: "argon2id", m: 1024, t: 1, p: 1 };

describe("sends", () => {
  it("opens from the link alone, and only for its own id", async () => {
    const { account } = await createAccount("a@x.io", "pw-a-long-enough", FAST);
    const id = newSendId();
    const s = await sealSend(account, id, { v: 1, text: "hunter2", hidden: true }, { name: "Wi-Fi", note: "for Sam" });
    const link = parseSendHash(new URL(sendLink("https://v.example", id, s.secret)).hash)!;
    expect(link.id).toBe(id);
    const keys = await deriveSendKeys(link.secret);
    expect(keys.accessKey).toBe(s.access_key);
    expect(openSend(keys.contentKey, id, s.data)).toEqual({ v: 1, text: "hunter2", hidden: true });
    expect(() => openSend(keys.contentKey, newSendId(), s.data)).toThrow();
    expect(openSendOwnerData(account, id, s.owner_data)).toMatchObject({ name: "Wi-Fi", note: "for Sam", secret: s.secret });
  });

  it("a password is part of the key", async () => {
    const { account } = await createAccount("a@x.io", "pw-a-long-enough", FAST);
    const id = newSendId();
    const s = await sealSend(account, id, { v: 1, text: "t" }, { name: "n", password: "open sesame" });
    const secret = fromB64url(s.secret);
    for (const pw of [undefined, "wrong"]) {
      const k = await deriveSendKeys(secret, pw);
      expect(k.accessKey).not.toBe(s.access_key);
      expect(() => openSend(k.contentKey, id, s.data)).toThrow();
    }
    const ok = await deriveSendKeys(secret, "open sesame");
    expect(ok.accessKey).toBe(s.access_key);
    expect(openSend(ok.contentKey, id, s.data).text).toBe("t");
  });

  it("rejects incomplete links", () => {
    const id = newSendId();
    for (const h of ["", "#/send/", `#/send/${id}`, `#/send/${id}/short`, `#/send/${id}/${"A".repeat(44)}`]) expect(parseSendHash(h)).toBeNull();
  });
});
