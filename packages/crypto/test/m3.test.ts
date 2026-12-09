// SPDX-License-Identifier: AGPL-3.0-only
import { describe, expect, it } from "vitest";
import {
  createAccount, createWorkspace, newGrant, verifyMembers, wrapWorkspaceKeyFor, rotateWorkspace, fingerprint,
  encryptItem, decryptItem, openWith, ctx, wsKid, uuidv7, refreshWorkspaces,
  type KdfParams, type MemberInfo, type ItemRecord,
} from "../src/index.js";

const FAST: KdfParams = { alg: "argon2id", m: 1024, t: 1, p: 1 };

describe("workspaces", () => {
  it("invite, verify grants, detect forgeries, rotate on removal", async () => {
    const a = (await createAccount("a@x.io", "pw-a-long-enough", FAST)).account;
    const b = (await createAccount("b@x.io", "pw-b-long-enough", FAST)).account;
    const m = (await createAccount("mallory@x.io", "pw-m-long-enough", FAST)).account;

    const { request, workspace: ws } = createWorkspace(a, "Family");
    const members: MemberInfo[] = [
      { user_id: a.userId, email: a.email, role: "owner", key_version: 1, public_keys: a.publicKeys, grant: request.grant, grant_sig: request.grant_sig },
    ];
    // A invites B as editor.
    const gB = newGrant(a, ws.id, b.userId, "editor", 1);
    const wrappedB = wrapWorkspaceKeyFor(b.publicKeys, ws.id, b.userId, 1, ws.key);
    members.push({ user_id: b.userId, email: b.email, role: "editor", key_version: 1, public_keys: b.publicKeys, ...gB });
    expect(verifyMembers(ws.id, members)).toEqual({ [a.userId]: "creator", [b.userId]: "verified" });
    // B can open the workspace key.
    expect(openWith(b.xwingSecret, wrappedB, { context: ctx.wsKey(ws.id, b.userId, 1), kid: wsKid(1) })).toEqual(ws.key);

    // A malicious server adds Mallory with a self-signed or B-signed admin grant.
    const selfSigned = newGrant(m, ws.id, m.userId, "owner", 1);
    const byEditor = newGrant(b, ws.id, m.userId, "admin", 1);
    expect(verifyMembers(ws.id, [...members, { user_id: m.userId, email: m.email, role: "owner", key_version: 1, public_keys: m.publicKeys, ...selfSigned }], b.userId)[m.userId]).toBe("unverified");
    expect(verifyMembers(ws.id, [...members, { user_id: m.userId, email: m.email, role: "admin", key_version: 1, public_keys: m.publicKeys, ...byEditor }])[m.userId]).toBe("unverified");
    // The server changes B's role without a new signature.
    expect(verifyMembers(ws.id, [members[0]!, { ...members[1]!, role: "admin" }])[b.userId]).toBe("unverified");

    expect(fingerprint(a.publicKeys)).toMatch(/^([0-9A-F]{4} ){7}[0-9A-F]{4}$/);

    // Items, then remove B with rotation.
    const id = uuidv7();
    const enc = encryptItem(ws, id, { type: "secret", name: "db", fields: { value: "x" } });
    const rec: ItemRecord = { id, workspace_id: ws.id, revision: 1, created_at: "", updated_at: "", ...enc };
    const { request: rot, newKey } = rotateWorkspace(a, ws, [members[0]!], [b.userId], [{ id, wrapped_item_key: enc.wrapped_item_key, key_version: 1 }]);
    expect(rot.key_version).toBe(2);
    expect(rot.members.map((x) => x.user_id)).toEqual([a.userId]);
    const ws2 = { ...ws, keyVersion: 2, key: newKey };
    const rec2 = { ...rec, key_version: 2, wrapped_item_key: rot.items[0]!.wrapped_item_key };
    expect(decryptItem(ws2, rec2).name).toBe("db");
    expect(() => decryptItem(ws, rec2)).toThrow();

    // A re-opens all workspaces from a bundle.
    const ref = refreshWorkspaces(a, {
      user_id: a.userId, email: a.email, wrapped_account_key: "", public_keys: a.publicKeys, wrapped_private_keys: { xwing: "", sign: "" },
      workspaces: [{ id: ws.id, key_version: 2, role: "owner", encrypted_meta: rot.encrypted_meta, wrapped_key: rot.members[0]!.wrapped_key }],
    });
    expect(ref[0]!.meta.name).toBe("Family");
  });
});
