// SPDX-License-Identifier: AGPL-3.0-only
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { auditVault, breachIssue, inspectSshKey, pwnedCount, pwnedRange, sshKeyIssues, visibleIssues, weakPasswordReason, type Item } from "../src/index.js";

const fx = (n: string) => readFileSync(new URL(`./fixtures/${n}`, import.meta.url), "utf8");
const login = (name: string, password: string, extra: Partial<Item> = {}): Item => ({ v: 2, type: "login", name, fields: { username: "a", password }, ...extra });

describe("vault health", () => {
  it("flags weak passwords and passes strong ones", () => {
    expect(weakPasswordReason("password1")).toMatch(/common/);
    expect(weakPasswordReason("abc")).toMatch(/3 characters/);
    expect(weakPasswordReason("12345678901")).toMatch(/Digits/);
    expect(weakPasswordReason("aaaaaaaaaa")).toMatch(/repeated/);
    expect(weakPasswordReason("Tq7!vR2#pL9$wZ4m")).toBeNull();
    expect(weakPasswordReason("plum-orbit-candle-river-79")).toBeNull();
  });

  it("finds reused, old and expiring items; dismissals stick to the secret", () => {
    const now = Date.parse("2026-12-09T00:00:00Z");
    const items = [
      { id: "1", item: login("A", "Tq7!vR2#pL9$wZ4m"), createdAt: "2026-11-01T00:00:00Z" },
      { id: "2", item: login("B", "Tq7!vR2#pL9$wZ4m"), createdAt: "2026-11-01T00:00:00Z" },
      { id: "3", item: login("C", "Xk2@hN8*rB5&cJ1q"), createdAt: "2024-06-01T00:00:00Z" },
      { id: "4", item: { v: 2, type: "card", name: "Visa", fields: { expiry: "2026-12" } } as Item, createdAt: "2026-01-01T00:00:00Z" },
    ];
    const issues = auditVault(items, now);
    expect(issues.filter((i) => i.kind === "reused").map((i) => i.itemId).sort()).toEqual(["1", "2"]);
    expect(issues.find((i) => i.kind === "old")?.itemId).toBe("3");
    const reused1 = issues.find((i) => i.kind === "reused" && i.itemId === "1")!;
    const map = new Map(items.map((x) => [x.id, x.id === "1" ? { ...x.item, health_ignore: [reused1.key] } : x.item]));
    expect(visibleIssues(issues, map).some((i) => i.itemId === "1" && i.kind === "reused")).toBe(false);
    // A new password brings the warning back.
    const changed = auditVault([{ ...items[0]!, item: login("A", "Nn4%tY7^uI0*oP3!") }, { ...items[0]!, id: "5", item: login("E", "Nn4%tY7^uI0*oP3!") }], now);
    expect(changed.find((i) => i.kind === "reused")!.key).not.toBe(reused1.key);
  });

  it("reads SSH key types, sizes and passphrase state", () => {
    expect(inspectSshKey(fx("ed"), fx("ed.pub"))).toMatchObject({ type: "ssh-ed25519", encrypted: false });
    expect(inspectSshKey(fx("rsa1024"), "")).toMatchObject({ type: "ssh-rsa", bits: 1024, encrypted: true });
    expect(inspectSshKey("", fx("rsa1024.pub"))).toMatchObject({ type: "ssh-rsa", bits: 1024 });
    expect(inspectSshKey(fx("rsa2048pem"), "")).toMatchObject({ type: "ssh-rsa", bits: 2048, encrypted: false });

    const ssh = (private_key: string, public_key = "", passphrase = ""): Item => ({ v: 2, type: "ssh_key", name: "k", fields: { private_key, public_key, passphrase } });
    expect(sshKeyIssues(ssh(fx("rsa1024"), fx("rsa1024.pub"), "pw")).map((i) => i.level)).toEqual(["danger"]);
    expect(sshKeyIssues(ssh(fx("rsa2048pem"))).map((i) => i.level)).toEqual(["warn", "warn"]);
    expect(sshKeyIssues(ssh(fx("ed"), fx("ed.pub")))).toHaveLength(1); // no passphrase
    expect(sshKeyIssues(ssh(fx("ed"), fx("ed.pub"), "a passphrase"))).toHaveLength(0);
    expect(sshKeyIssues(ssh("", "ssh-dss AAAAB3NzaC1kc3MAAACBAP8= t"))[0]?.level).toBe("danger");
  });

  it("splits passwords for the breach range API and reads its answer", () => {
    const { prefix, suffix } = pwnedRange("password");
    expect(prefix).toBe("5BAA6"); // SHA-1("password") = 5BAA61E4...
    expect(suffix).toHaveLength(35);
    expect(pwnedCount(`0018A45C4D1DEF81644B54AB7F969B88D65:1\r\n${suffix}:10434004\r\nFFFF:0`, suffix)).toBe(10434004);
    expect(pwnedCount("ABC:3", suffix)).toBe(0);
    expect(breachIssue("1", "password", 2).reason).toMatch(/2 times/);
  });
});
