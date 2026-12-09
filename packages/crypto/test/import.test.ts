// SPDX-License-Identifier: AGPL-3.0-only
import { describe, expect, it } from "vitest";
import { detectFormat, duplicateKey, importFile, parseCsv } from "../src/index.js";

describe("CSV parser", () => {
  it("handles quotes, commas, newlines and BOM", () => {
    const rows = parseCsv('﻿a,b,c\r\n"x, y","he said ""hi""","line1\nline2"\n\n1,2,3');
    expect(rows).toEqual([["a", "b", "c"], ["x, y", 'he said "hi"', "line1\nline2"], ["1", "2", "3"]]);
  });
});

describe("importers", () => {
  it("Chrome / Edge / Brave", () => {
    const csv = "name,url,username,password,note\ngithub.com,https://github.com/login,octo,p@ss,\"a, note\"\nonly-a-name,,,,\n";
    expect(detectFormat(csv)).toBe("chromium");
    const r = importFile(csv);
    expect(r.items).toHaveLength(1);
    expect(r.skipped).toBe(1);
    expect(r.items[0]).toMatchObject({ type: "login", name: "github.com", urls: ["https://github.com/login"], fields: { username: "octo", password: "p@ss" }, notes: "a, note" });
  });

  it("Firefox", () => {
    const csv = '"url","username","password","httpRealm","formActionOrigin","guid","timeCreated","timeLastUsed","timePasswordChanged"\n"https://www.example.com","me","s3cret",,"https://www.example.com","{x}","1","2","3"\n';
    expect(detectFormat(csv)).toBe("firefox");
    expect(importFile(csv).items[0]).toMatchObject({ name: "example.com", fields: { username: "me", password: "s3cret" } });
  });

  it("Safari keeps TOTP", () => {
    const csv = "Title,URL,Username,Password,Notes,OTPAuth\nBank,https://bank.test,me,pw,,otpauth://totp/x?secret=JBSWY3DPEHPK3PXP\n";
    expect(detectFormat(csv)).toBe("safari");
    expect(importFile(csv).items[0]!.fields?.totp).toContain("otpauth://");
  });

  it("LastPass logins and secure notes", () => {
    const csv = "url,username,password,totp,extra,name,grouping,fav\nhttps://a.test,u,p,,,A,,1\nhttp://sn,,,,secret note text,My note,,0\n";
    expect(detectFormat(csv)).toBe("lastpass");
    const r = importFile(csv);
    expect(r.items.map((i) => i.type)).toEqual(["login", "note"]);
    expect(r.items[0]!.favorite).toBe(true);
    expect(r.items[1]).toMatchObject({ name: "My note", notes: "secret note text" });
  });

  it("Bitwarden CSV with several URIs", () => {
    const csv = "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n,1,login,Site,,,0,\"https://a.test,https://b.test\",u,p,JBSWY3DPEHPK3PXP\n";
    expect(detectFormat(csv)).toBe("bitwarden_csv");
    expect(importFile(csv).items[0]).toMatchObject({ urls: ["https://a.test", "https://b.test"], favorite: true, fields: { totp: "JBSWY3DPEHPK3PXP" } });
  });

  it("Bitwarden JSON: logins, notes, cards, identities; refuses encrypted", () => {
    const json = JSON.stringify({
      encrypted: false,
      items: [
        { type: 1, name: "L", login: { username: "u", password: "p", uris: [{ uri: "https://l.test" }] }, fields: [{ name: "pin", value: "1234", type: 1 }] },
        { type: 2, name: "N", notes: "hello" },
        { type: 3, name: "C", card: { cardholderName: "A B", brand: "Visa", number: "4111111111111111", expMonth: "3", expYear: "2029", code: "123" } },
        { type: 4, name: "I", identity: { firstName: "Ada", lastName: "L", email: "a@b.test" } },
      ],
    });
    expect(detectFormat(json)).toBe("bitwarden_json");
    const r = importFile(json);
    expect(r.items.map((i) => i.type)).toEqual(["login", "note", "card", "identity"]);
    expect(r.items[0]!.custom).toEqual([{ name: "pin", value: "1234", kind: "hidden" }]);
    expect(r.items[2]!.fields).toMatchObject({ expiry: "03/29", brand: "Visa", cvv: "123" });
    expect(r.items[3]!.fields?.full_name).toBe("Ada L");
    expect(() => importFile(JSON.stringify({ encrypted: true, items: [] }))).toThrow(/password-protected/);
  });

  it("unknown files are refused and duplicates share a key", () => {
    expect(() => importFile("hello,world\n1,2\n")).toThrow();
    const a = importFile("name,url,username,password\nx,https://www.a.test/login,u,p\n").items[0]!;
    const b = importFile("name,url,username,password\ny,https://a.test,u,p\n").items[0]!;
    expect(duplicateKey(a)).toBe(duplicateKey(b));
  });
});
