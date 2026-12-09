// SPDX-License-Identifier: AGPL-3.0-only
// Generates testvectors/v1.json. The Go server and this package both test
// against the committed file, so the two implementations cannot drift.
import { writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, resolve } from "node:path";
import {
  deriveMasterKey, splitMasterKey, seal, sealTo, xwingKeygen, toHex, toB64url, utf8,
  splitRecoveryKey, recoveryKeyToWords, fromHex, signingKeygen, hybridSign,
} from "../src/index.js";

const here = dirname(fileURLToPath(import.meta.url));
const out = resolve(here, "../../../testvectors/v1.json");

const fixed = (n: number, start: number) => Uint8Array.from({ length: n }, (_, i) => (start + i) & 0xff);

const password = "correct horse battery staple ✓";
const salt = fixed(32, 1);
const kdf = { alg: "argon2id" as const, m: 1024, t: 2, p: 1 };
const mk = await deriveMasterKey(password, salt, kdf);
const { authKey, wrapKey } = splitMasterKey(mk);

const symKey = fixed(32, 0x40);
const nonce = fixed(24, 0x80);
const symPlain = utf8("xVault test vector: symmetric");
const symEnv = seal(symKey, symPlain, { kid: "ik", context: "item:ws:item", nonce });

const xwSeed = fixed(32, 0xa0);
const xw = xwingKeygen(xwSeed);
const eseed = fixed(64, 0x10);
const xwPlain = fixed(33, 0x55);
const xwEnv = sealTo(xw.publicKey, xwPlain, { kid: "unseal", context: "unseal:test-key", eseed });

const rk = fixed(32, 0xc0);
const rsplit = splitRecoveryKey(rk);

const signSeed = fixed(64, 0x20);
const sk = signingKeygen(signSeed);
const signMsg = utf8("xVault test vector: hybrid signature");
const sig = hybridSign(sk.secretKey, signMsg);

const vectors = {
  description: "xVault crypto v1 cross-implementation test vectors. Regenerate with `pnpm vectors`.",
  argon2id: {
    password,
    salt: toHex(salt),
    m: kdf.m, t: kdf.t, p: kdf.p,
    master_key: toHex(mk),
    auth_key: toHex(authKey),
    wrap_key: toHex(wrapKey),
  },
  recovery: {
    recovery_key: toHex(rk),
    words: recoveryKeyToWords(rk).join(" "),
    auth_key: toHex(rsplit.authKey),
    wrap_key: toHex(rsplit.wrapKey),
  },
  xc20p: {
    key: toHex(symKey),
    kid: "ik",
    context: "item:ws:item",
    plaintext: toHex(symPlain),
    envelope: symEnv,
  },
  xwing: {
    seed: toHex(xwSeed),
    public_key: toB64url(xw.publicKey),
    kid: "unseal",
    context: "unseal:test-key",
    plaintext: toHex(xwPlain),
    envelope: xwEnv,
  },
  hybrid_sign: {
    seed: toHex(signSeed),
    public_key: toB64url(sk.publicKey),
    message: toHex(signMsg),
    signature: toB64url(sig),
  },
};
void fromHex;
writeFileSync(out, JSON.stringify(vectors, null, 2) + "\n");
console.log(`wrote ${out}`);
