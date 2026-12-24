# xVault v1 cryptographic format

This file is the contract between `packages/crypto` (TypeScript) and
`server/internal/vcrypto` (Go). `testvectors/v1.json` checks both against it;
regenerate it with `pnpm vectors` only when the format changes on purpose.

## Envelopes

Every encrypted value is a string with five dot-separated parts:

```
v1.<alg>.<kid>.<p4 base64url>.<p5 base64url>
```

| alg     | p4                         | p5                       | Use |
|---------|----------------------------|--------------------------|-----|
| `xc20p` | 24-byte random nonce       | XChaCha20-Poly1305 ciphertext + tag | all symmetric wrapping |
| `xwing` | X-Wing KEM ciphertext (1120 B) | XChaCha20-Poly1305 ciphertext + tag | wrapping to a public key |

`kid` names the key that opens it (`[A-Za-z0-9_-]{1,64}`), for example `mwk`,
`rk`, `ak`, `ws1`, `ik`, `unseal`, `t1`.

Associated data is always:

```
"xvault/v1|" + alg + "|" + kid + "|" + context
```

`context` binds the value to where it is stored, so it cannot be moved to
another item, workspace or user.

For `xwing`, the X-Wing shared secret is expanded with
`HKDF-SHA-256(ikm = ss, salt = "", info = AAD, 32 bytes)` and used with an
all-zero nonce; each encapsulation gives a fresh key. X-Wing is
draft-connolly-cfrg-xwing-kem (ML-KEM-768 + X25519); the TypeScript side uses
`@noble/post-quantum` `ml_kem768_x25519` and Go uses `circl/kem/xwing`.

## Client keys

| Key | Derivation | Sealed by (kid, context) |
|-----|------------|--------------------------|
| Master Key | Argon2id(NFKC(password), 32-byte salt), default m=256 MiB, t=3, p=4 | never stored |
| Auth key | HKDF(MK, info `xvault/v1/auth`) | sent at login; server stores Argon2id of it |
| Master wrap key | HKDF(MK, info `xvault/v1/wrap`) | never stored |
| Account Key | random 32 B | `mwk`, `account-key:<user>` and `rk`, `account-key:<user>` |
| Recovery Key | random 32 B, shown as 24 BIP-39 words | never stored |
| Recovery auth / wrap | HKDF(RK, `xvault/v1/recovery-auth` / `-wrap`) | auth: server keeps HMAC verifier |
| X-Wing identity | 32-byte seed | `ak`, `identity-xwing:<user>` |
| Signing identity | 64-byte seed: ML-DSA-65 seed ‖ Ed25519 seed | `ak`, `identity-sign:<user>` |
| Workspace Key | random 32 B per version | `xwing` to each member, `ws<v>`, `ws-key:<ws>:<user>:<v>` |
| Workspace metadata | JSON `{name, kind}` | `ws<v>`, `ws-meta:<ws>` |
| Item Key | random 32 B | `ws<v>`, `item-key:<ws>:<item>` |
| Item data | JSON (type, name, fields) | `ik`, `item:<ws>:<item>` |

Public keys are self-signed: hybrid signature (ML-DSA-65 ‖ Ed25519, both must
verify) over `"xvault/v1/pubkeys|" + user_id ‖ xwing_pk ‖ sign_pk`.

## Sends

Text or a file shared by link, `<origin>/#/send/<id>/<secret>`. The secret is
random 32 B (base64url) in the URL fragment, which browsers never send.

| Value | Derivation |
|-------|------------|
| Password salt | HKDF(secret, `xvault/v1/send-salt`) |
| Master | secret, or with a password: secret ‖ Argon2id(NFKC(password), salt, m=64 MiB, t=3, p=4) |
| Content key | HKDF(master, `xvault/v1/send-content`); seals the content JSON (`send`, `send:<id>`) |
| Access key | HKDF(master, `xvault/v1/send-access`); the recipient shows it to the server, which stores SHA-256 of it |
| Sender's copy | JSON {name, secret, note} sealed by the Account Key (`ak`, `send-owner:<user>:<id>`) |

A file uses the attachment format with its own random key, kept inside the
content JSON. The server counts a view only after the access key matches, erases
the content on the last allowed view, and deletes the rest when it expires.
Sends are never put in backups.

## Server keys (seal)

- Unseal key: 32 B, never stored, split with Shamir over GF(2⁸) into shares
  printed as `xvs1_<base64url(33 bytes)>`.
- Root key: sealed by the unseal key (`unseal`, context `root-key`).
- Keyring: JSON of 32-byte data keys per term, sealed by the root key
  (`root`, context `keyring`).
- Server envelope key per term: HKDF(data key, `xvault/v1/server-envelope`),
  kid `t<term>`, context `srv:<table.column>:<row id>`. Every client envelope
  and the email are wrapped again with it at rest.
- Unseal transport: the sealed server publishes a one-time X-Wing key; each
  share is sent as an `xwing` envelope, kid `unseal`, context
  `unseal:<key id>`. The key rotates after every submitted share.
