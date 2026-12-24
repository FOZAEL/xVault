<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/chrome-web-store/wordmark-horizontal-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="assets/chrome-web-store/wordmark-horizontal-light.svg">
  <img alt="xVault" src="assets/chrome-web-store/wordmark-horizontal-light.svg" height="56">
</picture>

**A self-hosted, zero-knowledge password and secrets manager with post-quantum encryption and a sealed server.**

[Setup and security guide](docs/guide.html) · [Encryption format](docs/FORMAT.md) · [Security policy](SECURITY.md) · [Privacy policy](PRIVACY.md) · [Releases](https://github.com/FOZAEL/xVault/releases)

![License: AGPL-3.0](https://img.shields.io/badge/license-AGPL--3.0-059669)
![Post-quantum](https://img.shields.io/badge/crypto-ML--KEM--768%20%2B%20ML--DSA--65-2563eb)
![Self-hosted](https://img.shields.io/badge/deploy-Docker%20Compose%20%7C%20Dokploy-18181b)

<br>

<img src="assets/chrome-web-store/screenshot-01-vault.png" alt="xVault Web Vault — Your vault, your server" width="100%">

</div>

---

xVault keeps logins, API keys, SSH keys, certificates, cards and other secrets in a vault that is
encrypted on your device before anything reaches the server. The server itself is sealed like a key
vault: after every restart it holds no keys until you unseal it with a quorum of key shares.

> [!IMPORTANT]
> **New here? Read the [setup and security guide](docs/guide.html) first.** It explains what the
> setup token, unseal shares, master password and recovery key are for, with diagrams and a
> "what to do when…" section for lost passwords, lost shares, reboots and stolen devices.
> Download the file and open it in a browser. GitHub shows HTML files as source.

## Screenshots

| One-click autofill | Post-quantum extension popup |
|---|---|
| ![One-click autofill](assets/chrome-web-store/screenshot-02-autofill.png) | ![Post-quantum encryption](assets/chrome-web-store/screenshot-03-popup.png) |
| **Workspaces & vault health** | **Passkey and YubiKey unlock** |
| ![Workspaces for every secret type](assets/chrome-web-store/screenshot-04-health.png) | ![Passkey and YubiKey unlock](assets/chrome-web-store/screenshot-05-passkeys.png) |

## Features

| | |
|---|---|
| **Zero-knowledge** | Items are encrypted in the browser or extension. The server stores ciphertext and cannot read your vault, even while unsealed. |
| **Post-quantum** | Keys are shared with X-Wing (ML-KEM-768 + X25519) and signed with ML-DSA-65 + Ed25519. Data uses XChaCha20-Poly1305 and passwords are stretched with Argon2id (256 MiB). |
| **Seal and unseal** | The root key is split into Shamir shares (2 of 3 by default). Restarts, crashes and redeploys leave the server sealed until enough shares are entered. |
| **14 item types** | Login, API key, secret, SSH key, PGP key, certificate, database, server, crypto wallet, card, identity, Wi-Fi, secure note and recovery codes, plus custom fields. |
| **Built for developers** | TOTP codes, expiry reminders for keys and certificates, `.env` export, version and password history, and encrypted attachments up to 100 MB. |
| **Workspaces** | Personal and shared workspaces with signed membership, safety numbers to verify people, roles, and key rotation when someone is removed. |
| **Passkey unlock** | Unlock the web vault and the extension with a YubiKey, Windows Hello, Touch ID or a phone. The passkey's PRF secret wraps your account key, so the server checks who you are but still cannot open the vault. |
| **Vault health** | Weak, reused, old and breached passwords (Have I Been Pwned, k-anonymity through your server), weak SSH keys (DSA, short RSA, no passphrase) and anything expiring. Warnings can be dismissed and come back when the secret changes. |
| **Activity and alerts** | A hash-chained activity log of sign-ins, new devices, unseals, passkeys and backups, with alerts to your phone through ntfy or any webhook. |
| **Encrypted backups** | Scheduled backups of the database and attachments, sealed with the server key so only your unseal shares open them, each read back after writing as a restore test. |
| **Send** | Share text or a file (up to 100 MB) through an encrypted link with someone who has no account. Set when it is deleted (up to 31 days), a view limit and a password. The key is in the link, after the `#`, so the server never sees it. |
| **Organize** | Tags, archive, vault-only items, and sorting by name, last used, recently changed or recently added. |
| **Chrome extension** | Unlock, search, copy, TOTP, in-page fill for the page's own site, save and update prompts, and auto-lock. |
| **Easy to host** | One Docker Compose file for Dokploy, plain Docker or Caddy. A read-only, distroless API behind nginx with a strict CSP. |

## How it works

```mermaid
flowchart LR
  subgraph Device["Your device: vault lock"]
    MP[Master password] -->|Argon2id + HKDF| WK[Wrap key]
    RK[Recovery key, 24 words] --> AK
    WK --> AK[Account key]
    AK --> WS[Workspace keys] --> IK[Item keys] --> CT[Encrypted items]
  end
  subgraph Server["Server: server lock"]
    S1[Share] & S2[Share] -->|2 of 3| ROOT[Root key, memory only]
    ROOT --> DK[Data key]
  end
  CT -->|HTTPS| DK
  DK --> DB[(PostgreSQL, double-wrapped ciphertext)]
```

| Secret | What it is for | Shown | If you lose it |
|---|---|---|---|
| **Setup token** | Proves you deployed the server; needed to initialize it and create the owner | In the `api` log until setup is done | Restart the container to print a new one (before setup only) |
| **Unseal shares** | Rebuild the server's root key after every restart | Once, at initialization | Fine while enough remain. Below the threshold the data is unrecoverable |
| **Master password** | Unlocks your vault on every device; never sent to the server | You choose it | Use the recovery key to set a new one |
| **Recovery key** | A second way into your vault, used only to reset the master password | Once, at sign-up | Fine while you know the password. Lose both and the vault is gone |

## Quick start (local)

```sh
cp .env.example .env          # set POSTGRES_PASSWORD (and XVAULT_SETUP_TOKEN if you like)
docker compose -f docker-compose.yml -f docker-compose.local.yml up -d --build
docker compose logs api | grep "setup token"   # unless you set XVAULT_SETUP_TOKEN
```

Open http://localhost:8080, then:

1. Enter the setup token, initialize, and save the three unseal shares in three separate places.
2. Unseal with two of them. This proves your copies work before any data exists.
3. Create the owner account and write down the 24-word recovery key.

After any restart, unseal again in the browser or with `docker compose exec api /xvault unseal`.

## Deploy on Dokploy

1. Create a **Compose** service (not an Application) from this repository, compose path
   `./docker-compose.yml`, and turn on **Isolated Deployments**.
2. In **Environment**, set `POSTGRES_PASSWORD` to a long random value. Optionally set `XVAULT_SETUP_TOKEN`,
   and keep `XVAULT_SIGNUP_OPEN=false`.
3. In **Domains**, add your domain on service `web`, container port `8080`, with HTTPS and Let's Encrypt.
   Point an A record at the server. Do not add domains for `api` or `postgres`.
4. Deploy, read the setup token from the `api` logs, and finish setup in the browser.

The [guide](docs/guide.html) has the full settings table.

### Without Dokploy

```sh
XVAULT_DOMAIN=vault.example.com docker compose -f docker-compose.yml -f docker-compose.caddy.yml up -d --build
```

### Configuration

| Variable | Default | Purpose |
|---|---|---|
| `POSTGRES_PASSWORD` | (required) | Database password |
| `XVAULT_SETUP_TOKEN` | random, printed in the log | Token for first-run setup |
| `XVAULT_SIGNUP_OPEN` | `false` | Let more people create accounts, for example for shared workspaces |
| `XVAULT_DOMAIN` | | Your vault's domain. Pins passkeys to it, names the server in alerts, and is used by the Caddy override |
| `XVAULT_ALERT_NTFY_URL` | | An ntfy topic URL (for example `https://ntfy.sh/your-secret-topic`) for phone alerts |
| `XVAULT_ALERT_NTFY_TOKEN` | | Access token for a protected ntfy topic |
| `XVAULT_ALERT_WEBHOOK` | | URL that gets a JSON POST for each alert (Discord webhooks work as is) |
| `XVAULT_ALERT_EVENTS` | new device, repeated wrong passwords, recovery, password change, seal, unseal, passkey added, backup events | Comma-separated event kinds to alert on, or `all` |
| `XVAULT_BACKUP_INTERVAL_HOURS` | `24` | Hours between backups into the api's `/data/backups`; `0` turns them off |
| `XVAULT_BACKUP_KEEP` | `14` | How many backups to keep |
| `XVAULT_HTTP_PORT` | `8080` | Host port for the local override |

## Chrome extension

**From a release (easiest):**

1. Open the [latest release](https://github.com/FOZAEL/xVault/releases/latest) and download
   `xvault-extension-vX.Y.Z.zip`. If you like, check it with `sha256sum -c xvault-extension-vX.Y.Z.zip.sha256`.
2. Unzip it into a folder you will keep. Chrome loads the extension from that folder.
3. Open `chrome://extensions`, turn on **Developer mode**, click **Load unpacked** and pick the folder.
4. In the extension's options, enter your server address and allow access when Chrome asks.
   The extension only talks to that one server.
5. To update, unzip the new release over the same folder and click the reload icon on the xVault card.

**From source:** run `pnpm --filter @xvault/extension build` and load `apps/extension/dist` the same way.

What it does:

- Keys stay in memory and `chrome.storage.session`, never on disk. They are wiped on lock, after the
  auto-lock timeout (15 minutes by default), when the computer locks or the browser closes.
- Click the xVault button in a login field, or press <kbd>Ctrl</kbd>+<kbd>Shift</kbd>+<kbd>L</kbd>, to fill.
  It fills only logins saved for the page's site (registrable domain) and refuses frames from another site.
- After you sign in with a new or changed password, it offers to save or update it.

## Repository layout

| Path | What |
|---|---|
| `packages/crypto` | Shared TypeScript crypto used by the web vault and the extension |
| `apps/web` | React + Vite + Tailwind web vault, served by nginx |
| `apps/extension` | Chrome extension (Manifest V3) |
| `server` | Go API: seal and unseal, accounts, items, workspaces, attachments; PostgreSQL |
| `testvectors/v1.json` | Cross-language vectors that the TypeScript and Go code both test against |
| `docs/guide.html` | Visual setup and security guide |
| `docs/FORMAT.md` | Envelope and key hierarchy specification |

## Develop

```sh
pnpm install
pnpm --filter @xvault/crypto test     # TypeScript crypto + vectors
cd server && go test ./...            # Go 1.27+
pnpm --filter @xvault/web dev         # web vault on :5173, proxies to the API on :8080
pnpm e2e                              # full flow against a fresh local stack
XV_PASSWORD=... pnpm --filter @xvault/extension test:e2e   # extension in Chrome against the local stack
```

### Releasing

Push a version tag, for example `git tag v0.2.0 && git push origin v0.2.0`. The `release` workflow builds
the extension, stamps the version into its manifest, and attaches the zip and its SHA-256 to a GitHub
Release. Tags with a suffix (`v0.2.0-beta.1`) become pre-releases.

## Status

Milestones M0 to M4 are done: crypto, sealed server, web vault, all item types, workspaces and the Chrome
extension, followed by passkey unlock, vault health, the activity log with alerts, encrypted backups and tags.
Next up are storing passkeys for websites, a CLI that injects secrets into commands, rekeying unseal shares
and new recovery keys.

> [!WARNING]
> The cryptography follows published designs and is tested against fixed vectors, but it has not had an
> independent review yet. Keep an offline backup of anything you cannot afford to lose. See
> [SECURITY.md](SECURITY.md) to report a problem.

## License

[AGPL-3.0](LICENSE). If you run a modified xVault for others, you must share your changes.
