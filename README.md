# xVault

A self-hosted, zero-knowledge password and secrets manager with post-quantum
encryption and a Key Vault-style sealed server.

- **End-to-end encrypted.** Every item is encrypted in your browser. The server
  stores only ciphertext and cannot read your vault, even when unsealed.
- **Post-quantum.** Keys are shared with X-Wing (ML-KEM-768 + X25519) and signed
  with ML-DSA-65 + Ed25519. Data uses XChaCha20-Poly1305; passwords are
  stretched with Argon2id.
- **Seal and unseal.** The server starts sealed after every restart. Its root
  key is split into Shamir shares (default 2 of 3) and nothing is served until
  enough shares are entered.
- **Self-hostable.** One Docker Compose file for Dokploy, plain Docker or Caddy.

> Status: milestone M1 (sealed server, one user, logins and secure notes in the
> web vault). Not yet independently reviewed; see [SECURITY.md](SECURITY.md).

## Layout

| Path | What |
|------|------|
| `packages/crypto` | Shared TypeScript crypto (web vault and Chrome extension) |
| `apps/web` | React + Vite + Tailwind web vault, served by nginx |
| `apps/extension` | Chrome extension (Manifest V3): unlock, search, copy, TOTP, in-page fill, save prompts |
| `server` | Go API: seal/unseal, accounts, items; PostgreSQL |
| `testvectors/v1.json` | Cross-language vectors both sides test against |
| `docs/FORMAT.md` | Envelope and key hierarchy specification |

## Run it locally

```sh
cp .env.example .env          # set POSTGRES_PASSWORD (and XVAULT_SETUP_TOKEN if you like)
docker compose -f docker-compose.yml -f docker-compose.local.yml up -d --build
docker compose logs api | grep "setup token"   # unless you set XVAULT_SETUP_TOKEN
```

Open http://localhost:8080 and follow the setup screen:

1. Enter the setup token, initialize, and save the three unseal shares
   (separately, offline).
2. Unseal with two of them.
3. Create the owner account and write down the 24-word recovery key.

After any restart the server is sealed again; unseal in the browser or with
`docker compose exec api /xvault unseal`.

## Deploy on Dokploy

1. Create a **Compose** application from this repository (compose path
   `docker-compose.yml`) and enable **Isolated Deployments**.
2. In **Environment**, set `POSTGRES_PASSWORD` (and optionally
   `XVAULT_SETUP_TOKEN`).
3. In **Domains**, add your domain on service `web`, container port `8080`,
   with HTTPS and Let's Encrypt. Point an A record at the server.
4. Deploy, read the setup token from the `api` logs, and finish setup in the
   browser.

## Self-host without Dokploy

```sh
XVAULT_DOMAIN=vault.example.com docker compose -f docker-compose.yml -f docker-compose.caddy.yml up -d --build
```

## Chrome extension

**From a release (easiest):**

1. Open the [latest release](https://github.com/FOZAEL/xVault/releases/latest) and download `xvault-extension-vX.Y.Z.zip`
   (optionally check it against the `.sha256` file next to it: `sha256sum -c xvault-extension-vX.Y.Z.zip.sha256`).
2. Unzip it into a folder you will keep. Chrome loads the extension from that folder, so do not delete it.
3. Open `chrome://extensions`, turn on **Developer mode** (top right), click **Load unpacked** and pick the unzipped folder.
4. To update, unzip the new release over the same folder and click the reload icon on the xVault card.

**From source:** run `pnpm --filter @xvault/extension build` and load `apps/extension/dist` the same way.

**Publishing a release:** push a version tag, for example `git tag v0.2.0 && git push origin v0.2.0`. The
`release` workflow builds the extension, stamps the tag's version into the manifest, and attaches the zip and its
SHA-256 to a GitHub Release. Tags with a suffix (`v0.2.0-beta.1`) become pre-releases.

After loading it, open the extension's options, enter your server address (for example `https://xvault.example.com`) and allow
access when Chrome asks. The extension only talks to that one server.

- Unlock with your master password. Keys stay in memory and `chrome.storage.session` (never on disk)
  and are wiped on lock, after the auto-lock timeout (15 minutes by default), when the computer locks or the browser closes.
- Click the xVault button in a login field, or press Ctrl+Shift+L, to fill. xVault fills only logins saved for the
  page's site (registrable domain) and refuses frames from another site.
- After you sign in with a new or changed password, xVault offers to save or update it.

## Develop

```sh
pnpm install
pnpm --filter @xvault/crypto test     # TypeScript crypto + vectors
cd server && go test ./...            # Go (1.27+)
pnpm --filter @xvault/web dev         # web vault on :5173, proxies to the API on :8080
pnpm e2e                              # full flow against a fresh local stack
XV_PASSWORD=... pnpm --filter @xvault/extension test:e2e   # extension in Chromium against the local stack
```

## License

[AGPL-3.0](LICENSE). If you run a modified xVault for others, you must share
your changes.
