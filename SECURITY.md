# Security

xVault is pre-1.0 and has **not** had an independent security review. Do not
store secrets you cannot afford to lose or leak until it has.

Report vulnerabilities privately through GitHub security advisories on this
repository, not in public issues.

## Known limits (M1)

- The web vault is served by the same server it protects; a malicious server
  could serve modified code. The Chrome extension (M4) will be the trusted
  client for daily use.
- Server keys are held in normal Go memory (wiped on seal, best effort); there
  is no mlock/memguard yet. Core dumps are disabled in the Compose file.
- Rate limits are in memory per API process.
- `@noble/post-quantum` has no independent audit yet; versions are pinned and
  checked against Go's standard-library ML-DSA and Cloudflare CIRCL X-Wing by
  the shared test vectors.
