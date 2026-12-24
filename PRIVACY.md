# Privacy Policy

*For the xVault web vault and the xVault browser extension. Last updated 24 December 2026.*

> **In short:** xVault is a password manager you host yourself. The extension talks only to the xVault server whose address you enter. Your vault is encrypted on your device before it is sent, so not even that server can read it. The extension's publisher receives no data at all: no analytics, no telemetry, no ads, no tracking.

## Who handles your data

Each xVault server is run by whoever installs it: you, your company, or someone you trust. That operator is responsible for the server and the data stored on it. The publisher of the extension does not run a server for you, and nothing from the extension is sent to the publisher.

## What the extension stores and sends

| Data | Where it goes | Why |
|---|---|---|
| Your vault items (passwords, keys, notes and other secrets) | Encrypted on your device, then stored on your xVault server | To keep and sync your vault. The server stores ciphertext only. |
| Your master password | Never leaves your device | Used only to derive your keys (Argon2id). |
| Your email address | Your xVault server, and this browser (to prefill the unlock screen) | To sign you in. |
| Passkey sign-in data | Your xVault server (signature only) | To check a passkey unlock. The passkey's PRF secret stays on your device. |
| Page address and login form fields of the tab you are on | Stays in the extension | To suggest and fill the matching login, and to offer to save a new one. Page content is never sent anywhere. |
| A random device ID, your browser and system name, and your IP address | Your xVault server | So the server's activity log can show sign-ins and warn you about new devices. |
| Settings (server address, auto-lock time, "never on this site" choices as hashes) | This browser (`chrome.storage.local`) | To remember your preferences. |
| Unlocked keys and the session | This browser's memory (`chrome.storage.session`), cleared on lock and when the browser closes | So the extension stays unlocked until it auto-locks. |

## Send links

When you share text or a file with Send, it is encrypted on your device and stored on your xVault server until the time you chose, at most 31 days. The key is in the part of the link that browsers do not send to servers. Anyone who has the whole link, and the password if you set one, can open it. The server's activity log records the time, IP address and browser of each opening so the sender can see it. Your email address is shown to the recipient only if you turn that on.

## Breach checks

When you ask the web vault to check for breached passwords, your xVault server asks [Have I Been Pwned](https://haveibeenpwned.com/Passwords) for hashes that share the first 5 characters of each password's SHA-1 hash. The password and its full hash never leave your device.

## What we do not do

- No analytics, telemetry, crash reporting, or advertising.
- No selling, renting, or sharing of data with anyone.
- No use of your data for anything other than the password manager features you use.
- No remote code: everything the extension runs ships inside it.

xVault's use and transfer of information received from browser APIs adheres to the [Chrome Web Store User Data Policy](https://developer.chrome.com/docs/webstore/program-policies/user-data-policy), including the Limited Use requirements.

## Clipboard

When you copy a secret, xVault clears the clipboard after 30 seconds if it still holds that secret.

## Deleting your data

Lock the extension and remove it to delete everything it stored in your browser. Data on your xVault server can be deleted in the web vault, or by the server's operator.

## Changes

If this policy changes, the new version is published at this address with a new date.

## Contact

For questions about data on a particular server, contact that server's operator. For questions about the extension, open an issue at <https://github.com/FOZAEL/xVault/issues> or see [SECURITY.md](SECURITY.md) for private security disclosures.
