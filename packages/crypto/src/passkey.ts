// SPDX-License-Identifier: AGPL-3.0-only
// Passkey unlock. The WebAuthn PRF extension (hmac-secret on security keys)
// gives a 32-byte secret that only the authenticator can produce, and only
// after the user verifies (PIN, fingerprint, face). That secret wraps the
// Account Key, so a passkey replaces the master password on devices where it
// was set up, without the server ever being able to open the vault.
import { hkdf } from "@noble/hashes/hkdf.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { utf8, wipe } from "./encoding.js";
import { open, seal } from "./envelope.js";
import { ctx, unlockWithAccountKey, type UnlockedAccount } from "./account.js";
import type { AccountBundle } from "./types.js";

/** One PRF input for every xVault passkey, so sign-in can start before the user is known (discoverable credentials). */
export const PASSKEY_PRF_SALT: Uint8Array = sha256(utf8("xvault/v1/passkey-prf"));

const passkeyContext = (uid: string) => `passkey-${ctx.accountKey(uid)}`;

function wrapKeyFrom(prf: Uint8Array): Uint8Array {
  if (prf.length < 32) throw new Error("passkey: PRF output too short");
  return hkdf(sha256, prf, new Uint8Array(0), utf8("xvault/v1/passkey-wrap"), 32);
}

/** Wraps the Account Key with a passkey's PRF output. */
export function wrapAccountKeyForPasskey(account: UnlockedAccount, prf: Uint8Array): string {
  const k = wrapKeyFrom(prf);
  try {
    return seal(k, account.accountKey, { kid: "pk", context: passkeyContext(account.userId) });
  } finally {
    wipe(k);
  }
}

/** Opens the account with a passkey's PRF output and the wrapped key the server kept for that passkey. */
export function unlockWithPasskey(bundle: AccountBundle, passkeyWrappedAccountKey: string, prf: Uint8Array): UnlockedAccount {
  const k = wrapKeyFrom(prf);
  try {
    const ak = open(k, passkeyWrappedAccountKey, { context: passkeyContext(bundle.user_id), kid: "pk" });
    return unlockWithAccountKey(bundle, ak);
  } finally {
    wipe(k);
  }
}
