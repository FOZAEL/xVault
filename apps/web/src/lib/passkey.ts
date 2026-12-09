// SPDX-License-Identifier: AGPL-3.0-only
import { PASSKEY_PRF_SALT, fromB64url, toB64url, unlockWithPasskey, wrapAccountKeyForPasskey, wipe, type UnlockedAccount } from "@xvault/crypto";
import { api } from "./api";
import { authKeyFor } from "./verify";

const buf = (s: string) => fromB64url(s) as Uint8Array<ArrayBuffer>;
const b64 = (b: ArrayBuffer) => toB64url(new Uint8Array(b));

export function passkeysSupported(): boolean {
  return typeof window.PublicKeyCredential === "function" && window.isSecureContext;
}

type PrfResults = { enabled?: boolean; results?: { first?: ArrayBuffer } };
const prfOf = (c: PublicKeyCredential) => (c.getClientExtensionResults() as { prf?: PrfResults }).prf;

const NO_PRF =
  "This passkey can sign in but cannot unlock a vault: it does not support the PRF extension. Use a recent Chrome, Edge or Safari with a YubiKey 5, Windows Hello, Google Password Manager or iCloud Keychain.";

/** Adds a passkey that unlocks this account. Needs the master password once. */
export async function addPasskey(account: UnlockedAccount, name: string, masterPassword: string): Promise<void> {
  const authKey = await authKeyFor(account.email, masterPassword); // checked by the server at the end
  const begin = await api.passkeyRegisterBegin();
  const o = begin.options;
  const cred = (await navigator.credentials.create({
    publicKey: {
      ...o,
      challenge: buf(o.challenge),
      user: { ...o.user, id: buf(o.user.id) },
      excludeCredentials: o.excludeCredentials.map((c) => ({ type: "public-key" as const, id: buf(c.id) })),
      extensions: { prf: { eval: { first: PASSKEY_PRF_SALT as Uint8Array<ArrayBuffer> } } } as AuthenticationExtensionsClientInputs,
    },
  })) as PublicKeyCredential | null;
  if (!cred) throw new Error("No passkey was created.");
  const att = cred.response as AuthenticatorAttestationResponse;
  let prf = prfOf(cred);
  if (!prf?.enabled && !prf?.results?.first) throw new Error(NO_PRF);
  let secret = prf.results?.first;
  if (!secret) {
    // Many authenticators only return the PRF value when signing in: ask once more for it.
    const again = (await navigator.credentials.get({
      publicKey: {
        challenge: crypto.getRandomValues(new Uint8Array(32)),
        rpId: o.rp.id,
        allowCredentials: [{ type: "public-key", id: cred.rawId }],
        userVerification: "required",
        extensions: { prf: { eval: { first: PASSKEY_PRF_SALT as Uint8Array<ArrayBuffer> } } } as AuthenticationExtensionsClientInputs,
      },
    })) as PublicKeyCredential | null;
    prf = again ? prfOf(again) : undefined;
    secret = prf?.results?.first;
    if (!secret) throw new Error(NO_PRF);
  }
  const prfBytes = new Uint8Array(secret);
  const wrapped = wrapAccountKeyForPasskey(account, prfBytes);
  wipe(prfBytes);
  await api.passkeyRegisterFinish({
    challenge_id: begin.challenge_id,
    name,
    client_data_json: b64(att.clientDataJSON),
    attestation_object: b64(att.attestationObject),
    wrapped_account_key: wrapped,
    auth_key: authKey,
  });
}

/** Signs in and unlocks with a passkey: no email or master password. */
export async function signInWithPasskey() {
  const begin = await api.passkeyLoginBegin();
  const o = begin.options;
  const cred = (await navigator.credentials.get({
    publicKey: {
      challenge: buf(o.challenge),
      rpId: o.rpId,
      timeout: o.timeout,
      userVerification: "required",
      extensions: { prf: { eval: { first: PASSKEY_PRF_SALT as Uint8Array<ArrayBuffer> } } } as AuthenticationExtensionsClientInputs,
    },
  })) as PublicKeyCredential | null;
  if (!cred) throw new Error("No passkey was chosen.");
  const secret = prfOf(cred)?.results?.first;
  if (!secret) throw new Error(NO_PRF);
  const r = cred.response as AuthenticatorAssertionResponse;
  if (!r.userHandle) throw new Error("This passkey did not say which account it belongs to.");
  const res = await api.passkeyLoginFinish({
    challenge_id: begin.challenge_id,
    credential_id: b64(cred.rawId),
    client_data_json: b64(r.clientDataJSON),
    authenticator_data: b64(r.authenticatorData),
    signature: b64(r.signature),
    user_handle: b64(r.userHandle),
  });
  const prf = new Uint8Array(secret);
  try {
    const account = unlockWithPasskey(res.account, res.passkey_wrapped_account_key, prf);
    return { res, account };
  } finally {
    wipe(prf);
  }
}
