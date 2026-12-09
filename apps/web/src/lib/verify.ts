// SPDX-License-Identifier: AGPL-3.0-only
import { ctx, deriveLogin, open, wipe, type KdfParams } from "@xvault/crypto";
import { api } from "./api";
import type { Session } from "./session";

/** Checks the master password locally by unwrapping the Account Key. */
export async function checkMasterPassword(session: Session, password: string): Promise<boolean> {
  const pre = await api.prelogin(session.account.email);
  const { wrapKey } = await deriveLogin(password, pre.salt, pre.kdf as KdfParams);
  try {
    const ak = open(wrapKey, session.wrappedAccountKey, { context: ctx.accountKey(session.account.userId), kid: "mwk" });
    wipe(ak);
    return true;
  } catch {
    return false;
  } finally {
    wipe(wrapKey);
  }
}

/** Proves the master password to the server (for seal and password change). */
export async function authKeyFor(email: string, password: string): Promise<string> {
  const pre = await api.prelogin(email);
  const { authKey, wrapKey } = await deriveLogin(password, pre.salt, pre.kdf as KdfParams);
  wipe(wrapKey);
  return authKey;
}
