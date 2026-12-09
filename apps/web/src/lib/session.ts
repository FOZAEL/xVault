// SPDX-License-Identifier: AGPL-3.0-only
import type { UnlockedAccount } from "@xvault/crypto";

export interface Session {
  token: string;
  isOwner: boolean;
  account: UnlockedAccount;
  /** Master-wrapped Account Key, to re-check the master password locally (re-prompt). */
  wrappedAccountKey: string;
}

const EMAIL_KEY = "xvault.lastEmail";

export function rememberEmail(email: string) {
  localStorage.setItem(EMAIL_KEY, email);
}
export function lastEmail(): string {
  return localStorage.getItem(EMAIL_KEY) ?? "";
}
