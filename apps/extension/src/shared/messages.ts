// SPDX-License-Identifier: AGPL-3.0-only
// Messages between extension pages (popup, options, in-page frames), the
// background service worker and content scripts.

export interface WorkspaceSummary {
  id: string;
  name: string;
  kind: "personal" | "shared";
  role: string;
}

export interface ItemSummary {
  id: string;
  workspaceId: string;
  workspace: string;
  type: string;
  name: string;
  subtitle: string;
  urls: string[];
  favorite: boolean;
  archived: boolean;
  hasTotp: boolean;
  canFill: boolean;
}

export interface Status {
  configured: boolean;
  serverUrl: string | null;
  locked: boolean;
  email: string | null;
  lockAfterMinutes: number;
  panelEnabled: boolean;
}

export type PageRequest =
  | { type: "status" }
  | { type: "setServer"; url: string }
  | { type: "setLockAfter"; minutes: number }
  | { type: "unlock"; email: string; password: string }
  | { type: "passkeyBegin" }
  | {
      type: "passkeyUnlock";
      challenge_id: string;
      credential_id: string;
      client_data_json: string;
      authenticator_data: string;
      signature: string;
      user_handle: string;
      /** The passkey's PRF output (base64url); it stays inside the extension. */
      prf: string;
    }
  | { type: "lock" }
  | { type: "list"; pageUrl?: string }
  | { type: "get"; id: string }
  | { type: "totp"; id: string }
  | { type: "fillActiveTab"; id: string }
  | { type: "menuItems" }
  | { type: "fillFromMenu"; id: string }
  | { type: "closeMenu" }
  | { type: "pendingSave" }
  | { type: "confirmSave" }
  | { type: "dismissSave"; never?: boolean }
  | { type: "setArchived"; id: string; archived: boolean }
  | { type: "trashItem"; id: string }
  | { type: "addLogin"; name: string; url: string; username: string; password: string; workspaceId?: string }
  | { type: "sync" }
  | { type: "setPanelEnabled"; enabled: boolean }
  | { type: "panelState" }
  | { type: "fillFromPanel"; id: string }
  | { type: "closePanel"; never?: boolean }
  | { type: "openUnlock" }
  | { type: "openAndFill"; id: string }
  | { type: "addItem"; item: import("@xvault/crypto").Item; workspaceId?: string }
  | { type: "createSend"; text: string; name: string; hidden: boolean; hours: number; maxViews: number | null; password: string }
  | { type: "scheduleClipboardClear"; id?: string };

export type ContentRequest =
  | { type: "forms"; count: number; signIn: boolean; page: string }
  | { type: "openMenu" }
  | { type: "submitted"; username: string; password: string }
  | { type: "passwordStep" };

/** Background -> content script. */
export type ContentCommand =
  | { type: "fill"; username?: string; password?: string; totp?: string }
  | { type: "showMenu" }
  | { type: "hideMenu" }
  | { type: "showSave" }
  | { type: "showPanel"; height: number }
  | { type: "hidePanel" }
  | { type: "hideSave" }
  | { type: "ping" };

export type Reply<T = unknown> = { ok: true; data: T } | { ok: false; error: string };

export async function send<T>(msg: PageRequest): Promise<T> {
  const r = (await chrome.runtime.sendMessage(msg)) as Reply<T> | undefined;
  if (!r) throw new Error("xVault background is not responding");
  if (!r.ok) throw new Error(r.error);
  return r.data;
}
