// SPDX-License-Identifier: AGPL-3.0-only
// Runs Argon2id off the main thread. Receives and returns raw bytes only.
import { argon2Local, type KdfParams } from "@xvault/crypto";

self.onmessage = async (e: MessageEvent<{ id: number; password: Uint8Array; salt: Uint8Array; p: KdfParams }>) => {
  const { id, password, salt, p } = e.data;
  try {
    const out = await argon2Local(password, salt, p);
    password.fill(0);
    (self as unknown as Worker).postMessage({ id, out }, [out.buffer]);
  } catch (err) {
    (self as unknown as Worker).postMessage({ id, error: String(err) });
  }
};
