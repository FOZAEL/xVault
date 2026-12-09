// SPDX-License-Identifier: AGPL-3.0-only
import { setArgon2Implementation, type KdfParams } from "@xvault/crypto";

let worker: Worker | null = null;
let seq = 0;
const pending = new Map<number, { resolve: (b: Uint8Array) => void; reject: (e: Error) => void }>();

function getWorker(): Worker {
  if (!worker) {
    worker = new Worker(new URL("./argon2.worker.ts", import.meta.url), { type: "module" });
    worker.onmessage = (e: MessageEvent<{ id: number; out?: Uint8Array; error?: string }>) => {
      const p = pending.get(e.data.id);
      if (!p) return;
      pending.delete(e.data.id);
      if (e.data.out) p.resolve(e.data.out);
      else p.reject(new Error(e.data.error ?? "argon2 failed"));
    };
  }
  return worker;
}

export function installArgon2Worker() {
  setArgon2Implementation(
    (password: Uint8Array, salt: Uint8Array, p: KdfParams) =>
      new Promise((resolve, reject) => {
        const id = ++seq;
        pending.set(id, { resolve, reject });
        const pw = password.slice();
        password.fill(0);
        getWorker().postMessage({ id, password: pw, salt: salt.slice(), p }, [pw.buffer]);
      }),
  );
}
