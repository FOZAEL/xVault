// SPDX-License-Identifier: AGPL-3.0-only
let timer: number | undefined;

/** Copy, then clear the clipboard after 30 seconds if it still holds the value. */
export async function copySecret(value: string) {
  await navigator.clipboard.writeText(value);
  window.clearTimeout(timer);
  timer = window.setTimeout(async () => {
    try {
      if ((await navigator.clipboard.readText()) === value) await navigator.clipboard.writeText("");
    } catch {
      /* reading the clipboard needs focus/permission; best effort */
    }
  }, 30_000);
}
