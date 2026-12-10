// SPDX-License-Identifier: AGPL-3.0-only
// Copies the canonical xVault app icons from assets/chrome-web-store/ into
// apps/extension/public/icons/ so toolbar and Chrome Web Store icons always match.
import { copyFileSync, mkdirSync } from "node:fs";

mkdirSync(new URL("../public/icons/", import.meta.url), { recursive: true });
for (const s of [16, 32, 48, 128]) {
  copyFileSync(
    new URL(`../../../assets/chrome-web-store/icon-${s}.png`, import.meta.url),
    new URL(`../public/icons/${s}.png`, import.meta.url),
  );
}
