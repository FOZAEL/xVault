// SPDX-License-Identifier: AGPL-3.0-only
// Stamp a release version into the built manifest: node scripts/set-version.mjs v1.2.3[-beta.1]
// Chrome needs 1-4 dot-separated integers in "version"; the full tag goes in "version_name".
import { readFileSync, writeFileSync } from "node:fs";

const tag = process.argv[2] ?? "";
const m = /^v?(\d+)\.(\d+)\.(\d+)(?:-(.+))?$/.exec(tag);
if (!m) throw new Error(`not a version tag: "${tag}" (expected v1.2.3 or v1.2.3-beta.1)`);
const path = new URL("../dist/manifest.json", import.meta.url);
const manifest = JSON.parse(readFileSync(path, "utf8"));
manifest.version = `${m[1]}.${m[2]}.${m[3]}`;
manifest.version_name = tag.replace(/^v/, "");
writeFileSync(path, JSON.stringify(manifest, null, 2) + "\n");
console.log(`manifest version ${manifest.version} (${manifest.version_name})`);
