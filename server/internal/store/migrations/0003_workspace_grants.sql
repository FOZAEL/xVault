-- SPDX-License-Identifier: AGPL-3.0-only
-- M3: signed membership grants (JSON + hybrid ML-DSA-65/Ed25519 signature).
ALTER TABLE workspace_members ADD COLUMN grant_json text;
ALTER TABLE workspace_members ADD COLUMN grant_sig text;
