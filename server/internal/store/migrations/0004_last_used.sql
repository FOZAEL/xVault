-- SPDX-License-Identifier: AGPL-3.0-only
-- When an item was last copied or filled. Plain metadata (no vault data),
-- updated without bumping the revision.
ALTER TABLE items ADD COLUMN last_used_at timestamptz;
