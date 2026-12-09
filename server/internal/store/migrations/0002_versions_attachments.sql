-- SPDX-License-Identifier: AGPL-3.0-only
-- M2: item history and encrypted attachments.

CREATE TABLE item_versions (
    item_id           uuid NOT NULL REFERENCES items(id) ON DELETE CASCADE,
    revision          bigint NOT NULL,
    key_version       integer NOT NULL,
    wrapped_item_key  text NOT NULL,
    data              text NOT NULL,
    created_at        timestamptz NOT NULL, -- when this revision was saved
    PRIMARY KEY (item_id, revision)
);

CREATE TABLE attachments (
    id          uuid PRIMARY KEY,
    item_id     uuid NOT NULL REFERENCES items(id) ON DELETE CASCADE,
    size        bigint NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX attachments_item_idx ON attachments(item_id);
