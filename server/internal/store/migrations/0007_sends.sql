-- SPDX-License-Identifier: AGPL-3.0-only
-- Sends: text or files shared by link with people who have no account. data and
-- owner_data are client envelopes, sealed again by the server key. A file is
-- stored client-encrypted in DATA_DIR/sends/<id>. access_hash is SHA-256 of a
-- 256-bit key derived from the link (and the password, if there is one).
CREATE TABLE sends (
    id              uuid PRIMARY KEY,
    user_id         uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    kind            text NOT NULL CHECK (kind IN ('text', 'file')),
    access_hash     bytea NOT NULL,
    has_password    boolean NOT NULL DEFAULT false,
    data            text NOT NULL,
    owner_data      text NOT NULL,
    file_size       bigint, -- NULL for text, and for a file until its upload finishes
    max_views       integer CHECK (max_views > 0),
    views           integer NOT NULL DEFAULT 0,
    disabled        boolean NOT NULL DEFAULT false,
    created_at      timestamptz NOT NULL DEFAULT now(),
    expires_at      timestamptz NOT NULL,
    last_viewed_at  timestamptz
);
CREATE INDEX sends_user_idx ON sends(user_id);
CREATE INDEX sends_expires_idx ON sends(expires_at);
