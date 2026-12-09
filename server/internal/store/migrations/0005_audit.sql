-- SPDX-License-Identifier: AGPL-3.0-only
-- Append-only activity log, hash-chained: hash = SHA-256(prev_hash || entry).
-- Editing or deleting a row breaks the chain from that row on.
CREATE TABLE audit_events (
    id         bigserial PRIMARY KEY,
    at         timestamptz NOT NULL DEFAULT now(),
    user_id    uuid,
    kind       text NOT NULL,
    ip         text NOT NULL DEFAULT '',
    device     text NOT NULL DEFAULT '',
    detail     text NOT NULL DEFAULT '',
    prev_hash  bytea NOT NULL,
    hash       bytea NOT NULL
);
CREATE INDEX audit_events_user_idx ON audit_events(user_id, id);

-- Devices that have signed in, so a new one can raise an alert.
CREATE TABLE devices (
    user_id     uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    device_hash bytea NOT NULL,
    label       text NOT NULL,
    first_seen  timestamptz NOT NULL DEFAULT now(),
    last_seen   timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (user_id, device_hash)
);
