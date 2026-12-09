-- SPDX-License-Identifier: AGPL-3.0-only
-- xVault schema v1. Every text column holding key material or vault data
-- stores an envelope (docs/FORMAT.md), usually a client envelope wrapped
-- again by the server's sealed data key.

CREATE TABLE seal_config (
    id            smallint PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    shares        smallint NOT NULL,
    threshold     smallint NOT NULL,
    root_key_enc  text     NOT NULL, -- root key sealed by the unseal key
    keyring_enc   text     NOT NULL, -- keyring JSON sealed by the root key
    created_at    timestamptz NOT NULL DEFAULT now(),
    updated_at    timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE users (
    id                            uuid PRIMARY KEY,
    email_index                   bytea NOT NULL UNIQUE, -- HMAC blind index
    email_enc                     text  NOT NULL,
    is_owner                      boolean NOT NULL DEFAULT false,
    kdf                           jsonb NOT NULL,
    salt                          text  NOT NULL,
    auth_verifier                 text  NOT NULL, -- argon2id(auth key), sealed
    recovery_verifier             bytea NOT NULL, -- HMAC(recovery auth key)
    wrapped_account_key           text  NOT NULL,
    recovery_wrapped_account_key  text  NOT NULL,
    public_keys                   jsonb NOT NULL,
    wrapped_private_keys          text  NOT NULL, -- JSON, sealed
    created_at                    timestamptz NOT NULL DEFAULT now(),
    updated_at                    timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE sessions (
    token_hash  bytea PRIMARY KEY,
    user_id     uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    kind        text NOT NULL CHECK (kind IN ('full', 'recovery')),
    created_at  timestamptz NOT NULL DEFAULT now(),
    expires_at  timestamptz NOT NULL
);
CREATE INDEX sessions_user_idx ON sessions(user_id);

CREATE TABLE workspaces (
    id              uuid PRIMARY KEY,
    owner_id        uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    kind            text NOT NULL CHECK (kind IN ('personal', 'shared')),
    key_version     integer NOT NULL DEFAULT 1,
    encrypted_meta  text NOT NULL,
    created_at      timestamptz NOT NULL DEFAULT now(),
    updated_at      timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE workspace_members (
    workspace_id  uuid NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    user_id       uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role          text NOT NULL CHECK (role IN ('owner', 'admin', 'editor', 'viewer')),
    key_version   integer NOT NULL,
    wrapped_key   text NOT NULL,
    created_at    timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (workspace_id, user_id)
);
CREATE INDEX workspace_members_user_idx ON workspace_members(user_id);

CREATE TABLE items (
    id                uuid PRIMARY KEY,
    workspace_id      uuid NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    key_version       integer NOT NULL,
    wrapped_item_key  text NOT NULL,
    data              text NOT NULL,
    revision          bigint NOT NULL DEFAULT 1,
    created_at        timestamptz NOT NULL DEFAULT now(),
    updated_at        timestamptz NOT NULL DEFAULT now(),
    deleted_at        timestamptz
);
CREATE INDEX items_workspace_idx ON items(workspace_id);
