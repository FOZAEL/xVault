-- SPDX-License-Identifier: AGPL-3.0-only
-- Passkeys (WebAuthn) that unlock an account. wrapped_account_key is the
-- Account Key wrapped by the passkey's PRF secret on the client, sealed again
-- by the server key; the server alone cannot open it.
CREATE TABLE webauthn_credentials (
    id                   bytea PRIMARY KEY,
    user_id              uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name                 text NOT NULL,
    public_key           bytea NOT NULL,
    sign_count           bigint NOT NULL DEFAULT 0,
    wrapped_account_key  text NOT NULL,
    created_at           timestamptz NOT NULL DEFAULT now(),
    last_used_at         timestamptz
);
CREATE INDEX webauthn_credentials_user_idx ON webauthn_credentials(user_id);
