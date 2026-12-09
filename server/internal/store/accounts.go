// SPDX-License-Identifier: AGPL-3.0-only
package store

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

type User struct {
	ID                        string
	EmailIndex                []byte
	EmailEnc                  string
	IsOwner                   bool
	KDF                       json.RawMessage
	Salt                      string
	AuthVerifier              string
	RecoveryVerifier          []byte
	WrappedAccountKey         string
	RecoveryWrappedAccountKey string
	PublicKeys                json.RawMessage
	WrappedPrivateKeys        string
}

type Workspace struct {
	ID            string
	OwnerID       string
	Kind          string
	KeyVersion    int
	EncryptedMeta string
}

type Member struct {
	WorkspaceID string
	UserID      string
	Role        string
	KeyVersion  int
	WrappedKey  string
}

func (s *Store) CountUsers(ctx context.Context) (int, error) {
	var n int
	err := s.DB.QueryRow(ctx, `SELECT count(*) FROM users`).Scan(&n)
	return n, err
}

// CreateUser inserts the user, their personal workspace and owner membership in one transaction.
// The first user on the instance becomes the owner (isOwner computed inside the transaction).
func (s *Store) CreateUser(ctx context.Context, u *User, ws *Workspace, m *Member, ownerIfFirst bool) (bool, error) {
	tx, err := s.DB.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.Serializable})
	if err != nil {
		return false, err
	}
	defer tx.Rollback(ctx)
	var n int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM users`).Scan(&n); err != nil {
		return false, err
	}
	isOwner := ownerIfFirst && n == 0
	_, err = tx.Exec(ctx, `INSERT INTO users (id, email_index, email_enc, is_owner, kdf, salt, auth_verifier,
		recovery_verifier, wrapped_account_key, recovery_wrapped_account_key, public_keys, wrapped_private_keys)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`,
		u.ID, u.EmailIndex, u.EmailEnc, isOwner, u.KDF, u.Salt, u.AuthVerifier, u.RecoveryVerifier,
		u.WrappedAccountKey, u.RecoveryWrappedAccountKey, u.PublicKeys, u.WrappedPrivateKeys)
	if err != nil {
		var pe *pgconn.PgError
		if errors.As(err, &pe) && pe.Code == "23505" {
			return false, ErrConflict
		}
		return false, err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO workspaces (id, owner_id, kind, key_version, encrypted_meta) VALUES ($1,$2,$3,$4,$5)`,
		ws.ID, u.ID, ws.Kind, ws.KeyVersion, ws.EncryptedMeta); err != nil {
		var pe *pgconn.PgError
		if errors.As(err, &pe) && pe.Code == "23505" {
			return false, ErrConflict
		}
		return false, err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO workspace_members (workspace_id, user_id, role, key_version, wrapped_key) VALUES ($1,$2,$3,$4,$5)`,
		m.WorkspaceID, u.ID, m.Role, m.KeyVersion, m.WrappedKey); err != nil {
		return false, err
	}
	return isOwner, tx.Commit(ctx)
}

const userCols = `id, email_index, email_enc, is_owner, kdf, salt, auth_verifier, recovery_verifier,
	wrapped_account_key, recovery_wrapped_account_key, public_keys, wrapped_private_keys`

func scanUser(row pgx.Row) (*User, error) {
	var u User
	err := row.Scan(&u.ID, &u.EmailIndex, &u.EmailEnc, &u.IsOwner, &u.KDF, &u.Salt, &u.AuthVerifier,
		&u.RecoveryVerifier, &u.WrappedAccountKey, &u.RecoveryWrappedAccountKey, &u.PublicKeys, &u.WrappedPrivateKeys)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	return &u, err
}

func (s *Store) UserByEmailIndex(ctx context.Context, idx []byte) (*User, error) {
	return scanUser(s.DB.QueryRow(ctx, `SELECT `+userCols+` FROM users WHERE email_index=$1`, idx))
}

func (s *Store) UserByID(ctx context.Context, id string) (*User, error) {
	return scanUser(s.DB.QueryRow(ctx, `SELECT `+userCols+` FROM users WHERE id=$1`, id))
}

// UpdatePassword replaces the password-derived fields and drops every session.
func (s *Store) UpdatePassword(ctx context.Context, userID string, kdf json.RawMessage, salt, verifier, wrappedAK string) error {
	tx, err := s.DB.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	tag, err := tx.Exec(ctx, `UPDATE users SET kdf=$2, salt=$3, auth_verifier=$4, wrapped_account_key=$5, updated_at=now() WHERE id=$1`,
		userID, kdf, salt, verifier, wrappedAK)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return ErrNotFound
	}
	if _, err := tx.Exec(ctx, `DELETE FROM sessions WHERE user_id=$1`, userID); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (s *Store) MembershipsForUser(ctx context.Context, userID string) ([]Workspace, []Member, error) {
	rows, err := s.DB.Query(ctx, `SELECT w.id, w.owner_id, w.kind, w.key_version, w.encrypted_meta,
		m.role, m.key_version, m.wrapped_key
		FROM workspace_members m JOIN workspaces w ON w.id = m.workspace_id
		WHERE m.user_id=$1 ORDER BY w.created_at`, userID)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	var wss []Workspace
	var ms []Member
	for rows.Next() {
		var w Workspace
		m := Member{UserID: userID}
		if err := rows.Scan(&w.ID, &w.OwnerID, &w.Kind, &w.KeyVersion, &w.EncryptedMeta, &m.Role, &m.KeyVersion, &m.WrappedKey); err != nil {
			return nil, nil, err
		}
		m.WorkspaceID = w.ID
		wss = append(wss, w)
		ms = append(ms, m)
	}
	return wss, ms, rows.Err()
}

func (s *Store) MemberRole(ctx context.Context, workspaceID, userID string) (string, int, error) {
	var role string
	var kv int
	err := s.DB.QueryRow(ctx, `SELECT m.role, w.key_version FROM workspace_members m JOIN workspaces w ON w.id=m.workspace_id
		WHERE m.workspace_id=$1 AND m.user_id=$2`, workspaceID, userID).Scan(&role, &kv)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", 0, ErrNotFound
	}
	return role, kv, err
}

// --- sessions ----------------------------------------------------------------

type Session struct {
	UserID    string
	Kind      string
	ExpiresAt time.Time
}

func (s *Store) CreateSession(ctx context.Context, hash []byte, userID, kind string, exp time.Time) error {
	_, err := s.DB.Exec(ctx, `INSERT INTO sessions (token_hash, user_id, kind, expires_at) VALUES ($1,$2,$3,$4)`, hash, userID, kind, exp)
	return err
}

func (s *Store) SessionByHash(ctx context.Context, hash []byte) (*Session, error) {
	var se Session
	err := s.DB.QueryRow(ctx, `SELECT user_id, kind, expires_at FROM sessions WHERE token_hash=$1 AND expires_at > now()`, hash).
		Scan(&se.UserID, &se.Kind, &se.ExpiresAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	return &se, err
}

func (s *Store) DeleteSession(ctx context.Context, hash []byte) error {
	_, err := s.DB.Exec(ctx, `DELETE FROM sessions WHERE token_hash=$1`, hash)
	return err
}

func (s *Store) DeleteAllSessions(ctx context.Context) error {
	_, err := s.DB.Exec(ctx, `DELETE FROM sessions`)
	return err
}

func (s *Store) PurgeExpiredSessions(ctx context.Context) error {
	_, err := s.DB.Exec(ctx, `DELETE FROM sessions WHERE expires_at <= now()`)
	return err
}
