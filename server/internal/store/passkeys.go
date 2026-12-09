// SPDX-License-Identifier: AGPL-3.0-only
package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

type Passkey struct {
	ID                []byte
	UserID            string
	Name              string
	PublicKey         []byte
	SignCount         uint32
	WrappedAccountKey string
	CreatedAt         time.Time
	LastUsedAt        *time.Time
}

const passkeyCols = `id, user_id, name, public_key, sign_count, wrapped_account_key, created_at, last_used_at`

func scanPasskey(row pgx.Row) (*Passkey, error) {
	var p Passkey
	var n int64
	err := row.Scan(&p.ID, &p.UserID, &p.Name, &p.PublicKey, &n, &p.WrappedAccountKey, &p.CreatedAt, &p.LastUsedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	p.SignCount = uint32(n)
	return &p, err
}

func (s *Store) CreatePasskey(ctx context.Context, p *Passkey) error {
	_, err := s.DB.Exec(ctx, `INSERT INTO webauthn_credentials (id, user_id, name, public_key, sign_count, wrapped_account_key)
		VALUES ($1,$2,$3,$4,$5,$6)`, p.ID, p.UserID, p.Name, p.PublicKey, int64(p.SignCount), p.WrappedAccountKey)
	var pe *pgconn.PgError
	if errors.As(err, &pe) && pe.Code == "23505" {
		return ErrConflict
	}
	return err
}

func (s *Store) PasskeyByID(ctx context.Context, id []byte) (*Passkey, error) {
	return scanPasskey(s.DB.QueryRow(ctx, `SELECT `+passkeyCols+` FROM webauthn_credentials WHERE id=$1`, id))
}

func (s *Store) PasskeysForUser(ctx context.Context, userID string) ([]Passkey, error) {
	rows, err := s.DB.Query(ctx, `SELECT `+passkeyCols+` FROM webauthn_credentials WHERE user_id=$1 ORDER BY created_at`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Passkey{}
	for rows.Next() {
		p, err := scanPasskey(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *p)
	}
	return out, rows.Err()
}

// UsePasskey stores the new signature counter; it fails if another sign-in raced it.
func (s *Store) UsePasskey(ctx context.Context, id []byte, oldCount, newCount uint32) error {
	tag, err := s.DB.Exec(ctx, `UPDATE webauthn_credentials SET sign_count=$3, last_used_at=now() WHERE id=$1 AND sign_count=$2`,
		id, int64(oldCount), int64(newCount))
	if err == nil && tag.RowsAffected() == 0 {
		return ErrConflict
	}
	return err
}

func (s *Store) DeletePasskey(ctx context.Context, userID string, id []byte) error {
	tag, err := s.DB.Exec(ctx, `DELETE FROM webauthn_credentials WHERE id=$1 AND user_id=$2`, id, userID)
	if err == nil && tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return err
}
