// SPDX-License-Identifier: AGPL-3.0-only
package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

type Send struct {
	ID           string
	UserID       string
	Kind         string
	AccessHash   []byte
	HasPassword  bool
	Data         string
	OwnerData    string
	FileSize     *int64
	MaxViews     *int
	Views        int
	Disabled     bool
	CreatedAt    time.Time
	ExpiresAt    time.Time
	LastViewedAt *time.Time
}

const sendCols = `id::text, user_id::text, kind, access_hash, has_password, data, owner_data, file_size, max_views, views, disabled, created_at, expires_at, last_viewed_at`

// sendOpen is true while a recipient may open the send.
const sendOpen = `NOT disabled AND expires_at > now() AND (max_views IS NULL OR views < max_views) AND (kind = 'text' OR file_size IS NOT NULL)`

func scanSend(row pgx.Row) (*Send, error) {
	var d Send
	err := row.Scan(&d.ID, &d.UserID, &d.Kind, &d.AccessHash, &d.HasPassword, &d.Data, &d.OwnerData, &d.FileSize, &d.MaxViews, &d.Views, &d.Disabled, &d.CreatedAt, &d.ExpiresAt, &d.LastViewedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	return &d, err
}

func (s *Store) CreateSend(ctx context.Context, d *Send) error {
	_, err := s.DB.Exec(ctx, `INSERT INTO sends (id, user_id, kind, access_hash, has_password, data, owner_data, max_views, expires_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`, d.ID, d.UserID, d.Kind, d.AccessHash, d.HasPassword, d.Data, d.OwnerData, d.MaxViews, d.ExpiresAt)
	var pe *pgconn.PgError
	if errors.As(err, &pe) && pe.Code == "23505" {
		return ErrConflict
	}
	return err
}

func (s *Store) CountSends(ctx context.Context, userID string) (int, error) {
	var n int
	err := s.DB.QueryRow(ctx, `SELECT count(*) FROM sends WHERE user_id=$1`, userID).Scan(&n)
	return n, err
}

func (s *Store) ListSends(ctx context.Context, userID string) ([]*Send, error) {
	rows, err := s.DB.Query(ctx, `SELECT `+sendCols+` FROM sends WHERE user_id=$1 AND expires_at > now() ORDER BY created_at DESC`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Send
	for rows.Next() {
		d, err := scanSend(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// OwnSend returns a send only to the user who made it.
func (s *Store) OwnSend(ctx context.Context, id, userID string) (*Send, error) {
	return scanSend(s.DB.QueryRow(ctx, `SELECT `+sendCols+` FROM sends WHERE id=$1 AND user_id=$2 AND expires_at > now()`, id, userID))
}

// OpenSend returns a send a recipient may still open. Gone, expired, used up,
// disabled and never existed all look the same: ErrNotFound.
func (s *Store) OpenSend(ctx context.Context, id string) (*Send, error) {
	return scanSend(s.DB.QueryRow(ctx, `SELECT `+sendCols+` FROM sends WHERE id=$1 AND `+sendOpen, id))
}

// ViewSend counts one view, atomically with the checks, so two people racing
// for the last view cannot both get it. On the last view of a text send the
// stored content is erased; the returned row still has it.
func (s *Store) ViewSend(ctx context.Context, id string) (*Send, error) {
	tx, err := s.DB.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)
	d, err := scanSend(tx.QueryRow(ctx, `UPDATE sends SET views = views + 1, last_viewed_at = now()
		WHERE id=$1 AND `+sendOpen+` RETURNING `+sendCols, id))
	if err != nil {
		return nil, err
	}
	if d.LastView() {
		if _, err := tx.Exec(ctx, `UPDATE sends SET data = '' WHERE id=$1`, id); err != nil {
			return nil, err
		}
	}
	return d, tx.Commit(ctx)
}

// LastView is true once every allowed view is used.
func (d *Send) LastView() bool { return d.MaxViews != nil && d.Views >= *d.MaxViews }

func (s *Store) SetSendFile(ctx context.Context, id string, size int64) error {
	tag, err := s.DB.Exec(ctx, `UPDATE sends SET file_size=$2 WHERE id=$1 AND kind='file' AND file_size IS NULL`, id, size)
	if err == nil && tag.RowsAffected() != 1 {
		return ErrConflict
	}
	return err
}

func (s *Store) SetSendDisabled(ctx context.Context, id, userID string, disabled bool) error {
	tag, err := s.DB.Exec(ctx, `UPDATE sends SET disabled=$3 WHERE id=$1 AND user_id=$2`, id, userID, disabled)
	if err == nil && tag.RowsAffected() != 1 {
		return ErrNotFound
	}
	return err
}

func (s *Store) DeleteSend(ctx context.Context, id, userID string) error {
	tag, err := s.DB.Exec(ctx, `DELETE FROM sends WHERE id=$1 AND user_id=$2`, id, userID)
	if err == nil && tag.RowsAffected() != 1 {
		return ErrNotFound
	}
	return err
}

// PurgeSends deletes expired sends, and file sends whose upload never finished.
func (s *Store) PurgeSends(ctx context.Context) error {
	_, err := s.DB.Exec(ctx, `DELETE FROM sends WHERE expires_at <= now()
		OR (kind='file' AND file_size IS NULL AND created_at < now() - interval '1 hour')`)
	return err
}

// SendFileIDs lists the sends whose file must stay on disk.
func (s *Store) SendFileIDs(ctx context.Context) (map[string]bool, error) {
	rows, err := s.DB.Query(ctx, `SELECT id::text FROM sends WHERE kind='file' AND (max_views IS NULL OR views < max_views)`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out[id] = true
	}
	return out, rows.Err()
}
