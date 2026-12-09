// SPDX-License-Identifier: AGPL-3.0-only
package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

type Item struct {
	ID             string
	WorkspaceID    string
	KeyVersion     int
	WrappedItemKey string
	Data           string
	Revision       int64
	CreatedAt      time.Time
	UpdatedAt      time.Time
	DeletedAt      *time.Time
	LastUsedAt     *time.Time
}

const itemCols = `id, workspace_id, key_version, wrapped_item_key, data, revision, created_at, updated_at, deleted_at, last_used_at`

func scanItem(row pgx.Row) (*Item, error) {
	var it Item
	err := row.Scan(&it.ID, &it.WorkspaceID, &it.KeyVersion, &it.WrappedItemKey, &it.Data, &it.Revision, &it.CreatedAt, &it.UpdatedAt, &it.DeletedAt, &it.LastUsedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	return &it, err
}

func (s *Store) ItemsForUser(ctx context.Context, userID string) ([]Item, error) {
	rows, err := s.DB.Query(ctx, `SELECT `+itemCols+` FROM items WHERE workspace_id IN
		(SELECT workspace_id FROM workspace_members WHERE user_id=$1) ORDER BY created_at`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Item
	for rows.Next() {
		it, err := scanItem(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *it)
	}
	return out, rows.Err()
}

// TouchItem records that an item was just used (copied or filled).
func (s *Store) TouchItem(ctx context.Context, id string) error {
	_, err := s.DB.Exec(ctx, `UPDATE items SET last_used_at=now() WHERE id=$1`, id)
	return err
}

func (s *Store) GetItem(ctx context.Context, id string) (*Item, error) {
	return scanItem(s.DB.QueryRow(ctx, `SELECT `+itemCols+` FROM items WHERE id=$1`, id))
}

func (s *Store) CreateItem(ctx context.Context, it *Item) (*Item, error) {
	out, err := scanItem(s.DB.QueryRow(ctx, `INSERT INTO items (id, workspace_id, key_version, wrapped_item_key, data)
		VALUES ($1,$2,$3,$4,$5) RETURNING `+itemCols, it.ID, it.WorkspaceID, it.KeyVersion, it.WrappedItemKey, it.Data))
	var pe *pgconn.PgError
	if errors.As(err, &pe) && pe.Code == "23505" {
		return nil, ErrConflict
	}
	return out, err
}

// UpdateItem applies an optimistic-concurrency update: it only succeeds if
// the stored revision equals expectedRevision. The previous revision is kept
// in item_versions (newest MaxVersions).
func (s *Store) UpdateItem(ctx context.Context, it *Item, expectedRevision int64) (*Item, error) {
	tx, err := s.DB.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)
	tag, err := tx.Exec(ctx, `INSERT INTO item_versions (item_id, revision, key_version, wrapped_item_key, data, created_at)
		SELECT id, revision, key_version, wrapped_item_key, data, updated_at FROM items
		WHERE id=$1 AND revision=$2 AND deleted_at IS NULL`, it.ID, expectedRevision)
	if err != nil {
		return nil, err
	}
	if tag.RowsAffected() != 1 {
		return nil, ErrConflict
	}
	out, err := scanItem(tx.QueryRow(ctx, `UPDATE items SET key_version=$3, wrapped_item_key=$4, data=$5,
		revision=revision+1, updated_at=now()
		WHERE id=$1 AND revision=$2 AND deleted_at IS NULL RETURNING `+itemCols,
		it.ID, expectedRevision, it.KeyVersion, it.WrappedItemKey, it.Data))
	if errors.Is(err, ErrNotFound) {
		return nil, ErrConflict
	}
	if err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM item_versions WHERE item_id=$1 AND revision <= $2`, it.ID, out.Revision-1-MaxVersions); err != nil {
		return nil, err
	}
	return out, tx.Commit(ctx)
}

func (s *Store) SetItemDeleted(ctx context.Context, id string, deleted bool) (*Item, error) {
	q := `UPDATE items SET deleted_at=now(), revision=revision+1, updated_at=now() WHERE id=$1 AND deleted_at IS NULL RETURNING ` + itemCols
	if !deleted {
		q = `UPDATE items SET deleted_at=NULL, revision=revision+1, updated_at=now() WHERE id=$1 AND deleted_at IS NOT NULL RETURNING ` + itemCols
	}
	out, err := scanItem(s.DB.QueryRow(ctx, q, id))
	if errors.Is(err, ErrNotFound) {
		return nil, ErrConflict
	}
	return out, err
}
