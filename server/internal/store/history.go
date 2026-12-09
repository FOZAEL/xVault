// SPDX-License-Identifier: AGPL-3.0-only
package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// MaxVersions is how many past revisions are kept per item.
const MaxVersions = 50

type ItemVersion struct {
	ItemID         string
	Revision       int64
	KeyVersion     int
	WrappedItemKey string
	Data           string
	CreatedAt      time.Time
}

func (s *Store) ItemVersions(ctx context.Context, itemID string) ([]ItemVersion, error) {
	rows, err := s.DB.Query(ctx, `SELECT item_id, revision, key_version, wrapped_item_key, data, created_at
		FROM item_versions WHERE item_id=$1 ORDER BY revision DESC`, itemID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ItemVersion
	for rows.Next() {
		var v ItemVersion
		if err := rows.Scan(&v.ItemID, &v.Revision, &v.KeyVersion, &v.WrappedItemKey, &v.Data, &v.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// PurgeTrash permanently deletes items in trash for longer than the given age
// and returns the attachment ids that were removed with them.
func (s *Store) PurgeTrash(ctx context.Context, olderThan time.Duration) ([]string, error) {
	rows, err := s.DB.Query(ctx, `WITH gone AS (
			DELETE FROM items WHERE deleted_at IS NOT NULL AND deleted_at < now() - ($1 * interval '1 second') RETURNING id
		) SELECT a.id::text FROM attachments a WHERE a.item_id IN (SELECT id FROM gone)`,
		olderThan.Seconds())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// DeleteItemPermanently removes an item that is already in trash and returns
// its attachment ids so their files can be removed.
func (s *Store) DeleteItemPermanently(ctx context.Context, id string) ([]string, error) {
	tx, err := s.DB.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)
	rows, err := tx.Query(ctx, `SELECT id::text FROM attachments WHERE item_id=$1`, id)
	if err != nil {
		return nil, err
	}
	var ids []string
	for rows.Next() {
		var a string
		if err := rows.Scan(&a); err != nil {
			rows.Close()
			return nil, err
		}
		ids = append(ids, a)
	}
	rows.Close()
	tag, err := tx.Exec(ctx, `DELETE FROM items WHERE id=$1 AND deleted_at IS NOT NULL`, id)
	if err != nil {
		return nil, err
	}
	if tag.RowsAffected() != 1 {
		return nil, ErrConflict
	}
	return ids, tx.Commit(ctx)
}

// --- attachments ---------------------------------------------------------------

type Attachment struct {
	ID          string
	ItemID      string
	WorkspaceID string
	Size        int64
}

func (s *Store) CreateAttachment(ctx context.Context, id, itemID string, size int64) error {
	_, err := s.DB.Exec(ctx, `INSERT INTO attachments (id, item_id, size) VALUES ($1,$2,$3)`, id, itemID, size)
	return err
}

func (s *Store) GetAttachment(ctx context.Context, id string) (*Attachment, error) {
	var a Attachment
	err := s.DB.QueryRow(ctx, `SELECT a.id::text, a.item_id::text, i.workspace_id::text, a.size
		FROM attachments a JOIN items i ON i.id = a.item_id WHERE a.id=$1`, id).Scan(&a.ID, &a.ItemID, &a.WorkspaceID, &a.Size)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	return &a, nil
}

func (s *Store) DeleteAttachment(ctx context.Context, id string) error {
	_, err := s.DB.Exec(ctx, `DELETE FROM attachments WHERE id=$1`, id)
	return err
}

// AttachmentUsage returns the total stored attachment bytes.
func (s *Store) AttachmentUsage(ctx context.Context) (int64, error) {
	var n int64
	err := s.DB.QueryRow(ctx, `SELECT COALESCE(sum(size),0) FROM attachments`).Scan(&n)
	return n, err
}
