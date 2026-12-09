// SPDX-License-Identifier: AGPL-3.0-only
package store

import (
	"context"
	"encoding/json"
	"errors"
	"sort"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

type MemberRow struct {
	UserID     string
	Role       string
	KeyVersion int
	EmailEnc   string
	PublicKeys json.RawMessage
	Grant      *string
	GrantSig   *string
}

func isUnique(err error) bool {
	var pe *pgconn.PgError
	return errors.As(err, &pe) && pe.Code == "23505"
}

func (s *Store) GetWorkspace(ctx context.Context, id string) (*Workspace, error) {
	var w Workspace
	err := s.DB.QueryRow(ctx, `SELECT id, owner_id, kind, key_version, encrypted_meta FROM workspaces WHERE id=$1`, id).
		Scan(&w.ID, &w.OwnerID, &w.Kind, &w.KeyVersion, &w.EncryptedMeta)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	return &w, err
}

func (s *Store) CreateWorkspace(ctx context.Context, ws *Workspace, m *Member, grant, sig string) error {
	tx, err := s.DB.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `INSERT INTO workspaces (id, owner_id, kind, key_version, encrypted_meta) VALUES ($1,$2,'shared',$3,$4)`,
		ws.ID, ws.OwnerID, ws.KeyVersion, ws.EncryptedMeta); err != nil {
		if isUnique(err) {
			return ErrConflict
		}
		return err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO workspace_members (workspace_id, user_id, role, key_version, wrapped_key, grant_json, grant_sig)
		VALUES ($1,$2,'owner',$3,$4,$5,$6)`, ws.ID, m.UserID, m.KeyVersion, m.WrappedKey, grant, sig); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (s *Store) UpdateWorkspaceMeta(ctx context.Context, id, meta string) error {
	_, err := s.DB.Exec(ctx, `UPDATE workspaces SET encrypted_meta=$2, updated_at=now() WHERE id=$1`, id, meta)
	return err
}

// DeleteWorkspace removes a shared workspace with its items and returns attachment ids.
func (s *Store) DeleteWorkspace(ctx context.Context, id string) ([]string, error) {
	tx, err := s.DB.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)
	rows, err := tx.Query(ctx, `SELECT a.id::text FROM attachments a JOIN items i ON i.id=a.item_id WHERE i.workspace_id=$1`, id)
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
	tag, err := tx.Exec(ctx, `DELETE FROM workspaces WHERE id=$1 AND kind='shared'`, id)
	if err != nil {
		return nil, err
	}
	if tag.RowsAffected() != 1 {
		return nil, ErrConflict
	}
	return ids, tx.Commit(ctx)
}

func (s *Store) ListMembers(ctx context.Context, wsID string) ([]MemberRow, error) {
	rows, err := s.DB.Query(ctx, `SELECT m.user_id::text, m.role, m.key_version, u.email_enc, u.public_keys, m.grant_json, m.grant_sig
		FROM workspace_members m JOIN users u ON u.id=m.user_id WHERE m.workspace_id=$1 ORDER BY m.created_at`, wsID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []MemberRow
	for rows.Next() {
		var m MemberRow
		if err := rows.Scan(&m.UserID, &m.Role, &m.KeyVersion, &m.EmailEnc, &m.PublicKeys, &m.Grant, &m.GrantSig); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

func (s *Store) AddMember(ctx context.Context, wsID, userID, role string, keyVersion int, wrapped, grant, sig string) error {
	_, err := s.DB.Exec(ctx, `INSERT INTO workspace_members (workspace_id, user_id, role, key_version, wrapped_key, grant_json, grant_sig)
		VALUES ($1,$2,$3,$4,$5,$6,$7)`, wsID, userID, role, keyVersion, wrapped, grant, sig)
	if isUnique(err) {
		return ErrConflict
	}
	return err
}

func (s *Store) UpdateMemberRole(ctx context.Context, wsID, userID, role, grant, sig string) error {
	tag, err := s.DB.Exec(ctx, `UPDATE workspace_members SET role=$3, grant_json=$4, grant_sig=$5 WHERE workspace_id=$1 AND user_id=$2 AND role <> 'owner'`,
		wsID, userID, role, grant, sig)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return ErrNotFound
	}
	return nil
}

type Rotation struct {
	WorkspaceID string
	FromVersion int
	ToVersion   int
	Meta        string
	RemoveIDs   []string
	MemberKeys  map[string]string // user id -> wrapped key (server-sealed)
	ItemKeys    map[string]string // item id -> wrapped item key (server-sealed)
}

// RotateWorkspace removes members and installs a new workspace key version
// atomically. The new keys must cover exactly the remaining members and
// every item in the workspace.
func (s *Store) RotateWorkspace(ctx context.Context, r *Rotation) error {
	tx, err := s.DB.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.Serializable})
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	tag, err := tx.Exec(ctx, `UPDATE workspaces SET key_version=$3, encrypted_meta=$4, updated_at=now() WHERE id=$1 AND key_version=$2`,
		r.WorkspaceID, r.FromVersion, r.ToVersion, r.Meta)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return ErrConflict
	}
	if len(r.RemoveIDs) > 0 {
		if _, err := tx.Exec(ctx, `DELETE FROM workspace_members WHERE workspace_id=$1 AND user_id = ANY($2::uuid[]) AND role <> 'owner'`, r.WorkspaceID, r.RemoveIDs); err != nil {
			return err
		}
	}
	// Remaining members must match exactly.
	var members []string
	mrows, err := tx.Query(ctx, `SELECT user_id::text FROM workspace_members WHERE workspace_id=$1`, r.WorkspaceID)
	if err != nil {
		return err
	}
	for mrows.Next() {
		var id string
		mrows.Scan(&id)
		members = append(members, id)
	}
	mrows.Close()
	if !sameKeys(members, r.MemberKeys) {
		return ErrConflict
	}
	var items []string
	irows, err := tx.Query(ctx, `SELECT id::text FROM items WHERE workspace_id=$1`, r.WorkspaceID)
	if err != nil {
		return err
	}
	for irows.Next() {
		var id string
		irows.Scan(&id)
		items = append(items, id)
	}
	irows.Close()
	if !sameKeys(items, r.ItemKeys) {
		return ErrConflict
	}
	for uid, wk := range r.MemberKeys {
		if _, err := tx.Exec(ctx, `UPDATE workspace_members SET key_version=$3, wrapped_key=$4 WHERE workspace_id=$1 AND user_id=$2`,
			r.WorkspaceID, uid, r.ToVersion, wk); err != nil {
			return err
		}
	}
	for id, wik := range r.ItemKeys {
		if _, err := tx.Exec(ctx, `UPDATE items SET key_version=$2, wrapped_item_key=$3, revision=revision+1, updated_at=now() WHERE id=$1`,
			id, r.ToVersion, wik); err != nil {
			return err
		}
		// Item keys never change, so past versions can use the new wrapping too.
		if _, err := tx.Exec(ctx, `UPDATE item_versions SET key_version=$2, wrapped_item_key=$3 WHERE item_id=$1`, id, r.ToVersion, wik); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}

func sameKeys(ids []string, m map[string]string) bool {
	if len(ids) != len(m) {
		return false
	}
	sort.Strings(ids)
	for _, id := range ids {
		if _, ok := m[id]; !ok {
			return false
		}
	}
	return true
}

// MoveItem re-homes an item into another workspace (re-encrypted by the client).
func (s *Store) MoveItem(ctx context.Context, it *Item, expectedRevision int64) (*Item, error) {
	tx, err := s.DB.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)
	out, err := scanItem(tx.QueryRow(ctx, `UPDATE items SET workspace_id=$3, key_version=$4, wrapped_item_key=$5, data=$6,
		revision=revision+1, updated_at=now() WHERE id=$1 AND revision=$2 AND deleted_at IS NULL RETURNING `+itemCols,
		it.ID, expectedRevision, it.WorkspaceID, it.KeyVersion, it.WrappedItemKey, it.Data))
	if errors.Is(err, ErrNotFound) {
		return nil, ErrConflict
	}
	if err != nil {
		return nil, err
	}
	// History was encrypted for the old workspace.
	if _, err := tx.Exec(ctx, `DELETE FROM item_versions WHERE item_id=$1`, it.ID); err != nil {
		return nil, err
	}
	return out, tx.Commit(ctx)
}
