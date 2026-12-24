// SPDX-License-Identifier: AGPL-3.0-only
package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
)

// BackupTables are copied into a backup, parents before children. Sessions
// are left out on purpose (a restore signs everyone out); the seal config
// travels in the backup header. Sends are left out too: a backup must not keep
// content that its sender was told is deleted.
var BackupTables = []string{
	"users", "workspaces", "workspace_members", "items", "item_versions", "attachments",
	"devices", "audit_events", "webauthn_credentials",
}

// DumpTable returns a table's rows as a JSON array (bytea as \x hex, times as RFC 3339).
func (s *Store) DumpTable(ctx context.Context, table string) (json.RawMessage, int, error) {
	var exists bool
	if err := s.DB.QueryRow(ctx, `SELECT to_regclass($1) IS NOT NULL`, "public."+table).Scan(&exists); err != nil || !exists {
		return json.RawMessage("[]"), 0, err
	}
	var raw []byte
	var n int
	err := s.DB.QueryRow(ctx, fmt.Sprintf(`SELECT coalesce(json_agg(t), '[]'::json), count(*) FROM %q t`, table)).Scan(&raw, &n)
	return raw, n, err
}

// DatabaseEmpty is true before init: no seal config and no accounts.
func (s *Store) DatabaseEmpty(ctx context.Context) (bool, error) {
	var n int
	err := s.DB.QueryRow(ctx, `SELECT (SELECT count(*) FROM seal_config) + (SELECT count(*) FROM users)`).Scan(&n)
	return n == 0, err
}

// RestoreTables loads table dumps into an empty database in one transaction.
func (s *Store) RestoreTables(ctx context.Context, tables map[string]json.RawMessage) error {
	tx, err := s.DB.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	var users int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM users`).Scan(&users); err != nil {
		return err
	}
	if users > 0 {
		return errors.New("the database already has accounts; restore only into a fresh install")
	}
	// A fresh install logs its own first events (the unseal that runs this restore); the backup's history replaces them.
	if _, err := tx.Exec(ctx, `DELETE FROM audit_events`); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM devices`); err != nil {
		return err
	}
	for _, t := range BackupTables {
		rows, ok := tables[t]
		if !ok {
			continue
		}
		var exists bool
		if err := tx.QueryRow(ctx, `SELECT to_regclass($1) IS NOT NULL`, "public."+t).Scan(&exists); err != nil {
			return err
		}
		if !exists {
			continue
		}
		if _, err := tx.Exec(ctx, fmt.Sprintf(`INSERT INTO %q SELECT * FROM json_populate_recordset(NULL::%q, $1::json)`, t, t), string(rows)); err != nil {
			return fmt.Errorf("restore %s: %w", t, err)
		}
	}
	if _, err := tx.Exec(ctx, `SELECT setval('audit_events_id_seq', coalesce((SELECT max(id) FROM audit_events), 0) + 1, false)`); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// RestoreSealConfig writes the seal config taken from a backup header.
func (s *Store) RestoreSealConfig(ctx context.Context, c *SealConfig) error {
	return s.CreateSealConfig(ctx, c)
}
