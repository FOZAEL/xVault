// SPDX-License-Identifier: AGPL-3.0-only

// Package store is the PostgreSQL persistence layer. It never sees plaintext
// vault data; it stores envelopes.
package store

import (
	"context"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"sort"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

//go:embed migrations/*.sql
var migrationsFS embed.FS

var ErrNotFound = errors.New("not found")
var ErrConflict = errors.New("conflict")

type Store struct {
	DB *pgxpool.Pool
}

func Open(ctx context.Context, url string) (*Store, error) {
	cfg, err := pgxpool.ParseConfig(url)
	if err != nil {
		return nil, err
	}
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, err
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, err
	}
	return &Store{DB: pool}, nil
}

func (s *Store) Close() { s.DB.Close() }

// Migrate applies embedded migrations in name order inside a lock.
func (s *Store) Migrate(ctx context.Context) error {
	conn, err := s.DB.Acquire(ctx)
	if err != nil {
		return err
	}
	defer conn.Release()
	if _, err := conn.Exec(ctx, `SELECT pg_advisory_lock(7419001)`); err != nil {
		return err
	}
	defer conn.Exec(context.Background(), `SELECT pg_advisory_unlock(7419001)`)
	if _, err := conn.Exec(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (name text PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())`); err != nil {
		return err
	}
	names, err := fs.Glob(migrationsFS, "migrations/*.sql")
	if err != nil {
		return err
	}
	sort.Strings(names)
	for _, n := range names {
		short := strings.TrimPrefix(n, "migrations/")
		var exists bool
		if err := conn.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM schema_migrations WHERE name=$1)`, short).Scan(&exists); err != nil {
			return err
		}
		if exists {
			continue
		}
		sqlb, err := migrationsFS.ReadFile(n)
		if err != nil {
			return err
		}
		tx, err := conn.Begin(ctx)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, string(sqlb)); err != nil {
			tx.Rollback(ctx)
			return fmt.Errorf("migration %s: %w", short, err)
		}
		if _, err := tx.Exec(ctx, `INSERT INTO schema_migrations(name) VALUES ($1)`, short); err != nil {
			tx.Rollback(ctx)
			return err
		}
		if err := tx.Commit(ctx); err != nil {
			return err
		}
	}
	return nil
}

// --- seal config -------------------------------------------------------------

type SealConfig struct {
	Shares, Threshold int
	RootKeyEnc        string
	KeyringEnc        string
}

func (s *Store) GetSealConfig(ctx context.Context) (*SealConfig, error) {
	var c SealConfig
	err := s.DB.QueryRow(ctx, `SELECT shares, threshold, root_key_enc, keyring_enc FROM seal_config WHERE id=1`).
		Scan(&c.Shares, &c.Threshold, &c.RootKeyEnc, &c.KeyringEnc)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	return &c, err
}

// CreateSealConfig inserts the config once; a second init fails with ErrConflict.
func (s *Store) CreateSealConfig(ctx context.Context, c *SealConfig) error {
	tag, err := s.DB.Exec(ctx, `INSERT INTO seal_config (id, shares, threshold, root_key_enc, keyring_enc)
		VALUES (1, $1, $2, $3, $4) ON CONFLICT (id) DO NOTHING`, c.Shares, c.Threshold, c.RootKeyEnc, c.KeyringEnc)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrConflict
	}
	return nil
}
