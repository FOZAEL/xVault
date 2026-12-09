// SPDX-License-Identifier: AGPL-3.0-only
package store

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"time"

	"github.com/jackc/pgx/v5"
)

type AuditEvent struct {
	ID       int64     `json:"id"`
	At       time.Time `json:"at"`
	UserID   *string   `json:"user_id,omitempty"`
	Kind     string    `json:"kind"`
	IP       string    `json:"ip,omitempty"`
	Device   string    `json:"device,omitempty"`
	Detail   string    `json:"detail,omitempty"`
	PrevHash []byte    `json:"-"`
	Hash     []byte    `json:"-"`
}

// auditHash chains an entry to the one before it. Fields are length-prefixed
// so no two different entries hash the same.
func auditHash(prev []byte, e *AuditEvent) []byte {
	h := sha256.New()
	h.Write([]byte("xvault/audit/v1"))
	h.Write(prev)
	var n [8]byte
	binary.BigEndian.PutUint64(n[:], uint64(e.ID))
	h.Write(n[:])
	binary.BigEndian.PutUint64(n[:], uint64(e.At.UTC().UnixMicro()))
	h.Write(n[:])
	uid := ""
	if e.UserID != nil {
		uid = *e.UserID
	}
	for _, s := range []string{uid, e.Kind, e.IP, e.Device, e.Detail} {
		binary.BigEndian.PutUint64(n[:], uint64(len(s)))
		h.Write(n[:])
		h.Write([]byte(s))
	}
	return h.Sum(nil)
}

// AppendAudit adds an entry at the end of the chain.
func (s *Store) AppendAudit(ctx context.Context, e *AuditEvent) error {
	tx, err := s.DB.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(7419002)`); err != nil {
		return err
	}
	prev := make([]byte, 32)
	err = tx.QueryRow(ctx, `SELECT hash FROM audit_events ORDER BY id DESC LIMIT 1`).Scan(&prev)
	if err != nil && err != pgx.ErrNoRows {
		return err
	}
	if err := tx.QueryRow(ctx, `SELECT nextval('audit_events_id_seq'), date_trunc('milliseconds', now())`).Scan(&e.ID, &e.At); err != nil {
		return err
	}
	e.PrevHash = prev
	e.Hash = auditHash(prev, e)
	if _, err := tx.Exec(ctx, `INSERT INTO audit_events (id, at, user_id, kind, ip, device, detail, prev_hash, hash)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`, e.ID, e.At, e.UserID, e.Kind, e.IP, e.Device, e.Detail, e.PrevHash, e.Hash); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// VerifyAudit walks the whole chain. It returns the id of the first entry that
// does not match (0 when the chain is intact) and the number of entries.
func (s *Store) VerifyAudit(ctx context.Context) (badID int64, n int, err error) {
	rows, err := s.DB.Query(ctx, `SELECT id, at, user_id, kind, ip, device, detail, prev_hash, hash FROM audit_events ORDER BY id`)
	if err != nil {
		return 0, 0, err
	}
	defer rows.Close()
	prev := make([]byte, 32)
	for rows.Next() {
		var e AuditEvent
		if err := rows.Scan(&e.ID, &e.At, &e.UserID, &e.Kind, &e.IP, &e.Device, &e.Detail, &e.PrevHash, &e.Hash); err != nil {
			return 0, n, err
		}
		n++
		if string(e.PrevHash) != string(prev) || string(auditHash(prev, &e)) != string(e.Hash) {
			return e.ID, n, rows.Err()
		}
		prev = e.Hash
	}
	return 0, n, rows.Err()
}

// ListAudit returns entries newest first; userID "" means every user's (owner view).
func (s *Store) ListAudit(ctx context.Context, userID string, before int64, limit int) ([]AuditEvent, error) {
	if before <= 0 {
		before = 1 << 62
	}
	q := `SELECT id, at, user_id, kind, ip, device, detail FROM audit_events WHERE id < $1 ORDER BY id DESC LIMIT $2`
	args := []any{before, limit}
	if userID != "" {
		q = `SELECT id, at, user_id, kind, ip, device, detail FROM audit_events WHERE id < $1 AND user_id = $3 ORDER BY id DESC LIMIT $2`
		args = append(args, userID)
	}
	rows, err := s.DB.Query(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AuditEvent{}
	for rows.Next() {
		var e AuditEvent
		if err := rows.Scan(&e.ID, &e.At, &e.UserID, &e.Kind, &e.IP, &e.Device, &e.Detail); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// SeeDevice records a sign-in from a device and reports whether it is new for this user.
func (s *Store) SeeDevice(ctx context.Context, userID string, hash []byte, label string) (bool, error) {
	var inserted bool
	err := s.DB.QueryRow(ctx, `INSERT INTO devices (user_id, device_hash, label) VALUES ($1,$2,$3)
		ON CONFLICT (user_id, device_hash) DO UPDATE SET last_seen=now(), label=EXCLUDED.label
		RETURNING (xmax = 0)`, userID, hash, label).Scan(&inserted)
	return inserted, err
}

// CountDevices is how many devices a user has signed in from.
func (s *Store) CountDevices(ctx context.Context, userID string) (int, error) {
	var n int
	err := s.DB.QueryRow(ctx, `SELECT count(*) FROM devices WHERE user_id=$1`, userID).Scan(&n)
	return n, err
}
