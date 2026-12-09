// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/FOZAEL/xVault/server/internal/backup"
	"github.com/FOZAEL/xVault/server/internal/store"
	"github.com/FOZAEL/xVault/server/internal/vcrypto"
)

// Backups live in DataDir/backups (the same Docker volume as attachments).
// Each file has a sidecar .json with what was in it and whether reading it
// back succeeded (the restore test).

var backupNameRE = regexp.MustCompile(`^xvault-\d{8}-\d{6}\.xvbak$`)

// RestorePending is where `xvault restore` leaves a backup for the next unseal to load.
const RestorePending = "restore-pending.xvbak"

type BackupInfo struct {
	Name        string         `json:"name"`
	Created     time.Time      `json:"created"`
	Size        int64          `json:"size"`
	Verified    bool           `json:"verified"`
	Error       string         `json:"error,omitempty"`
	Rows        map[string]int `json:"rows"`
	Attachments int            `json:"attachments"`
}

var backupMu sync.Mutex

func (s *Server) backupDir() string { return filepath.Join(s.cfg.DataDir, "backups") }

// RunBackup writes a backup, reads it back to check it opens and matches, and
// prunes old ones. It needs the server unsealed.
func (s *Server) RunBackup(ctx context.Context) (*BackupInfo, error) {
	backupMu.Lock()
	defer backupMu.Unlock()
	info, err := s.writeBackup(ctx)
	if err != nil {
		s.log.Error("backup failed", "err", err)
		s.auditSystem(evBackupFailed, err.Error())
		return info, err
	}
	s.log.Info("backup written", "name", info.Name, "bytes", info.Size, "verified", info.Verified)
	s.pruneBackups()
	return info, nil
}

func (s *Server) writeBackup(ctx context.Context) (*BackupInfo, error) {
	keys, err := s.seal.Keys()
	if err != nil {
		return nil, errors.New("the server is sealed")
	}
	cfg, err := s.store.GetSealConfig(ctx)
	if err != nil {
		return nil, err
	}
	dir := s.backupDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	info := &BackupInfo{Name: "xvault-" + now.Format("20060102-150405") + ".xvbak", Created: now, Rows: map[string]int{}}
	tmp, err := os.CreateTemp(dir, ".backup-*")
	if err != nil {
		return info, err
	}
	defer os.Remove(tmp.Name())
	bw := bufio.NewWriterSize(tmp, 1<<20)
	h := backup.Header{ID: vcrypto.B64().EncodeToString(vcrypto.RandomBytes(12)), Created: now, Version: s.cfg.Version,
		Seal: backup.SealConfig{Shares: cfg.Shares, Threshold: cfg.Threshold, RootKeyEnc: cfg.RootKeyEnc, KeyringEnc: cfg.KeyringEnc}}
	w, err := backup.NewWriter(bw, keys, h)
	if err != nil {
		tmp.Close()
		return info, err
	}
	for _, t := range store.BackupTables {
		rows, n, err := s.store.DumpTable(ctx, t)
		if err != nil {
			tmp.Close()
			return info, fmt.Errorf("dump %s: %w", t, err)
		}
		info.Rows[t] = n
		if err := w.Add("tables/"+t+".json", int64(len(rows)), bytes.NewReader(rows)); err != nil {
			tmp.Close()
			return info, err
		}
	}
	// Attachment files are already client-encrypted; they go in as they are.
	ents, _ := os.ReadDir(filepath.Join(s.cfg.DataDir, "attachments"))
	for _, e := range ents {
		if !e.Type().IsRegular() || !validUUID(e.Name()) {
			continue
		}
		f, err := os.Open(s.attachmentPath(e.Name()))
		if err != nil {
			continue
		}
		st, _ := f.Stat()
		err = w.Add("attachments/"+e.Name(), st.Size(), f)
		f.Close()
		if err != nil {
			tmp.Close()
			return info, err
		}
		info.Attachments++
	}
	if err := w.Close(); err != nil {
		tmp.Close()
		return info, err
	}
	if err := bw.Flush(); err != nil {
		tmp.Close()
		return info, err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return info, err
	}
	st, _ := tmp.Stat()
	info.Size = st.Size()
	tmp.Close()
	final := filepath.Join(dir, info.Name)
	if err := os.Rename(tmp.Name(), final); err != nil {
		return info, err
	}

	// Restore test: open it again with the keys and compare what comes out.
	if err := s.verifyBackup(final, info); err != nil {
		info.Error = "restore test failed: " + err.Error()
	} else {
		info.Verified = true
	}
	side, _ := json.MarshalIndent(info, "", "  ")
	if err := os.WriteFile(final+".json", side, 0o600); err != nil {
		return info, err
	}
	if !info.Verified {
		return info, errors.New(info.Error)
	}
	return info, nil
}

func (s *Server) verifyBackup(path string, info *BackupInfo) error {
	keys, err := s.seal.Keys()
	if err != nil {
		return err
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	br := bufio.NewReaderSize(f, 1<<20)
	h, err := backup.ReadHeader(br)
	if err != nil {
		return err
	}
	seen := map[string]int{}
	files := 0
	err = backup.Walk(br, h, keys, func(name string, size int64, body io.Reader) error {
		if t, ok := strings.CutPrefix(name, "tables/"); ok {
			var rows []json.RawMessage
			if err := json.NewDecoder(body).Decode(&rows); err != nil {
				return fmt.Errorf("%s: %w", name, err)
			}
			seen[strings.TrimSuffix(t, ".json")] = len(rows)
			return nil
		}
		files++
		_, err := io.Copy(io.Discard, body)
		return err
	})
	if err != nil {
		return err
	}
	for t, n := range info.Rows {
		if seen[t] != n {
			return fmt.Errorf("%s has %d rows, expected %d", t, seen[t], n)
		}
	}
	if files != info.Attachments {
		return fmt.Errorf("%d attachments, expected %d", files, info.Attachments)
	}
	return nil
}

func (s *Server) listBackups() []BackupInfo {
	ents, _ := os.ReadDir(s.backupDir())
	out := []BackupInfo{}
	for _, e := range ents {
		if !backupNameRE.MatchString(e.Name()) {
			continue
		}
		var bi BackupInfo
		if b, err := os.ReadFile(filepath.Join(s.backupDir(), e.Name()+".json")); err == nil {
			json.Unmarshal(b, &bi)
		}
		bi.Name = e.Name()
		if st, err := e.Info(); err == nil {
			bi.Size = st.Size()
			if bi.Created.IsZero() {
				bi.Created = st.ModTime().UTC()
			}
		}
		out = append(out, bi)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name > out[j].Name })
	return out
}

func (s *Server) pruneBackups() {
	keep := s.cfg.BackupKeep
	if keep <= 0 {
		keep = 14
	}
	list := s.listBackups()
	for i := keep; i < len(list); i++ {
		p := filepath.Join(s.backupDir(), list[i].Name)
		os.Remove(p)
		os.Remove(p + ".json")
	}
}

// BackupLoop runs a backup every interval while unsealed (first one shortly after an unseal).
func (s *Server) BackupLoop(ctx context.Context) {
	if s.cfg.BackupInterval <= 0 {
		return
	}
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if s.seal.Sealed() {
			continue
		}
		list := s.listBackups()
		if len(list) > 0 && time.Since(list[0].Created) < s.cfg.BackupInterval {
			continue
		}
		s.RunBackup(ctx)
	}
}

// --- restore -----------------------------------------------------------------------

// FinishRestore loads a pending restore once the server is unsealed with the
// backup's shares. It runs right after a successful unseal.
func (s *Server) FinishRestore(ctx context.Context) {
	path := filepath.Join(s.cfg.DataDir, RestorePending)
	if _, err := os.Stat(path); err != nil {
		return
	}
	if err := s.restoreFrom(ctx, path); err != nil {
		s.log.Error("restore failed; the pending backup was kept", "err", err)
		s.auditSystem(evRestoreFailed, err.Error())
		return
	}
	os.Remove(path)
	s.log.Warn("backup restored")
	s.auditSystem(evRestored, "")
}

func (s *Server) restoreFrom(ctx context.Context, path string) error {
	keys, err := s.seal.Keys()
	if err != nil {
		return err
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	br := bufio.NewReaderSize(f, 1<<20)
	h, err := backup.ReadHeader(br)
	if err != nil {
		return err
	}
	tables := map[string]json.RawMessage{}
	attDir := filepath.Join(s.cfg.DataDir, "attachments")
	if err := os.MkdirAll(attDir, 0o700); err != nil {
		return err
	}
	err = backup.Walk(br, h, keys, func(name string, size int64, body io.Reader) error {
		if t, ok := strings.CutPrefix(name, "tables/"); ok {
			b, err := io.ReadAll(body)
			tables[strings.TrimSuffix(t, ".json")] = b
			return err
		}
		if id, ok := strings.CutPrefix(name, "attachments/"); ok && validUUID(id) {
			out, err := os.OpenFile(filepath.Join(attDir, id), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
			if err != nil {
				return err
			}
			_, err = io.Copy(out, body)
			if cerr := out.Close(); err == nil {
				err = cerr
			}
			return err
		}
		return nil
	})
	if err != nil {
		return err
	}
	return s.store.RestoreTables(ctx, tables)
}

// auditSystem logs an event that has no request (background jobs).
func (s *Server) auditSystem(kind, detail string) {
	e := &store.AuditEvent{Kind: kind, Device: "Server", Detail: detail}
	if err := s.store.AppendAudit(context.Background(), e); err != nil {
		s.log.Error("audit write failed", "kind", kind, "err", err)
	}
	s.alert(e)
}

// --- API (instance owner only) -----------------------------------------------------

func (s *Server) ownerOnly(w http.ResponseWriter, r *http.Request) bool {
	u, _, ok := s.loadUser(w, r, sessionFrom(r).UserID)
	if !ok {
		return false
	}
	if !u.IsOwner {
		writeErr(w, http.StatusForbidden, "forbidden", "only the instance owner can manage backups")
		return false
	}
	return true
}

func (s *Server) getBackups(w http.ResponseWriter, r *http.Request) {
	if !s.ownerOnly(w, r) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"backups":        s.listBackups(),
		"interval_hours": int(s.cfg.BackupInterval / time.Hour),
		"keep":           s.cfg.BackupKeep,
		"dir":            s.backupDir(),
	})
}

func (s *Server) createBackup(w http.ResponseWriter, r *http.Request) {
	if !s.ownerOnly(w, r) {
		return
	}
	info, err := s.RunBackup(context.WithoutCancel(r.Context()))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "backup_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, info)
}

func (s *Server) downloadBackup(w http.ResponseWriter, r *http.Request) {
	if !s.ownerOnly(w, r) {
		return
	}
	name := r.PathValue("name")
	if !backupNameRE.MatchString(name) {
		writeErr(w, http.StatusNotFound, "not_found", "backup not found")
		return
	}
	f, err := os.Open(filepath.Join(s.backupDir(), name))
	if err != nil {
		writeErr(w, http.StatusNotFound, "not_found", "backup not found")
		return
	}
	defer f.Close()
	st, _ := f.Stat()
	s.audit(r, sessionFrom(r).UserID, evBackupDownload, name)
	// Large files: lift the write deadline for this response.
	http.NewResponseController(w).SetWriteDeadline(time.Now().Add(30 * time.Minute))
	h := w.Header()
	h.Set("Content-Type", "application/octet-stream")
	h.Set("Content-Disposition", `attachment; filename="`+name+`"`)
	h.Set("Content-Length", strconv.FormatInt(st.Size(), 10))
	io.Copy(w, f)
}
