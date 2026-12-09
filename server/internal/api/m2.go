// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/FOZAEL/xVault/server/internal/store"
)

const (
	maxAttachmentPlain = 100 << 20
	attachmentChunk    = 64 << 10
	// header (4 magic + 16 prefix) + data + 16-byte tag per 64 KiB chunk
	maxAttachmentEnc = 20 + maxAttachmentPlain + (maxAttachmentPlain/attachmentChunk+1)*16
)

func (s *Server) attachmentPath(id string) string {
	return filepath.Join(s.cfg.DataDir, "attachments", id)
}

func (s *Server) removeAttachmentFiles(ids []string) {
	for _, id := range ids {
		if err := os.Remove(s.attachmentPath(id)); err != nil && !errors.Is(err, os.ErrNotExist) {
			s.log.Error("could not remove attachment file", "id", id, "err", err)
		}
	}
}

// memberOf checks the caller belongs to the workspace (any role) and returns the role.
func (s *Server) memberOf(w http.ResponseWriter, r *http.Request, workspaceID string) (string, bool) {
	role, _, err := s.store.MemberRole(r.Context(), workspaceID, sessionFrom(r).UserID)
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "not_found", "not found")
		return "", false
	}
	if err != nil {
		s.internal(w, r, err)
		return "", false
	}
	return role, true
}

type versionJSON struct {
	Revision       int64     `json:"revision"`
	KeyVersion     int       `json:"key_version"`
	WrappedItemKey string    `json:"wrapped_item_key"`
	Data           string    `json:"data"`
	CreatedAt      time.Time `json:"created_at"`
}

func (s *Server) itemVersions(w http.ResponseWriter, r *http.Request) {
	keys, err := s.seal.Keys()
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "sealed", "the server is sealed")
		return
	}
	id := r.PathValue("id")
	if !validUUID(id) {
		writeErr(w, http.StatusNotFound, "not_found", "item not found")
		return
	}
	it, err := s.store.GetItem(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "not_found", "item not found")
		return
	}
	if err != nil {
		s.internal(w, r, err)
		return
	}
	if _, ok := s.memberOf(w, r, it.WorkspaceID); !ok {
		return
	}
	vs, err := s.store.ItemVersions(r.Context(), id)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	out := make([]versionJSON, 0, len(vs))
	for _, v := range vs {
		wik, err1 := keys.Unwrap(v.WrappedItemKey, "items.wrapped_item_key:"+id)
		data, err2 := keys.Unwrap(v.Data, "items.data:"+id)
		if err1 != nil || err2 != nil {
			s.internal(w, r, errors.Join(err1, err2))
			return
		}
		out = append(out, versionJSON{Revision: v.Revision, KeyVersion: v.KeyVersion, WrappedItemKey: string(wik), Data: string(data), CreatedAt: v.CreatedAt})
	}
	writeJSON(w, http.StatusOK, map[string]any{"versions": out})
}

func (s *Server) purgeItem(w http.ResponseWriter, r *http.Request) {
	cur, _, ok := s.existingItem(w, r, -1)
	if !ok {
		return
	}
	ids, err := s.store.DeleteItemPermanently(r.Context(), cur.ID)
	if errors.Is(err, store.ErrConflict) {
		writeErr(w, http.StatusConflict, "state", "move the item to trash first")
		return
	}
	if err != nil {
		s.internal(w, r, err)
		return
	}
	s.removeAttachmentFiles(ids)
	w.WriteHeader(http.StatusNoContent)
}

// RunPurge deletes items that have been in trash for 30 days.
func (s *Server) RunPurge() {
	if s.seal.Sealed() {
		return
	}
	ids, err := s.store.PurgeTrash(context.Background(), 30*24*time.Hour)
	if err != nil {
		s.log.Error("trash purge failed", "err", err)
		return
	}
	s.removeAttachmentFiles(ids)
}

func (s *Server) uploadAttachment(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	itemID := r.URL.Query().Get("item_id")
	if !validUUID(id) || !validUUID(itemID) {
		writeErr(w, http.StatusBadRequest, "bad_request", "invalid ids")
		return
	}
	if r.ContentLength > maxAttachmentEnc {
		writeErr(w, http.StatusRequestEntityTooLarge, "too_large", "attachments are limited to 100 MB")
		return
	}
	it, err := s.store.GetItem(r.Context(), itemID)
	if errors.Is(err, store.ErrNotFound) || (err == nil && it.DeletedAt != nil) {
		writeErr(w, http.StatusNotFound, "not_found", "item not found")
		return
	}
	if err != nil {
		s.internal(w, r, err)
		return
	}
	role, ok := s.memberOf(w, r, it.WorkspaceID)
	if !ok {
		return
	}
	if !canWrite(role) {
		writeErr(w, http.StatusForbidden, "forbidden", "your role cannot change items in this workspace")
		return
	}
	rc := http.NewResponseController(w)
	rc.SetReadDeadline(time.Now().Add(30 * time.Minute))
	rc.SetWriteDeadline(time.Now().Add(31 * time.Minute))

	dir := filepath.Join(s.cfg.DataDir, "attachments")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		s.internal(w, r, err)
		return
	}
	final := s.attachmentPath(id)
	if _, err := os.Stat(final); err == nil {
		writeErr(w, http.StatusConflict, "exists", "attachment id already exists")
		return
	}
	tmp, err := os.CreateTemp(dir, ".upload-*")
	if err != nil {
		s.internal(w, r, err)
		return
	}
	defer os.Remove(tmp.Name())
	head := make([]byte, 4)
	if _, err := io.ReadFull(r.Body, head); err != nil || !bytes.Equal(head, []byte("xva1")) {
		tmp.Close()
		writeErr(w, http.StatusBadRequest, "bad_request", "body is not an encrypted xVault attachment")
		return
	}
	tmp.Write(head)
	n, err := io.Copy(tmp, io.LimitReader(r.Body, maxAttachmentEnc))
	n += 4
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", "upload failed or was too large")
		return
	}
	if n < 20+16 || n > maxAttachmentEnc {
		writeErr(w, http.StatusBadRequest, "bad_request", "attachment size is not valid")
		return
	}
	if err := os.Rename(tmp.Name(), final); err != nil {
		s.internal(w, r, err)
		return
	}
	if err := s.store.CreateAttachment(r.Context(), id, itemID, n); err != nil {
		os.Remove(final)
		s.internal(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"id": id, "size": n})
}

func (s *Server) attachmentFor(w http.ResponseWriter, r *http.Request) (*store.Attachment, string, bool) {
	id := r.PathValue("id")
	if !validUUID(id) {
		writeErr(w, http.StatusNotFound, "not_found", "attachment not found")
		return nil, "", false
	}
	a, err := s.store.GetAttachment(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "not_found", "attachment not found")
		return nil, "", false
	}
	if err != nil {
		s.internal(w, r, err)
		return nil, "", false
	}
	role, ok := s.memberOf(w, r, a.WorkspaceID)
	return a, role, ok
}

func (s *Server) downloadAttachment(w http.ResponseWriter, r *http.Request) {
	a, _, ok := s.attachmentFor(w, r)
	if !ok {
		return
	}
	f, err := os.Open(s.attachmentPath(a.ID))
	if err != nil {
		s.internal(w, r, err)
		return
	}
	defer f.Close()
	http.NewResponseController(w).SetWriteDeadline(time.Now().Add(30 * time.Minute))
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.FormatInt(a.Size, 10))
	w.WriteHeader(http.StatusOK)
	io.Copy(w, f)
}

func (s *Server) deleteAttachment(w http.ResponseWriter, r *http.Request) {
	a, role, ok := s.attachmentFor(w, r)
	if !ok {
		return
	}
	if !canWrite(role) {
		writeErr(w, http.StatusForbidden, "forbidden", "your role cannot change items in this workspace")
		return
	}
	if err := s.store.DeleteAttachment(r.Context(), a.ID); err != nil {
		s.internal(w, r, err)
		return
	}
	s.removeAttachmentFiles([]string{a.ID})
	w.WriteHeader(http.StatusNoContent)
}
