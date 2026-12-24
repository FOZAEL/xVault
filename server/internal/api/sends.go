// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/FOZAEL/xVault/server/internal/store"
	"github.com/FOZAEL/xVault/server/internal/vcrypto"
)

// Sends share text or a file with someone who has no account. The server
// stores ciphertext; the key is in the link after "#", which browsers never
// send. Recipients prove they hold the whole link (and the password, if there
// is one) with an access key derived from it, so a send id alone, such as one
// read from a log, neither opens a send nor uses up its views.

const (
	maxSendData     = 600 << 10 // the envelope of 100,000 characters of text, with room for multi-byte characters
	maxSendOwner    = 16 << 10
	maxSendLife     = 31 * 24 * time.Hour
	maxSendsPerUser = 200
	maxSendViews    = 10000
	sendGone        = "this link does not exist or is no longer available"
)

var sendFileRE = regexp.MustCompile(`^/api/sends/[^/]+/file$`)

func (s *Server) sendRoutes() {
	m := s.mux
	m.HandleFunc("GET /api/sends", s.unsealed(s.auth(false, s.listSends)))
	m.HandleFunc("POST /api/sends", s.unsealed(s.limit("send-create", 30, s.auth(false, s.createSend))))
	m.HandleFunc("PUT /api/sends/{id}", s.unsealed(s.auth(false, s.updateSend)))
	m.HandleFunc("DELETE /api/sends/{id}", s.unsealed(s.auth(false, s.deleteSend)))
	m.HandleFunc("PUT /api/sends/{id}/file", s.unsealed(s.auth(false, s.uploadSendFile)))
	// For recipients, without an account.
	m.HandleFunc("GET /api/sends/{id}/info", s.unsealed(s.limit("send-info", 60, s.sendInfo)))
	m.HandleFunc("POST /api/sends/{id}/open", s.unsealed(s.limit("send-open", 20, s.openSend)))
	m.HandleFunc("POST /api/sends/{id}/download", s.unsealed(s.limit("send-open", 20, s.downloadSend)))
}

func (s *Server) sendsDir() string          { return filepath.Join(s.cfg.DataDir, "sends") }
func (s *Server) sendPath(id string) string { return filepath.Join(s.sendsDir(), id) }
func (s *Server) removeSendFile(id string) {
	if err := os.Remove(s.sendPath(id)); err != nil && !errors.Is(err, os.ErrNotExist) {
		s.log.Error("could not remove send file", "id", id, "err", err)
	}
}

type sendJSON struct {
	ID           string     `json:"id"`
	Kind         string     `json:"kind"`
	HasPassword  bool       `json:"has_password"`
	OwnerData    string     `json:"owner_data"`
	FileSize     *int64     `json:"file_size"`
	MaxViews     *int       `json:"max_views"`
	Views        int        `json:"views"`
	Disabled     bool       `json:"disabled"`
	CreatedAt    time.Time  `json:"created_at"`
	ExpiresAt    time.Time  `json:"expires_at"`
	LastViewedAt *time.Time `json:"last_viewed_at"`
}

func (s *Server) ownSendJSON(d *store.Send) (*sendJSON, error) {
	keys, err := s.seal.Keys()
	if err != nil {
		return nil, err
	}
	od, err := keys.Unwrap(d.OwnerData, "sends.owner_data:"+d.ID)
	if err != nil {
		return nil, err
	}
	return &sendJSON{ID: d.ID, Kind: d.Kind, HasPassword: d.HasPassword, OwnerData: string(od), FileSize: d.FileSize, MaxViews: d.MaxViews,
		Views: d.Views, Disabled: d.Disabled, CreatedAt: d.CreatedAt, ExpiresAt: d.ExpiresAt, LastViewedAt: d.LastViewedAt}, nil
}

// --- the sender --------------------------------------------------------------

func (s *Server) listSends(w http.ResponseWriter, r *http.Request) {
	list, err := s.store.ListSends(r.Context(), sessionFrom(r).UserID)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	out := make([]*sendJSON, 0, len(list))
	for _, d := range list {
		j, err := s.ownSendJSON(d)
		if err != nil {
			s.internal(w, r, err)
			return
		}
		out = append(out, j)
	}
	writeJSON(w, http.StatusOK, map[string]any{"sends": out})
}

func validEnvelope(env string, max int) bool {
	if len(env) == 0 || len(env) > max {
		return false
	}
	_, err := vcrypto.Parse(env)
	return err == nil
}

// accessHash is a plain hash on purpose: the access key is 256 bits derived
// from the link's random secret, so there is nothing to guess.
func accessHash(accessKey string) ([]byte, bool) {
	b, err := vcrypto.B64().DecodeString(accessKey)
	if err != nil || len(b) != 32 {
		return nil, false
	}
	h := sha256.Sum256(b)
	return h[:], true
}

func (s *Server) createSend(w http.ResponseWriter, r *http.Request) {
	var b struct {
		ID          string    `json:"id"`
		Kind        string    `json:"kind"`
		AccessKey   string    `json:"access_key"`
		HasPassword bool      `json:"has_password"`
		Data        string    `json:"data"`
		OwnerData   string    `json:"owner_data"`
		MaxViews    *int      `json:"max_views"`
		ExpiresAt   time.Time `json:"expires_at"`
	}
	if !decode(w, r, &b) {
		return
	}
	hash, ok := accessHash(b.AccessKey)
	if !ok || !validUUID(b.ID) || (b.Kind != "text" && b.Kind != "file") || !validEnvelope(b.Data, maxSendData) || !validEnvelope(b.OwnerData, maxSendOwner) {
		writeErr(w, http.StatusBadRequest, "bad_request", "the send is not valid or is too large")
		return
	}
	if b.MaxViews != nil && (*b.MaxViews < 1 || *b.MaxViews > maxSendViews) {
		writeErr(w, http.StatusBadRequest, "bad_request", "the view limit must be between 1 and 10000")
		return
	}
	// A minute of slack each way for clocks that disagree.
	if left := time.Until(b.ExpiresAt); left < time.Minute || left > maxSendLife+time.Minute {
		writeErr(w, http.StatusBadRequest, "bad_request", "a send can last from a few minutes up to 31 days")
		return
	}
	uid := sessionFrom(r).UserID
	n, err := s.store.CountSends(r.Context(), uid)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	if n >= maxSendsPerUser {
		writeErr(w, http.StatusConflict, "too_many", "you have 200 sends already; delete some first")
		return
	}
	keys, err := s.seal.Keys()
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "sealed", "the server is sealed")
		return
	}
	data, err1 := keys.Wrap([]byte(b.Data), "sends.data:"+b.ID)
	owner, err2 := keys.Wrap([]byte(b.OwnerData), "sends.owner_data:"+b.ID)
	if err := errors.Join(err1, err2); err != nil {
		s.internal(w, r, err)
		return
	}
	d := &store.Send{ID: b.ID, UserID: uid, Kind: b.Kind, AccessHash: hash, HasPassword: b.HasPassword, Data: data, OwnerData: owner, MaxViews: b.MaxViews, ExpiresAt: b.ExpiresAt}
	if err := s.store.CreateSend(r.Context(), d); errors.Is(err, store.ErrConflict) {
		writeErr(w, http.StatusConflict, "exists", "send id already exists")
		return
	} else if err != nil {
		s.internal(w, r, err)
		return
	}
	s.audit(r, uid, evSendCreated, b.Kind)
	s.writeOwnSend(w, r, b.ID, http.StatusCreated)
}

func (s *Server) writeOwnSend(w http.ResponseWriter, r *http.Request, id string, status int) {
	d, err := s.store.OwnSend(r.Context(), id, sessionFrom(r).UserID)
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "not_found", "send not found")
		return
	}
	if err != nil {
		s.internal(w, r, err)
		return
	}
	j, err := s.ownSendJSON(d)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	writeJSON(w, status, j)
}

func (s *Server) updateSend(w http.ResponseWriter, r *http.Request) {
	var b struct {
		Disabled bool `json:"disabled"`
	}
	if !decode(w, r, &b) {
		return
	}
	id := r.PathValue("id")
	if !validUUID(id) {
		writeErr(w, http.StatusNotFound, "not_found", "send not found")
		return
	}
	if err := s.store.SetSendDisabled(r.Context(), id, sessionFrom(r).UserID, b.Disabled); err != nil && !errors.Is(err, store.ErrNotFound) {
		s.internal(w, r, err)
		return
	}
	s.writeOwnSend(w, r, id, http.StatusOK)
}

func (s *Server) deleteSend(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	err := store.ErrNotFound
	if validUUID(id) {
		err = s.store.DeleteSend(r.Context(), id, sessionFrom(r).UserID)
	}
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "not_found", "send not found")
		return
	}
	if err != nil {
		s.internal(w, r, err)
		return
	}
	s.removeSendFile(id)
	w.WriteHeader(http.StatusNoContent)
}

// uploadSendFile stores the encrypted file of a send that was just created.
// The link starts working once the upload has finished.
func (s *Server) uploadSendFile(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !validUUID(id) {
		writeErr(w, http.StatusNotFound, "not_found", "send not found")
		return
	}
	d, err := s.store.OwnSend(r.Context(), id, sessionFrom(r).UserID)
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "not_found", "send not found")
		return
	}
	if err != nil {
		s.internal(w, r, err)
		return
	}
	if d.Kind != "file" || d.FileSize != nil {
		writeErr(w, http.StatusConflict, "exists", "this send already has its content")
		return
	}
	if r.ContentLength > maxAttachmentEnc {
		writeErr(w, http.StatusRequestEntityTooLarge, "too_large", "files are limited to 100 MB")
		return
	}
	rc := http.NewResponseController(w)
	rc.SetReadDeadline(time.Now().Add(30 * time.Minute))
	rc.SetWriteDeadline(time.Now().Add(31 * time.Minute))
	if err := os.MkdirAll(s.sendsDir(), 0o700); err != nil {
		s.internal(w, r, err)
		return
	}
	tmp, err := os.CreateTemp(s.sendsDir(), ".upload-*")
	if err != nil {
		s.internal(w, r, err)
		return
	}
	defer os.Remove(tmp.Name())
	head := make([]byte, 4)
	if _, err := io.ReadFull(r.Body, head); err != nil || !bytes.Equal(head, []byte("xva1")) {
		tmp.Close()
		writeErr(w, http.StatusBadRequest, "bad_request", "body is not an encrypted xVault file")
		return
	}
	n, err := io.Copy(tmp, io.MultiReader(bytes.NewReader(head), r.Body))
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil || n < 20+16 || n > maxAttachmentEnc {
		writeErr(w, http.StatusBadRequest, "bad_request", "upload failed or was too large")
		return
	}
	if err := os.Rename(tmp.Name(), s.sendPath(id)); err != nil {
		s.internal(w, r, err)
		return
	}
	if err := s.store.SetSendFile(r.Context(), id, n); err != nil {
		if !errors.Is(err, store.ErrConflict) {
			s.removeSendFile(id)
		}
		s.internal(w, r, err)
		return
	}
	s.writeOwnSend(w, r, id, http.StatusOK)
}

// --- the recipient -----------------------------------------------------------

func (s *Server) recipientSend(w http.ResponseWriter, r *http.Request) (*store.Send, bool) {
	id := r.PathValue("id")
	err := store.ErrNotFound
	var d *store.Send
	if validUUID(id) {
		d, err = s.store.OpenSend(r.Context(), id)
	}
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "not_found", sendGone)
		return nil, false
	}
	if err != nil {
		s.internal(w, r, err)
		return nil, false
	}
	return d, true
}

// sendInfo tells the page whether to ask for a password. It counts nothing.
func (s *Server) sendInfo(w http.ResponseWriter, r *http.Request) {
	if d, ok := s.recipientSend(w, r); ok {
		writeJSON(w, http.StatusOK, map[string]any{"kind": d.Kind, "has_password": d.HasPassword})
	}
}

// allowedSend checks the access key in the body against the send.
func (s *Server) allowedSend(w http.ResponseWriter, r *http.Request) (*store.Send, bool) {
	var b struct {
		AccessKey string `json:"access_key"`
	}
	if !decode(w, r, &b) {
		return nil, false
	}
	d, ok := s.recipientSend(w, r)
	if !ok {
		return nil, false
	}
	h, ok := accessHash(b.AccessKey)
	if !ok || subtle.ConstantTimeCompare(h, d.AccessHash) != 1 {
		msg := "this link is not complete; copy all of it and try again"
		if d.HasPassword {
			msg = "wrong password"
		}
		writeErr(w, http.StatusForbidden, "wrong_access", msg)
		return nil, false
	}
	return d, true
}

func (s *Server) viewSend(w http.ResponseWriter, r *http.Request, id string) (*store.Send, bool) {
	d, err := s.store.ViewSend(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "not_found", sendGone)
		return nil, false
	}
	if err != nil {
		s.internal(w, r, err)
		return nil, false
	}
	detail := fmt.Sprintf("%s, view %d", d.Kind, d.Views)
	if d.MaxViews != nil {
		detail += fmt.Sprintf(" of %d", *d.MaxViews)
	}
	s.audit(r, d.UserID, evSendOpened, detail)
	return d, true
}

// openSend returns the encrypted content. For text that is the view; for a
// file it is only the name and size, and the download is what counts.
func (s *Server) openSend(w http.ResponseWriter, r *http.Request) {
	d, ok := s.allowedSend(w, r)
	if !ok {
		return
	}
	if d.Kind == "text" {
		if d, ok = s.viewSend(w, r, d.ID); !ok {
			return
		}
	}
	keys, err := s.seal.Keys()
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "sealed", "the server is sealed")
		return
	}
	data, err := keys.Unwrap(d.Data, "sends.data:"+d.ID)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	var left *int
	if d.MaxViews != nil {
		n := *d.MaxViews - d.Views
		left = &n
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": string(data), "expires_at": d.ExpiresAt, "views_left": left})
}

func (s *Server) downloadSend(w http.ResponseWriter, r *http.Request) {
	d, ok := s.allowedSend(w, r)
	if !ok {
		return
	}
	if d.Kind != "file" {
		writeErr(w, http.StatusBadRequest, "bad_request", "this send has no file")
		return
	}
	// Open the file before counting, so a missing file does not cost a view.
	f, err := os.Open(s.sendPath(d.ID))
	if errors.Is(err, os.ErrNotExist) {
		writeErr(w, http.StatusNotFound, "not_found", sendGone)
		return
	}
	if err != nil {
		s.internal(w, r, err)
		return
	}
	defer f.Close()
	if d, ok = s.viewSend(w, r, d.ID); !ok {
		return
	}
	if d.LastView() {
		defer s.removeSendFile(d.ID)
	}
	http.NewResponseController(w).SetWriteDeadline(time.Now().Add(30 * time.Minute))
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.FormatInt(*d.FileSize, 10))
	w.WriteHeader(http.StatusOK)
	io.Copy(w, f)
}

// --- cleanup -----------------------------------------------------------------

// SendPurgeLoop deletes expired sends every minute. It needs no keys, so it
// also runs while the server is sealed.
func (s *Server) SendPurgeLoop(ctx context.Context) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		s.purgeSends(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (s *Server) purgeSends(ctx context.Context) {
	if err := s.store.PurgeSends(ctx); err != nil {
		s.log.Error("send purge failed", "err", err)
		return
	}
	ents, err := os.ReadDir(s.sendsDir())
	if err != nil {
		return // no file was ever sent
	}
	// List the files first, then the rows: a send made in between keeps its file.
	keep, err := s.store.SendFileIDs(ctx)
	if err != nil {
		s.log.Error("send purge failed", "err", err)
		return
	}
	for _, e := range ents {
		if keep[e.Name()] {
			continue
		}
		// Leave uploads and downloads that may still be running (30 minutes at most).
		if st, err := e.Info(); err != nil || (strings.HasPrefix(e.Name(), ".upload-") && time.Since(st.ModTime()) < time.Hour) {
			continue
		}
		os.Remove(filepath.Join(s.sendsDir(), e.Name()))
	}
}
