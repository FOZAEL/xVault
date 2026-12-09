// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"errors"
	"net/http"
	"time"

	"github.com/FOZAEL/xVault/server/internal/seal"
	"github.com/FOZAEL/xVault/server/internal/store"
	"github.com/FOZAEL/xVault/server/internal/vcrypto"
)

const maxItemEnvelope = 2 << 20

type ItemJSON struct {
	ID             string     `json:"id"`
	WorkspaceID    string     `json:"workspace_id"`
	KeyVersion     int        `json:"key_version"`
	WrappedItemKey string     `json:"wrapped_item_key"`
	Data           string     `json:"data"`
	Revision       int64      `json:"revision"`
	CreatedAt      time.Time  `json:"created_at"`
	UpdatedAt      time.Time  `json:"updated_at"`
	DeletedAt      *time.Time `json:"deleted_at"`
	LastUsedAt     *time.Time `json:"last_used_at"`
}

func (s *Server) itemOut(keys *seal.Keys, it *store.Item) (*ItemJSON, error) {
	wik, err := keys.Unwrap(it.WrappedItemKey, "items.wrapped_item_key:"+it.ID)
	if err != nil {
		return nil, err
	}
	data, err := keys.Unwrap(it.Data, "items.data:"+it.ID)
	if err != nil {
		return nil, err
	}
	return &ItemJSON{ID: it.ID, WorkspaceID: it.WorkspaceID, KeyVersion: it.KeyVersion, WrappedItemKey: string(wik),
		Data: string(data), Revision: it.Revision, CreatedAt: it.CreatedAt, UpdatedAt: it.UpdatedAt, DeletedAt: it.DeletedAt, LastUsedAt: it.LastUsedAt}, nil
}

func canWrite(role string) bool { return role == "owner" || role == "admin" || role == "editor" }

func (s *Server) sync(w http.ResponseWriter, r *http.Request) {
	u, keys, ok := s.loadUser(w, r, sessionFrom(r).UserID)
	if !ok {
		return
	}
	b, err := s.bundle(r, keys, u)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	items, err := s.store.ItemsForUser(r.Context(), u.ID)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	out := make([]*ItemJSON, 0, len(items))
	for i := range items {
		j, err := s.itemOut(keys, &items[i])
		if err != nil {
			s.internal(w, r, err)
			return
		}
		out = append(out, j)
	}
	writeJSON(w, http.StatusOK, map[string]any{"account": b, "items": out})
}

type itemWrite struct {
	ID             string `json:"id,omitempty"`
	WorkspaceID    string `json:"workspace_id,omitempty"`
	KeyVersion     int    `json:"key_version"`
	WrappedItemKey string `json:"wrapped_item_key"`
	Data           string `json:"data"`
	Revision       int64  `json:"revision,omitempty"`
}

func (s *Server) wrapItem(keys *seal.Keys, id string, req *itemWrite) (*store.Item, error) {
	wik, err := keys.Wrap([]byte(req.WrappedItemKey), "items.wrapped_item_key:"+id)
	if err != nil {
		return nil, err
	}
	data, err := keys.Wrap([]byte(req.Data), "items.data:"+id)
	if err != nil {
		return nil, err
	}
	return &store.Item{ID: id, WorkspaceID: req.WorkspaceID, KeyVersion: req.KeyVersion, WrappedItemKey: wik, Data: data}, nil
}

func validItemEnvelopes(req *itemWrite) bool {
	return len(req.Data) <= maxItemEnvelope && vcrypto.Valid(req.WrappedItemKey, vcrypto.AlgXC20P) && vcrypto.Valid(req.Data, vcrypto.AlgXC20P)
}

// authorizeWrite checks the caller may write to the workspace with the given key version.
func (s *Server) authorizeWrite(w http.ResponseWriter, r *http.Request, workspaceID string, keyVersion int) bool {
	role, kv, err := s.store.MemberRole(r.Context(), workspaceID, sessionFrom(r).UserID)
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "not_found", "workspace not found")
		return false
	}
	if err != nil {
		s.internal(w, r, err)
		return false
	}
	if !canWrite(role) {
		writeErr(w, http.StatusForbidden, "forbidden", "your role cannot change items in this workspace")
		return false
	}
	if keyVersion != kv {
		writeErr(w, http.StatusConflict, "key_version", "workspace key version changed; sync and retry")
		return false
	}
	return true
}

func (s *Server) createItem(w http.ResponseWriter, r *http.Request) {
	var req itemWrite
	if !decode(w, r, &req) {
		return
	}
	keys, err := s.seal.Keys()
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "sealed", "the server is sealed")
		return
	}
	if !validUUID(req.ID) || !validUUID(req.WorkspaceID) || !validItemEnvelopes(&req) {
		writeErr(w, http.StatusBadRequest, "bad_request", "invalid item")
		return
	}
	if !s.authorizeWrite(w, r, req.WorkspaceID, req.KeyVersion) {
		return
	}
	it, err := s.wrapItem(keys, req.ID, &req)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	saved, err := s.store.CreateItem(r.Context(), it)
	if errors.Is(err, store.ErrConflict) {
		writeErr(w, http.StatusConflict, "exists", "item id already exists")
		return
	}
	if err != nil {
		s.internal(w, r, err)
		return
	}
	s.respondItem(w, r, keys, saved, http.StatusCreated)
}

func (s *Server) respondItem(w http.ResponseWriter, r *http.Request, keys *seal.Keys, it *store.Item, status int) {
	out, err := s.itemOut(keys, it)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	writeJSON(w, status, out)
}

// existingItem loads an item and checks write access to its workspace.
func (s *Server) existingItem(w http.ResponseWriter, r *http.Request, keyVersion int) (*store.Item, *seal.Keys, bool) {
	keys, err := s.seal.Keys()
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "sealed", "the server is sealed")
		return nil, nil, false
	}
	id := r.PathValue("id")
	if !validUUID(id) {
		writeErr(w, http.StatusNotFound, "not_found", "item not found")
		return nil, nil, false
	}
	it, err := s.store.GetItem(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "not_found", "item not found")
		return nil, nil, false
	}
	if err != nil {
		s.internal(w, r, err)
		return nil, nil, false
	}
	if keyVersion < 0 {
		keyVersion = it.KeyVersion
	}
	if !s.authorizeWrite(w, r, it.WorkspaceID, keyVersion) {
		return nil, nil, false
	}
	return it, keys, true
}

func (s *Server) updateItem(w http.ResponseWriter, r *http.Request) {
	var req itemWrite
	if !decode(w, r, &req) {
		return
	}
	if !validItemEnvelopes(&req) || req.Revision < 1 || (req.ID != "" && req.ID != r.PathValue("id")) {
		writeErr(w, http.StatusBadRequest, "bad_request", "invalid item")
		return
	}
	cur, keys, ok := s.existingItem(w, r, req.KeyVersion)
	if !ok {
		return
	}
	req.WorkspaceID = cur.WorkspaceID
	it, err := s.wrapItem(keys, cur.ID, &req)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	saved, err := s.store.UpdateItem(r.Context(), it, req.Revision)
	if errors.Is(err, store.ErrConflict) {
		writeErr(w, http.StatusConflict, "revision", "item changed elsewhere or is in trash; sync and retry")
		return
	}
	if err != nil {
		s.internal(w, r, err)
		return
	}
	s.respondItem(w, r, keys, saved, http.StatusOK)
}

func (s *Server) setDeleted(w http.ResponseWriter, r *http.Request, deleted bool) {
	cur, keys, ok := s.existingItem(w, r, -1)
	if !ok {
		return
	}
	saved, err := s.store.SetItemDeleted(r.Context(), cur.ID, deleted)
	if errors.Is(err, store.ErrConflict) {
		writeErr(w, http.StatusConflict, "state", "item is already in that state")
		return
	}
	if err != nil {
		s.internal(w, r, err)
		return
	}
	s.respondItem(w, r, keys, saved, http.StatusOK)
}

// touchItem marks an item as used. Any member may, viewers included.
func (s *Server) touchItem(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !validUUID(id) {
		writeErr(w, http.StatusNotFound, "not_found", "item not found")
		return
	}
	it, err := s.store.GetItem(r.Context(), id)
	if err == nil {
		_, _, err = s.store.MemberRole(r.Context(), it.WorkspaceID, sessionFrom(r).UserID)
	}
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "not_found", "item not found")
		return
	}
	if err == nil {
		err = s.store.TouchItem(r.Context(), id)
	}
	if err != nil {
		s.internal(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) deleteItem(w http.ResponseWriter, r *http.Request)  { s.setDeleted(w, r, true) }
func (s *Server) restoreItem(w http.ResponseWriter, r *http.Request) { s.setDeleted(w, r, false) }
