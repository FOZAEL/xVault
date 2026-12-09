// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"encoding/json"
	"errors"
	"net/http"

	"github.com/FOZAEL/xVault/server/internal/seal"
	"github.com/FOZAEL/xVault/server/internal/store"
	"github.com/FOZAEL/xVault/server/internal/vcrypto"
)

// grantJSON is the signed membership grant. The server checks its fields and
// signature so obviously forged grants are refused early; clients verify the
// full chain themselves and do not trust this check.
type grantJSON struct {
	V           int    `json:"v"`
	WorkspaceID string `json:"workspace_id"`
	MemberID    string `json:"member_id"`
	Role        string `json:"role"`
	KeyVersion  int    `json:"key_version"`
	GrantedBy   string `json:"granted_by"`
	At          string `json:"at"`
}

func grantMessage(g *grantJSON) []byte {
	canon, _ := json.Marshal([]any{g.V, g.WorkspaceID, g.MemberID, g.Role, g.KeyVersion, g.GrantedBy, g.At})
	return append([]byte("xvault/v1/grant|"), canon...)
}

// checkGrant parses a grant and verifies it was signed by signer's key.
func checkGrant(raw, sig string, signerKeys json.RawMessage, wsID, memberID, role, grantedBy string) bool {
	var g grantJSON
	if len(raw) > 2048 || json.Unmarshal([]byte(raw), &g) != nil {
		return false
	}
	if g.V != 1 || g.WorkspaceID != wsID || g.MemberID != memberID || g.Role != role || g.GrantedBy != grantedBy {
		return false
	}
	var pk PublicKeys
	if json.Unmarshal(signerKeys, &pk) != nil {
		return false
	}
	spk, err1 := vcrypto.B64().DecodeString(pk.Sign)
	sg, err2 := vcrypto.B64().DecodeString(sig)
	return err1 == nil && err2 == nil && vcrypto.VerifyHybrid(spk, grantMessage(&g), sg)
}

func validRole(r string) bool { return r == "admin" || r == "editor" || r == "viewer" }

func canManage(role string) bool { return role == "owner" || role == "admin" }

type createWorkspaceRequest struct {
	ID            string `json:"id"`
	KeyVersion    int    `json:"key_version"`
	EncryptedMeta string `json:"encrypted_meta"`
	WrappedKey    string `json:"wrapped_key"`
	Grant         string `json:"grant"`
	GrantSig      string `json:"grant_sig"`
}

func (s *Server) createWorkspace(w http.ResponseWriter, r *http.Request) {
	var req createWorkspaceRequest
	if !decode(w, r, &req) {
		return
	}
	u, keys, ok := s.loadUser(w, r, sessionFrom(r).UserID)
	if !ok {
		return
	}
	if !validUUID(req.ID) || req.KeyVersion != 1 || !vcrypto.Valid(req.EncryptedMeta, vcrypto.AlgXC20P) || !vcrypto.Valid(req.WrappedKey, vcrypto.AlgXWing) {
		writeErr(w, http.StatusBadRequest, "bad_request", "invalid workspace")
		return
	}
	if !checkGrant(req.Grant, req.GrantSig, u.PublicKeys, req.ID, u.ID, "owner", u.ID) {
		writeErr(w, http.StatusBadRequest, "bad_grant", "owner grant is not signed correctly")
		return
	}
	meta, err1 := keys.Wrap([]byte(req.EncryptedMeta), "workspaces.meta:"+req.ID)
	wk, err2 := keys.Wrap([]byte(req.WrappedKey), "members.wrapped_key:"+req.ID+":"+u.ID)
	if err := errors.Join(err1, err2); err != nil {
		s.internal(w, r, err)
		return
	}
	err := s.store.CreateWorkspace(r.Context(), &store.Workspace{ID: req.ID, OwnerID: u.ID, KeyVersion: 1, EncryptedMeta: meta},
		&store.Member{UserID: u.ID, KeyVersion: 1, WrappedKey: wk}, req.Grant, req.GrantSig)
	if errors.Is(err, store.ErrConflict) {
		writeErr(w, http.StatusConflict, "exists", "workspace id already exists")
		return
	}
	if err != nil {
		s.internal(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"id": req.ID})
}

// wsForManager loads a workspace and checks the caller's role.
func (s *Server) wsAccess(w http.ResponseWriter, r *http.Request, needManage bool) (*store.Workspace, string, *seal.Keys, bool) {
	keys, err := s.seal.Keys()
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "sealed", "the server is sealed")
		return nil, "", nil, false
	}
	id := r.PathValue("id")
	if !validUUID(id) {
		writeErr(w, http.StatusNotFound, "not_found", "workspace not found")
		return nil, "", nil, false
	}
	role, ok := s.memberOf(w, r, id)
	if !ok {
		return nil, "", nil, false
	}
	if needManage && !canManage(role) {
		writeErr(w, http.StatusForbidden, "forbidden", "only owners and admins can manage this workspace")
		return nil, "", nil, false
	}
	ws, err := s.store.GetWorkspace(r.Context(), id)
	if err != nil {
		s.internal(w, r, err)
		return nil, "", nil, false
	}
	return ws, role, keys, true
}

func (s *Server) renameWorkspace(w http.ResponseWriter, r *http.Request) {
	var req struct {
		EncryptedMeta string `json:"encrypted_meta"`
	}
	if !decode(w, r, &req) {
		return
	}
	ws, _, keys, ok := s.wsAccess(w, r, true)
	if !ok {
		return
	}
	if !vcrypto.Valid(req.EncryptedMeta, vcrypto.AlgXC20P) {
		writeErr(w, http.StatusBadRequest, "bad_request", "invalid metadata")
		return
	}
	meta, err := keys.Wrap([]byte(req.EncryptedMeta), "workspaces.meta:"+ws.ID)
	if err == nil {
		err = s.store.UpdateWorkspaceMeta(r.Context(), ws.ID, meta)
	}
	if err != nil {
		s.internal(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) deleteWorkspace(w http.ResponseWriter, r *http.Request) {
	ws, role, _, ok := s.wsAccess(w, r, true)
	if !ok {
		return
	}
	if role != "owner" || ws.Kind != "shared" {
		writeErr(w, http.StatusForbidden, "forbidden", "only the owner can delete a shared workspace; Personal cannot be deleted")
		return
	}
	ids, err := s.store.DeleteWorkspace(r.Context(), ws.ID)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	s.removeAttachmentFiles(ids)
	s.audit(r, sessionFrom(r).UserID, evWorkspaceDelete, "")
	w.WriteHeader(http.StatusNoContent)
}

type memberJSON struct {
	UserID     string          `json:"user_id"`
	Email      string          `json:"email"`
	Role       string          `json:"role"`
	KeyVersion int             `json:"key_version"`
	PublicKeys json.RawMessage `json:"public_keys"`
	Grant      *string         `json:"grant"`
	GrantSig   *string         `json:"grant_sig"`
}

func (s *Server) listMembers(w http.ResponseWriter, r *http.Request) {
	ws, _, keys, ok := s.wsAccess(w, r, false)
	if !ok {
		return
	}
	ms, err := s.store.ListMembers(r.Context(), ws.ID)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	out := make([]memberJSON, 0, len(ms))
	for _, m := range ms {
		email, err := keys.Unwrap(m.EmailEnc, "users.email:"+m.UserID)
		if err != nil {
			s.internal(w, r, err)
			return
		}
		out = append(out, memberJSON{UserID: m.UserID, Email: string(email), Role: m.Role, KeyVersion: m.KeyVersion, PublicKeys: m.PublicKeys, Grant: m.Grant, GrantSig: m.GrantSig})
	}
	writeJSON(w, http.StatusOK, map[string]any{"kind": ws.Kind, "key_version": ws.KeyVersion, "members": out})
}

func (s *Server) lookupUser(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Email string `json:"email"`
	}
	if !decode(w, r, &req) {
		return
	}
	keys, err := s.seal.Keys()
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "sealed", "the server is sealed")
		return
	}
	email, _ := normEmail(req.Email)
	u, err := s.store.UserByEmailIndex(r.Context(), keys.EmailIndex(email))
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "not_found", "no account with that email on this server")
		return
	}
	if err != nil {
		s.internal(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"user_id": u.ID, "email": email, "public_keys": u.PublicKeys})
}

type addMemberRequest struct {
	UserID     string `json:"user_id"`
	Role       string `json:"role"`
	KeyVersion int    `json:"key_version"`
	WrappedKey string `json:"wrapped_key"`
	Grant      string `json:"grant"`
	GrantSig   string `json:"grant_sig"`
}

func (s *Server) addMember(w http.ResponseWriter, r *http.Request) {
	var req addMemberRequest
	if !decode(w, r, &req) {
		return
	}
	ws, _, keys, ok := s.wsAccess(w, r, true)
	if !ok {
		return
	}
	if ws.Kind != "shared" {
		writeErr(w, http.StatusBadRequest, "personal", "the Personal workspace cannot be shared")
		return
	}
	me, err := s.store.UserByID(r.Context(), sessionFrom(r).UserID)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	if !validUUID(req.UserID) || !validRole(req.Role) || req.KeyVersion != ws.KeyVersion || !vcrypto.Valid(req.WrappedKey, vcrypto.AlgXWing) {
		writeErr(w, http.StatusBadRequest, "bad_request", "invalid member")
		return
	}
	if !checkGrant(req.Grant, req.GrantSig, me.PublicKeys, ws.ID, req.UserID, req.Role, me.ID) {
		writeErr(w, http.StatusBadRequest, "bad_grant", "grant is not signed correctly")
		return
	}
	if _, err := s.store.UserByID(r.Context(), req.UserID); err != nil {
		writeErr(w, http.StatusNotFound, "not_found", "user not found")
		return
	}
	wk, err := keys.Wrap([]byte(req.WrappedKey), "members.wrapped_key:"+ws.ID+":"+req.UserID)
	if err == nil {
		err = s.store.AddMember(r.Context(), ws.ID, req.UserID, req.Role, req.KeyVersion, wk, req.Grant, req.GrantSig)
	}
	if errors.Is(err, store.ErrConflict) {
		writeErr(w, http.StatusConflict, "exists", "already a member")
		return
	}
	if err != nil {
		s.internal(w, r, err)
		return
	}
	s.log.Info("workspace member added")
	s.audit(r, sessionFrom(r).UserID, evMemberAdded, "role "+req.Role)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) changeRole(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Role     string `json:"role"`
		Grant    string `json:"grant"`
		GrantSig string `json:"grant_sig"`
	}
	if !decode(w, r, &req) {
		return
	}
	ws, _, _, ok := s.wsAccess(w, r, true)
	if !ok {
		return
	}
	uid := r.PathValue("uid")
	me, err := s.store.UserByID(r.Context(), sessionFrom(r).UserID)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	if !validUUID(uid) || !validRole(req.Role) || !checkGrant(req.Grant, req.GrantSig, me.PublicKeys, ws.ID, uid, req.Role, me.ID) {
		writeErr(w, http.StatusBadRequest, "bad_grant", "invalid role change")
		return
	}
	if err := s.store.UpdateMemberRole(r.Context(), ws.ID, uid, req.Role, req.Grant, req.GrantSig); errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "not_found", "member not found (the owner's role cannot change)")
		return
	} else if err != nil {
		s.internal(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

type rotateRequest struct {
	KeyVersion    int      `json:"key_version"`
	RemoveUserIDs []string `json:"remove_user_ids"`
	EncryptedMeta string   `json:"encrypted_meta"`
	Members       []struct {
		UserID     string `json:"user_id"`
		WrappedKey string `json:"wrapped_key"`
	} `json:"members"`
	Items []struct {
		ID             string `json:"id"`
		WrappedItemKey string `json:"wrapped_item_key"`
	} `json:"items"`
}

func (s *Server) rotateWorkspace(w http.ResponseWriter, r *http.Request) {
	var req rotateRequest
	if !decode(w, r, &req) {
		return
	}
	ws, _, keys, ok := s.wsAccess(w, r, true)
	if !ok {
		return
	}
	if req.KeyVersion != ws.KeyVersion+1 || !vcrypto.Valid(req.EncryptedMeta, vcrypto.AlgXC20P) {
		writeErr(w, http.StatusConflict, "key_version", "workspace key version changed; reload and retry")
		return
	}
	for _, id := range req.RemoveUserIDs {
		if !validUUID(id) || id == ws.OwnerID {
			writeErr(w, http.StatusBadRequest, "bad_request", "the owner cannot be removed")
			return
		}
	}
	rot := &store.Rotation{WorkspaceID: ws.ID, FromVersion: ws.KeyVersion, ToVersion: req.KeyVersion, RemoveIDs: req.RemoveUserIDs,
		MemberKeys: map[string]string{}, ItemKeys: map[string]string{}}
	var err error
	if rot.Meta, err = keys.Wrap([]byte(req.EncryptedMeta), "workspaces.meta:"+ws.ID); err != nil {
		s.internal(w, r, err)
		return
	}
	for _, m := range req.Members {
		if !validUUID(m.UserID) || !vcrypto.Valid(m.WrappedKey, vcrypto.AlgXWing) {
			writeErr(w, http.StatusBadRequest, "bad_request", "invalid member key")
			return
		}
		if rot.MemberKeys[m.UserID], err = keys.Wrap([]byte(m.WrappedKey), "members.wrapped_key:"+ws.ID+":"+m.UserID); err != nil {
			s.internal(w, r, err)
			return
		}
	}
	for _, it := range req.Items {
		if !validUUID(it.ID) || !vcrypto.Valid(it.WrappedItemKey, vcrypto.AlgXC20P) {
			writeErr(w, http.StatusBadRequest, "bad_request", "invalid item key")
			return
		}
		if rot.ItemKeys[it.ID], err = keys.Wrap([]byte(it.WrappedItemKey), "items.wrapped_item_key:"+it.ID); err != nil {
			s.internal(w, r, err)
			return
		}
	}
	if err := s.store.RotateWorkspace(r.Context(), rot); errors.Is(err, store.ErrConflict) {
		writeErr(w, http.StatusConflict, "rotation_mismatch", "members or items changed during rotation; reload and retry")
		return
	} else if err != nil {
		s.internal(w, r, err)
		return
	}
	s.log.Warn("workspace key rotated", "removed", len(req.RemoveUserIDs))
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) moveItem(w http.ResponseWriter, r *http.Request) {
	var req itemWrite
	if !decode(w, r, &req) {
		return
	}
	if !validUUID(req.WorkspaceID) || !validItemEnvelopes(&req) || req.Revision < 1 {
		writeErr(w, http.StatusBadRequest, "bad_request", "invalid move")
		return
	}
	cur, keys, ok := s.existingItem(w, r, -1) // write access on the source
	if !ok {
		return
	}
	if !s.authorizeWrite(w, r, req.WorkspaceID, req.KeyVersion) { // and on the target
		return
	}
	it, err := s.wrapItem(keys, cur.ID, &req)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	saved, err := s.store.MoveItem(r.Context(), it, req.Revision)
	if errors.Is(err, store.ErrConflict) {
		writeErr(w, http.StatusConflict, "revision", "item changed elsewhere; sync and retry")
		return
	}
	if err != nil {
		s.internal(w, r, err)
		return
	}
	s.respondItem(w, r, keys, saved, http.StatusOK)
}
