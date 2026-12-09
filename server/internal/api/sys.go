// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"github.com/FOZAEL/xVault/server/internal/seal"
)

func (s *Server) health(w http.ResponseWriter, r *http.Request) {
	st := s.seal.Status()
	writeJSON(w, http.StatusOK, map[string]any{
		"status": "ok", "initialized": st.Initialized, "sealed": st.Sealed, "version": s.cfg.Version,
	})
}

func (s *Server) sealStatus(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.seal.Status())
}

type initRequest struct {
	SetupToken string `json:"setup_token"`
	Shares     int    `json:"shares"`
	Threshold  int    `json:"threshold"`
}

func (s *Server) sysInit(w http.ResponseWriter, r *http.Request) {
	var req initRequest
	if !decode(w, r, &req) {
		return
	}
	if !constEq(req.SetupToken, s.cfg.SetupToken) {
		writeErr(w, http.StatusForbidden, "bad_setup_token", "setup token is wrong; it is printed in the server log")
		return
	}
	if req.Shares == 0 {
		req.Shares, req.Threshold = 3, 2
	}
	shares, err := s.seal.Init(r.Context(), req.Shares, req.Threshold)
	if errors.Is(err, seal.ErrInitialized) {
		writeErr(w, http.StatusConflict, "initialized", "the server is already initialized")
		return
	}
	if err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	s.log.Warn("server initialized; unseal shares were returned to the client once", "shares", req.Shares, "threshold", req.Threshold)
	s.audit(r, "", evInitialized, fmt.Sprintf("%d shares, %d needed to unseal", req.Shares, req.Threshold))
	writeJSON(w, http.StatusOK, map[string]any{"shares": shares, "threshold": req.Threshold})
}

type unsealRequest struct {
	KeyID string `json:"key_id"`
	Share string `json:"share"`
	Reset bool   `json:"reset"`
}

func (s *Server) sysUnseal(w http.ResponseWriter, r *http.Request) {
	var req unsealRequest
	if !decode(w, r, &req) {
		return
	}
	if req.Reset {
		writeJSON(w, http.StatusOK, s.seal.ResetProgress())
		return
	}
	st, err := s.seal.SubmitShare(r.Context(), req.KeyID, req.Share)
	switch {
	case err == nil:
		if !st.Sealed {
			s.log.Warn("server unsealed")
			s.audit(r, "", evUnsealed, "")
			s.FinishRestore(context.WithoutCancel(r.Context()))
		}
		writeJSON(w, http.StatusOK, st)
	case errors.Is(err, seal.ErrStaleKey):
		writeJSON(w, http.StatusConflict, map[string]any{"code": "stale_key", "error": err.Error(), "status": st})
	case errors.Is(err, seal.ErrBadShare), errors.Is(err, seal.ErrDuplicateShare), errors.Is(err, seal.ErrWrongShares):
		s.log.Warn("unseal share rejected", "reason", err.Error(), "ip", s.clientIP(r))
		s.audit(r, "", evUnsealFailed, err.Error())
		writeJSON(w, http.StatusBadRequest, map[string]any{"code": "bad_share", "error": err.Error(), "status": st})
	case errors.Is(err, seal.ErrUnsealed), errors.Is(err, seal.ErrNotInitialized):
		writeJSON(w, http.StatusConflict, map[string]any{"code": "state", "error": err.Error(), "status": st})
	default:
		s.internal(w, r, err)
	}
}

type sealRequest struct {
	AuthKey string `json:"auth_key"`
}

// sysSeal: the instance owner, re-proving their master password, seals the server.
func (s *Server) sysSeal(w http.ResponseWriter, r *http.Request) {
	var req sealRequest
	if !decode(w, r, &req) {
		return
	}
	sess := sessionFrom(r)
	u, keys, ok := s.loadUser(w, r, sess.UserID)
	if !ok {
		return
	}
	if !u.IsOwner {
		writeErr(w, http.StatusForbidden, "forbidden", "only the instance owner can seal the server")
		return
	}
	if !s.checkAuthKey(keys, u, req.AuthKey) {
		writeErr(w, http.StatusUnauthorized, "bad_password", "master password is wrong")
		return
	}
	if err := s.seal.Seal(r.Context()); err != nil {
		s.internal(w, r, err)
		return
	}
	s.log.Warn("server sealed by owner", "ip", s.clientIP(r))
	s.audit(r, u.ID, evSealed, "")
	writeJSON(w, http.StatusOK, s.seal.Status())
}
