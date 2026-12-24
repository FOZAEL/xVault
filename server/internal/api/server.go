// SPDX-License-Identifier: AGPL-3.0-only

// Package api is the HTTP API. Routes:
//
//	/healthz, /sys/*  always available (seal status, init, unseal, seal)
//	/api/*            503 while sealed
package api

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/FOZAEL/xVault/server/internal/seal"
	"github.com/FOZAEL/xVault/server/internal/store"
)

type Config struct {
	SignupOpen bool
	TrustProxy bool
	SetupToken string
	Version    string
	DataDir    string

	// Alerts (optional): an ntfy topic URL and/or a webhook (JSON POST; works with Discord, Slack-style relays, n8n...).
	AlertNtfy      string
	AlertNtfyToken string
	AlertWebhook   string
	AlertEvents    []string
	// PublicName names this server in alerts (its domain).
	PublicName string

	// Scheduled backups into DataDir/backups; 0 turns them off.
	BackupInterval time.Duration
	BackupKeep     int
}

type Server struct {
	cfg    Config
	store  *store.Store
	seal   *seal.Manager
	log    *slog.Logger
	limits *limiter
	mux    *http.ServeMux
}

func New(cfg Config, st *store.Store, sm *seal.Manager, log *slog.Logger) *Server {
	s := &Server{cfg: cfg, store: st, seal: sm, log: log, limits: newLimiter(), mux: http.NewServeMux()}
	s.routes()
	return s
}

func (s *Server) routes() {
	m := s.mux
	m.HandleFunc("GET /healthz", s.health)
	m.HandleFunc("GET /sys/seal-status", s.sealStatus)
	m.HandleFunc("POST /sys/init", s.limit("init", 10, s.sysInit))
	m.HandleFunc("POST /sys/unseal", s.limit("unseal", 30, s.sysUnseal))
	m.HandleFunc("POST /sys/seal", s.unsealed(s.auth(false, s.sysSeal)))

	m.HandleFunc("GET /api/config", s.unsealed(s.config))
	m.HandleFunc("POST /api/accounts/prelogin", s.unsealed(s.limit("prelogin", 30, s.prelogin)))
	m.HandleFunc("POST /api/accounts/register", s.unsealed(s.limit("register", 10, s.register)))
	m.HandleFunc("POST /api/accounts/login", s.unsealed(s.limit("login", 10, s.login)))
	m.HandleFunc("POST /api/accounts/recover", s.unsealed(s.limit("recover", 5, s.recover)))
	m.HandleFunc("POST /api/accounts/password", s.unsealed(s.auth(true, s.changePassword)))
	m.HandleFunc("POST /api/accounts/logout", s.unsealed(s.auth(true, s.logout)))
	m.HandleFunc("GET /api/accounts/me", s.unsealed(s.auth(false, s.me)))

	m.HandleFunc("GET /api/pwned/{prefix}", s.unsealed(s.limit("pwned", 600, s.auth(false, s.pwnedRange))))
	m.HandleFunc("GET /api/passkeys", s.unsealed(s.auth(false, s.listPasskeys)))
	m.HandleFunc("POST /api/passkeys/register/begin", s.unsealed(s.limit("passkey-reg", 20, s.auth(false, s.passkeyRegisterBegin))))
	m.HandleFunc("POST /api/passkeys/register/finish", s.unsealed(s.limit("passkey-reg", 20, s.auth(false, s.passkeyRegisterFinish))))
	m.HandleFunc("DELETE /api/passkeys/{id}", s.unsealed(s.auth(false, s.deletePasskey)))
	m.HandleFunc("POST /api/passkeys/login/begin", s.unsealed(s.limit("passkey-login", 30, s.passkeyLoginBegin)))
	m.HandleFunc("POST /api/passkeys/login/finish", s.unsealed(s.limit("login", 10, s.passkeyLoginFinish)))
	m.HandleFunc("GET /api/audit", s.unsealed(s.auth(false, s.listAudit)))
	m.HandleFunc("POST /api/audit/test-alert", s.unsealed(s.limit("alert", 5, s.auth(false, s.testAlert))))
	m.HandleFunc("GET /api/backups", s.unsealed(s.auth(false, s.getBackups)))
	m.HandleFunc("POST /api/backups", s.unsealed(s.limit("backup", 6, s.auth(false, s.createBackup))))
	m.HandleFunc("GET /api/backups/{name}", s.unsealed(s.auth(false, s.downloadBackup)))
	m.HandleFunc("GET /api/sync", s.unsealed(s.auth(false, s.sync)))
	m.HandleFunc("POST /api/items", s.unsealed(s.auth(false, s.createItem)))
	m.HandleFunc("PUT /api/items/{id}", s.unsealed(s.auth(false, s.updateItem)))
	m.HandleFunc("DELETE /api/items/{id}", s.unsealed(s.auth(false, s.deleteItem)))
	m.HandleFunc("POST /api/items/{id}/restore", s.unsealed(s.auth(false, s.restoreItem)))
	m.HandleFunc("DELETE /api/items/{id}/permanent", s.unsealed(s.auth(false, s.purgeItem)))
	m.HandleFunc("POST /api/items/{id}/used", s.unsealed(s.limit("used", 600, s.auth(false, s.touchItem))))
	m.HandleFunc("GET /api/items/{id}/versions", s.unsealed(s.auth(false, s.itemVersions)))
	m.HandleFunc("POST /api/items/{id}/move", s.unsealed(s.auth(false, s.moveItem)))
	m.HandleFunc("POST /api/workspaces", s.unsealed(s.auth(false, s.createWorkspace)))
	m.HandleFunc("PUT /api/workspaces/{id}", s.unsealed(s.auth(false, s.renameWorkspace)))
	m.HandleFunc("DELETE /api/workspaces/{id}", s.unsealed(s.auth(false, s.deleteWorkspace)))
	m.HandleFunc("GET /api/workspaces/{id}/members", s.unsealed(s.auth(false, s.listMembers)))
	m.HandleFunc("POST /api/workspaces/{id}/members", s.unsealed(s.auth(false, s.addMember)))
	m.HandleFunc("PUT /api/workspaces/{id}/members/{uid}", s.unsealed(s.auth(false, s.changeRole)))
	m.HandleFunc("POST /api/workspaces/{id}/rotate", s.unsealed(s.auth(false, s.rotateWorkspace)))
	m.HandleFunc("POST /api/users/lookup", s.unsealed(s.limit("lookup", 30, s.auth(false, s.lookupUser))))
	m.HandleFunc("PUT /api/attachments/{id}", s.unsealed(s.auth(false, s.uploadAttachment)))
	m.HandleFunc("GET /api/attachments/{id}", s.unsealed(s.auth(false, s.downloadAttachment)))
	m.HandleFunc("DELETE /api/attachments/{id}", s.unsealed(s.auth(false, s.deleteAttachment)))
	s.sendRoutes()
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
	limit := int64(4 << 20)
	if r.Method == http.MethodPut && (strings.HasPrefix(r.URL.Path, "/api/attachments/") || sendFileRE.MatchString(r.URL.Path)) {
		limit = maxAttachmentEnc + 1
	}
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	start := time.Now()
	rw := &statusWriter{ResponseWriter: w, status: 200}
	defer func() {
		if p := recover(); p != nil {
			s.log.Error("panic", "path", r.URL.Path, "err", p)
			writeErr(rw, http.StatusInternalServerError, "internal", "internal error")
		}
		// Never log bodies, tokens or query strings.
		s.log.Info("req", "method", r.Method, "path", r.URL.Path, "status", rw.status, "ms", time.Since(start).Milliseconds())
	}()
	s.mux.ServeHTTP(rw, r)
}

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(c int) { w.status = c; w.ResponseWriter.WriteHeader(c) }

// Unwrap lets http.ResponseController reach the real writer (deadlines).
func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// --- helpers -----------------------------------------------------------------

type apiError struct {
	Code    string `json:"code"`
	Message string `json:"error"`
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, apiError{Code: code, Message: msg})
}

func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return false
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		writeErr(w, http.StatusBadRequest, "bad_request", "trailing data in body")
		return false
	}
	return true
}

func (s *Server) internal(w http.ResponseWriter, r *http.Request, err error) {
	s.log.Error("internal error", "path", r.URL.Path, "err", err)
	writeErr(w, http.StatusInternalServerError, "internal", "internal error")
}

func (s *Server) clientIP(r *http.Request) string {
	if s.cfg.TrustProxy {
		if ip := strings.TrimSpace(r.Header.Get("X-Real-IP")); ip != "" {
			return ip
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

var uuidRE = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

func validUUID(s string) bool { return uuidRE.MatchString(s) }

func constEq(a, b string) bool { return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1 }

// --- middleware ----------------------------------------------------------------

func (s *Server) unsealed(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.seal.Sealed() {
			writeErr(w, http.StatusServiceUnavailable, "sealed", "the server is sealed")
			return
		}
		next(w, r)
	}
}

func (s *Server) limit(bucket string, perMinute int, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.limits.allow(bucket+"|"+s.clientIP(r), perMinute) {
			w.Header().Set("Retry-After", "60")
			writeErr(w, http.StatusTooManyRequests, "rate_limited", "too many attempts, wait a minute")
			return
		}
		next(w, r)
	}
}

type ctxKey int

const sessionKey ctxKey = 1

type authSession struct {
	UserID string
	Kind   string
	Hash   []byte
}

// auth requires a bearer session. Recovery sessions may only reach handlers
// that pass allowRecovery.
func (s *Server) auth(allowRecovery bool, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok || !strings.HasPrefix(tok, "xvt_") || len(tok) > 100 {
			writeErr(w, http.StatusUnauthorized, "unauthorized", "sign in required")
			return
		}
		keys, err := s.seal.Keys()
		if err != nil {
			writeErr(w, http.StatusServiceUnavailable, "sealed", "the server is sealed")
			return
		}
		h := keys.SessionHash(tok)
		se, err := s.store.SessionByHash(r.Context(), h)
		if errors.Is(err, store.ErrNotFound) {
			writeErr(w, http.StatusUnauthorized, "unauthorized", "session expired")
			return
		}
		if err != nil {
			s.internal(w, r, err)
			return
		}
		if se.Kind == "recovery" && !allowRecovery {
			writeErr(w, http.StatusForbidden, "recovery_session", "set a new master password first")
			return
		}
		ctx := context.WithValue(r.Context(), sessionKey, &authSession{UserID: se.UserID, Kind: se.Kind, Hash: h})
		next(w, r.WithContext(ctx))
	}
}

func sessionFrom(r *http.Request) *authSession {
	return r.Context().Value(sessionKey).(*authSession)
}
