// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"bytes"
	"crypto/hmac"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/mail"
	"strings"
	"time"

	"golang.org/x/crypto/argon2"

	"github.com/FOZAEL/xVault/server/internal/seal"
	"github.com/FOZAEL/xVault/server/internal/store"
	"github.com/FOZAEL/xVault/server/internal/vcrypto"
)

const (
	fullSessionTTL     = 12 * time.Hour
	recoverySessionTTL = 15 * time.Minute
	xwingPublicKeySize = 1216
	hybridSignPKSize   = 1952 + 32
)

// Server-side verifier parameters for the client's auth key. The auth key is
// already the output of a slow Argon2id on the client, so these are moderate.
const (
	verM = 19 * 1024
	verT = 2
	verP = 1
)

type KDF struct {
	Alg string `json:"alg"`
	M   int    `json:"m"`
	T   int    `json:"t"`
	P   int    `json:"p"`
}

var defaultKDF = KDF{Alg: "argon2id", M: 262144, T: 3, P: 4}

func (k KDF) valid() bool {
	return k.Alg == "argon2id" && k.M >= 65536 && k.M <= 4*1024*1024 && k.T >= 2 && k.T <= 20 && k.P >= 1 && k.P <= 16
}

type PublicKeys struct {
	XWing string `json:"xwing"`
	Sign  string `json:"sign"`
	Sig   string `json:"sig"`
}

type WrappedPrivateKeys struct {
	XWing string `json:"xwing"`
	Sign  string `json:"sign"`
}

type WorkspaceGrant struct {
	ID            string `json:"id"`
	KeyVersion    int    `json:"key_version"`
	EncryptedMeta string `json:"encrypted_meta"`
	WrappedKey    string `json:"wrapped_key"`
	Role          string `json:"role,omitempty"`
}

type AccountBundle struct {
	UserID             string             `json:"user_id"`
	Email              string             `json:"email"`
	IsOwner            bool               `json:"is_owner"`
	WrappedAccountKey  string             `json:"wrapped_account_key"`
	PublicKeys         PublicKeys         `json:"public_keys"`
	WrappedPrivateKeys WrappedPrivateKeys `json:"wrapped_private_keys"`
	Workspaces         []WorkspaceGrant   `json:"workspaces"`
}

type sessionResponse struct {
	Token     string         `json:"token"`
	ExpiresAt time.Time      `json:"expires_at"`
	Account   *AccountBundle `json:"account"`
}

func normEmail(e string) (string, bool) {
	e = strings.ToLower(strings.TrimSpace(e))
	if len(e) > 254 {
		return "", false
	}
	a, err := mail.ParseAddress(e)
	if err != nil || a.Address != e {
		return "", false
	}
	return e, true
}

func b64key(s string) ([]byte, bool) {
	b, err := vcrypto.B64().DecodeString(s)
	return b, err == nil && len(b) == 32
}

func makeVerifier(authKey []byte) string {
	salt := vcrypto.RandomBytes(16)
	h := argon2.IDKey(authKey, salt, verT, verM, verP, 32)
	return fmt.Sprintf("argon2id$m=%d,t=%d,p=%d$%s$%s", verM, verT, verP, vcrypto.B64().EncodeToString(salt), vcrypto.B64().EncodeToString(h))
}

func checkVerifier(v string, authKey []byte) bool {
	parts := strings.Split(v, "$")
	if len(parts) != 4 || parts[0] != "argon2id" {
		return false
	}
	var m, t uint32
	var p uint8
	if _, err := fmt.Sscanf(parts[1], "m=%d,t=%d,p=%d", &m, &t, &p); err != nil {
		return false
	}
	salt, err1 := vcrypto.B64().DecodeString(parts[2])
	want, err2 := vcrypto.B64().DecodeString(parts[3])
	if err1 != nil || err2 != nil {
		return false
	}
	return hmac.Equal(argon2.IDKey(authKey, salt, t, m, p, uint32(len(want))), want)
}

// dummyVerifier keeps login timing similar for unknown emails.
var dummyVerifier = makeVerifier(make([]byte, 32))

func (s *Server) checkAuthKey(keys *seal.Keys, u *store.User, authKeyB64 string) bool {
	ak, ok := b64key(authKeyB64)
	if !ok {
		return false
	}
	v, err := keys.Unwrap(u.AuthVerifier, "users.auth_verifier:"+u.ID)
	if err != nil {
		return false
	}
	return checkVerifier(string(v), ak)
}

func (s *Server) loadUser(w http.ResponseWriter, r *http.Request, id string) (*store.User, *seal.Keys, bool) {
	keys, err := s.seal.Keys()
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "sealed", "the server is sealed")
		return nil, nil, false
	}
	u, err := s.store.UserByID(r.Context(), id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeErr(w, http.StatusUnauthorized, "unauthorized", "account not found")
		} else {
			s.internal(w, r, err)
		}
		return nil, nil, false
	}
	return u, keys, true
}

func (s *Server) newSession(r *http.Request, keys *seal.Keys, userID, kind string) (string, time.Time, error) {
	tok := "xvt_" + vcrypto.B64().EncodeToString(vcrypto.RandomBytes(32))
	ttl := fullSessionTTL
	if kind == "recovery" {
		ttl = recoverySessionTTL
	}
	exp := time.Now().Add(ttl).UTC()
	if err := s.store.CreateSession(r.Context(), keys.SessionHash(tok), userID, kind, exp); err != nil {
		return "", time.Time{}, err
	}
	return tok, exp, nil
}

func (s *Server) bundle(r *http.Request, keys *seal.Keys, u *store.User) (*AccountBundle, error) {
	email, err := keys.Unwrap(u.EmailEnc, "users.email:"+u.ID)
	if err != nil {
		return nil, err
	}
	wak, err := keys.Unwrap(u.WrappedAccountKey, "users.wrapped_account_key:"+u.ID)
	if err != nil {
		return nil, err
	}
	wpkJSON, err := keys.Unwrap(u.WrappedPrivateKeys, "users.wrapped_private_keys:"+u.ID)
	if err != nil {
		return nil, err
	}
	b := &AccountBundle{UserID: u.ID, Email: string(email), IsOwner: u.IsOwner, WrappedAccountKey: string(wak), Workspaces: []WorkspaceGrant{}}
	if err := json.Unmarshal(wpkJSON, &b.WrappedPrivateKeys); err != nil {
		return nil, err
	}
	if err := json.Unmarshal(u.PublicKeys, &b.PublicKeys); err != nil {
		return nil, err
	}
	wss, ms, err := s.store.MembershipsForUser(r.Context(), u.ID)
	if err != nil {
		return nil, err
	}
	for i, ws := range wss {
		meta, err := keys.Unwrap(ws.EncryptedMeta, "workspaces.meta:"+ws.ID)
		if err != nil {
			return nil, err
		}
		wk, err := keys.Unwrap(ms[i].WrappedKey, "members.wrapped_key:"+ws.ID+":"+u.ID)
		if err != nil {
			return nil, err
		}
		b.Workspaces = append(b.Workspaces, WorkspaceGrant{ID: ws.ID, KeyVersion: ms[i].KeyVersion, EncryptedMeta: string(meta), WrappedKey: string(wk), Role: ms[i].Role})
	}
	return b, nil
}

// --- handlers ----------------------------------------------------------------

func (s *Server) config(w http.ResponseWriter, r *http.Request) {
	n, err := s.store.CountUsers(r.Context())
	if err != nil {
		s.internal(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"setup_required": n == 0,
		"signup_open":    s.cfg.SignupOpen || n == 0,
		"version":        s.cfg.Version,
	})
}

type preloginRequest struct {
	Email string `json:"email"`
}

func (s *Server) prelogin(w http.ResponseWriter, r *http.Request) {
	var req preloginRequest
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
		// Unknown accounts get stable fake parameters (no enumeration).
		writeJSON(w, http.StatusOK, map[string]any{"kdf": defaultKDF, "salt": vcrypto.B64().EncodeToString(keys.FakeSalt(email))})
		return
	}
	if err != nil {
		s.internal(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"kdf": json.RawMessage(u.KDF), "salt": u.Salt})
}

type registerRequest struct {
	SetupToken                string             `json:"setup_token,omitempty"`
	UserID                    string             `json:"user_id"`
	Email                     string             `json:"email"`
	KDF                       KDF                `json:"kdf"`
	Salt                      string             `json:"salt"`
	AuthKey                   string             `json:"auth_key"`
	RecoveryAuthKey           string             `json:"recovery_auth_key"`
	WrappedAccountKey         string             `json:"wrapped_account_key"`
	RecoveryWrappedAccountKey string             `json:"recovery_wrapped_account_key"`
	PublicKeys                PublicKeys         `json:"public_keys"`
	WrappedPrivateKeys        WrappedPrivateKeys `json:"wrapped_private_keys"`
	PersonalWorkspace         WorkspaceGrant     `json:"personal_workspace"`
}

func (req *registerRequest) validate() string {
	if !validUUID(req.UserID) || !validUUID(req.PersonalWorkspace.ID) {
		return "ids must be lowercase UUIDs"
	}
	if !req.KDF.valid() {
		return "kdf parameters are too weak or invalid (argon2id, m >= 64 MiB, t >= 2)"
	}
	if salt, err := vcrypto.B64().DecodeString(req.Salt); err != nil || len(salt) < 16 || len(salt) > 64 {
		return "salt must be 16 to 64 bytes"
	}
	if _, ok := b64key(req.AuthKey); !ok {
		return "auth_key must be 32 bytes"
	}
	if _, ok := b64key(req.RecoveryAuthKey); !ok {
		return "recovery_auth_key must be 32 bytes"
	}
	for _, e := range []string{req.WrappedAccountKey, req.RecoveryWrappedAccountKey, req.WrappedPrivateKeys.XWing,
		req.WrappedPrivateKeys.Sign, req.PersonalWorkspace.EncryptedMeta} {
		if !vcrypto.Valid(e, vcrypto.AlgXC20P) {
			return "malformed envelope"
		}
	}
	if !vcrypto.Valid(req.PersonalWorkspace.WrappedKey, vcrypto.AlgXWing) || req.PersonalWorkspace.KeyVersion != 1 {
		return "malformed workspace key grant"
	}
	xpk, err1 := vcrypto.B64().DecodeString(req.PublicKeys.XWing)
	spk, err2 := vcrypto.B64().DecodeString(req.PublicKeys.Sign)
	sig, err3 := vcrypto.B64().DecodeString(req.PublicKeys.Sig)
	if err1 != nil || err2 != nil || err3 != nil || len(xpk) != xwingPublicKeySize || len(spk) != hybridSignPKSize {
		return "malformed public keys"
	}
	msg := append([]byte("xvault/v1/pubkeys|"+req.UserID), append(bytes.Clone(xpk), spk...)...)
	if !vcrypto.VerifyHybrid(spk, msg, sig) {
		return "public key self-signature does not verify"
	}
	return ""
}

func (s *Server) register(w http.ResponseWriter, r *http.Request) {
	var req registerRequest
	if !decode(w, r, &req) {
		return
	}
	keys, err := s.seal.Keys()
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "sealed", "the server is sealed")
		return
	}
	email, ok := normEmail(req.Email)
	if !ok {
		writeErr(w, http.StatusBadRequest, "bad_email", "email address is not valid")
		return
	}
	if msg := req.validate(); msg != "" {
		writeErr(w, http.StatusBadRequest, "bad_request", msg)
		return
	}
	n, err := s.store.CountUsers(r.Context())
	if err != nil {
		s.internal(w, r, err)
		return
	}
	if n == 0 {
		// The first account becomes the owner; it needs the setup token from the server log.
		if !constEq(req.SetupToken, s.cfg.SetupToken) {
			writeErr(w, http.StatusForbidden, "bad_setup_token", "setup token is wrong; it is printed in the server log")
			return
		}
	} else if !s.cfg.SignupOpen {
		writeErr(w, http.StatusForbidden, "signup_closed", "sign-up is closed on this server")
		return
	}

	ak, _ := b64key(req.AuthKey)
	rak, _ := b64key(req.RecoveryAuthKey)
	uid := req.UserID
	wrap := func(v []byte, ctx string) string {
		if err != nil {
			return ""
		}
		var out string
		out, err = keys.Wrap(v, ctx)
		return out
	}
	kdfJSON, _ := json.Marshal(req.KDF)
	pkJSON, _ := json.Marshal(req.PublicKeys)
	wpkJSON, _ := json.Marshal(req.WrappedPrivateKeys)
	u := &store.User{
		ID: uid, EmailIndex: keys.EmailIndex(email), KDF: kdfJSON, Salt: req.Salt,
		RecoveryVerifier: keys.RecoveryVerifier(uid, rak), PublicKeys: pkJSON,
	}
	u.EmailEnc = wrap([]byte(email), "users.email:"+uid)
	u.AuthVerifier = wrap([]byte(makeVerifier(ak)), "users.auth_verifier:"+uid)
	u.WrappedAccountKey = wrap([]byte(req.WrappedAccountKey), "users.wrapped_account_key:"+uid)
	u.RecoveryWrappedAccountKey = wrap([]byte(req.RecoveryWrappedAccountKey), "users.recovery_wrapped_account_key:"+uid)
	u.WrappedPrivateKeys = wrap(wpkJSON, "users.wrapped_private_keys:"+uid)
	wsID := req.PersonalWorkspace.ID
	ws := &store.Workspace{ID: wsID, Kind: "personal", KeyVersion: 1, EncryptedMeta: wrap([]byte(req.PersonalWorkspace.EncryptedMeta), "workspaces.meta:"+wsID)}
	m := &store.Member{WorkspaceID: wsID, Role: "owner", KeyVersion: 1, WrappedKey: wrap([]byte(req.PersonalWorkspace.WrappedKey), "members.wrapped_key:"+wsID+":"+uid)}
	if err != nil {
		s.internal(w, r, err)
		return
	}
	isOwner, err := s.store.CreateUser(r.Context(), u, ws, m, true)
	if errors.Is(err, store.ErrConflict) {
		writeErr(w, http.StatusConflict, "exists", "an account with this email or id already exists")
		return
	}
	if err != nil {
		s.internal(w, r, err)
		return
	}
	u.IsOwner = isOwner
	s.log.Info("account created", "owner", isOwner)
	s.seeDevice(r, u.ID)
	s.respondSession(w, r, keys, u, "full", http.StatusCreated)
}

func (s *Server) respondSession(w http.ResponseWriter, r *http.Request, keys *seal.Keys, u *store.User, kind string, status int) {
	b, err := s.bundle(r, keys, u)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	tok, exp, err := s.newSession(r, keys, u.ID, kind)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	writeJSON(w, status, sessionResponse{Token: tok, ExpiresAt: exp, Account: b})
}

type loginRequest struct {
	Email   string `json:"email"`
	AuthKey string `json:"auth_key"`
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	var req loginRequest
	if !decode(w, r, &req) {
		return
	}
	keys, err := s.seal.Keys()
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "sealed", "the server is sealed")
		return
	}
	email, _ := normEmail(req.Email)
	if !s.limits.allow("login-email|"+email, 10) {
		writeErr(w, http.StatusTooManyRequests, "rate_limited", "too many attempts, wait a minute")
		return
	}
	u, err := s.store.UserByEmailIndex(r.Context(), keys.EmailIndex(email))
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		s.internal(w, r, err)
		return
	}
	if u == nil {
		ak, _ := b64key(req.AuthKey)
		checkVerifier(dummyVerifier, ak)
		writeErr(w, http.StatusUnauthorized, "bad_credentials", "email or master password is wrong")
		return
	}
	if !s.checkAuthKey(keys, u, req.AuthKey) {
		s.log.Warn("failed login", "ip", s.clientIP(r))
		s.failedLogin(r, u.ID)
		writeErr(w, http.StatusUnauthorized, "bad_credentials", "email or master password is wrong")
		return
	}
	s.audit(r, u.ID, evLogin, "")
	s.seeDevice(r, u.ID)
	s.respondSession(w, r, keys, u, "full", http.StatusOK)
}

type recoverRequest struct {
	Email           string `json:"email"`
	RecoveryAuthKey string `json:"recovery_auth_key"`
}

// recover exchanges the recovery key proof for a short recovery session that
// can only set a new master password.
func (s *Server) recover(w http.ResponseWriter, r *http.Request) {
	var req recoverRequest
	if !decode(w, r, &req) {
		return
	}
	keys, err := s.seal.Keys()
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "sealed", "the server is sealed")
		return
	}
	email, _ := normEmail(req.Email)
	rak, ok := b64key(req.RecoveryAuthKey)
	u, err := s.store.UserByEmailIndex(r.Context(), keys.EmailIndex(email))
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		s.internal(w, r, err)
		return
	}
	if !ok || u == nil || !hmac.Equal(keys.RecoveryVerifier(u.ID, rak), u.RecoveryVerifier) {
		s.log.Warn("failed recovery attempt", "ip", s.clientIP(r))
		writeErr(w, http.StatusUnauthorized, "bad_credentials", "email or recovery words are wrong")
		return
	}
	b, err := s.bundle(r, keys, u)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	rwak, err := keys.Unwrap(u.RecoveryWrappedAccountKey, "users.recovery_wrapped_account_key:"+u.ID)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	tok, exp, err := s.newSession(r, keys, u.ID, "recovery")
	if err != nil {
		s.internal(w, r, err)
		return
	}
	s.log.Warn("account recovery session issued", "ip", s.clientIP(r))
	s.audit(r, u.ID, evRecovery, "")
	writeJSON(w, http.StatusOK, map[string]any{
		"token": tok, "expires_at": exp, "account": b, "recovery_wrapped_account_key": string(rwak),
	})
}

type passwordRequest struct {
	CurrentAuthKey    string `json:"current_auth_key,omitempty"`
	KDF               KDF    `json:"kdf"`
	Salt              string `json:"salt"`
	AuthKey           string `json:"auth_key"`
	WrappedAccountKey string `json:"wrapped_account_key"`
}

func (s *Server) changePassword(w http.ResponseWriter, r *http.Request) {
	var req passwordRequest
	if !decode(w, r, &req) {
		return
	}
	sess := sessionFrom(r)
	u, keys, ok := s.loadUser(w, r, sess.UserID)
	if !ok {
		return
	}
	if sess.Kind != "recovery" && !s.checkAuthKey(keys, u, req.CurrentAuthKey) {
		writeErr(w, http.StatusUnauthorized, "bad_password", "current master password is wrong")
		return
	}
	ak, okAK := b64key(req.AuthKey)
	salt, errSalt := vcrypto.B64().DecodeString(req.Salt)
	if !req.KDF.valid() || !okAK || errSalt != nil || len(salt) < 16 || len(salt) > 64 || !vcrypto.Valid(req.WrappedAccountKey, vcrypto.AlgXC20P) {
		writeErr(w, http.StatusBadRequest, "bad_request", "invalid password change request")
		return
	}
	kdfJSON, _ := json.Marshal(req.KDF)
	ver, err := keys.Wrap([]byte(makeVerifier(ak)), "users.auth_verifier:"+u.ID)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	wak, err := keys.Wrap([]byte(req.WrappedAccountKey), "users.wrapped_account_key:"+u.ID)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	if err := s.store.UpdatePassword(r.Context(), u.ID, kdfJSON, req.Salt, ver, wak); err != nil {
		s.internal(w, r, err)
		return
	}
	s.log.Warn("master password changed", "via", sess.Kind)
	s.audit(r, u.ID, evPasswordChanged, map[string]string{"recovery": "using the recovery words", "full": ""}[sess.Kind])
	u.WrappedAccountKey = wak
	s.respondSession(w, r, keys, u, "full", http.StatusOK)
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	if err := s.store.DeleteSession(r.Context(), sessionFrom(r).Hash); err != nil {
		s.internal(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) me(w http.ResponseWriter, r *http.Request) {
	u, keys, ok := s.loadUser(w, r, sessionFrom(r).UserID)
	if !ok {
		return
	}
	b, err := s.bundle(r, keys, u)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, b)
}
