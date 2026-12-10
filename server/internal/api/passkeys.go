// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"errors"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/FOZAEL/xVault/server/internal/store"
	"github.com/FOZAEL/xVault/server/internal/vcrypto"
	"github.com/FOZAEL/xVault/server/internal/webauthn"
)

// Passkey unlock (WebAuthn + PRF). The server checks who is signing in; the
// passkey's PRF secret, which never reaches the server, opens the vault.

const challengeTTL = 5 * time.Minute

var extensionIDRE = regexp.MustCompile(`^[a-p]{32}$`)

type pendingChallenge struct {
	challenge []byte
	userID    string // registration: the signed-in user
	kind      string // "register" | "login"
	rpID      string
	origin    string
	expires   time.Time
}

var challenges = struct {
	sync.Mutex
	m map[string]*pendingChallenge
}{m: map[string]*pendingChallenge{}}

func putChallenge(c *pendingChallenge) string {
	id := vcrypto.B64().EncodeToString(vcrypto.RandomBytes(16))
	challenges.Lock()
	defer challenges.Unlock()
	now := time.Now()
	for k, v := range challenges.m {
		if now.After(v.expires) {
			delete(challenges.m, k)
		}
	}
	if len(challenges.m) > 10000 {
		challenges.m = map[string]*pendingChallenge{}
	}
	c.expires = now.Add(challengeTTL)
	challenges.m[id] = c
	return id
}

// takeChallenge returns a challenge once; a second use fails.
func takeChallenge(id, kind string) *pendingChallenge {
	challenges.Lock()
	defer challenges.Unlock()
	c := challenges.m[id]
	delete(challenges.m, id)
	if c == nil || c.kind != kind || time.Now().After(c.expires) {
		return nil
	}
	return c
}

// relyingParty works out the passkey scope: XVAULT_DOMAIN when set, otherwise
// the host the browser says it is on. Browsers only let a page use passkeys
// for its own domain, so another site's origin never matches a stored passkey.
func (s *Server) relyingParty(r *http.Request) (rpID, origin string, ok bool) {
	o := r.Header.Get("Origin")
	// The browser extension: Chrome lets an extension use the passkeys of a
	// site it has host access to (the server's domain), so it asserts the same
	// rpId as the web vault, from its own chrome-extension:// origin.
	if id, ok := strings.CutPrefix(o, "chrome-extension://"); ok {
		if !extensionIDRE.MatchString(id) {
			return "", "", false
		}
		host := s.cfg.PublicName
		if host == "" {
			if h, _, err := net.SplitHostPort(r.Host); err == nil {
				host = h
			} else {
				host = r.Host
			}
		}
		if host == "" {
			return "", "", false
		}
		return host, o, true
	}
	u, err := url.Parse(o)
	if o == "" || err != nil || u.Hostname() == "" {
		return "", "", false
	}
	host := u.Hostname()
	if s.cfg.PublicName != "" && host != s.cfg.PublicName {
		return "", "", false
	}
	if u.Scheme != "https" && !(u.Scheme == "http" && (host == "localhost" || strings.HasSuffix(host, ".localhost"))) {
		return "", "", false
	}
	return host, u.Scheme + "://" + u.Host, true
}

type passkeyOut struct {
	ID         string     `json:"id"`
	Name       string     `json:"name"`
	CreatedAt  time.Time  `json:"created_at"`
	LastUsedAt *time.Time `json:"last_used_at"`
}

func (s *Server) listPasskeys(w http.ResponseWriter, r *http.Request) {
	ps, err := s.store.PasskeysForUser(r.Context(), sessionFrom(r).UserID)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	out := make([]passkeyOut, 0, len(ps))
	for _, p := range ps {
		out = append(out, passkeyOut{ID: vcrypto.B64().EncodeToString(p.ID), Name: p.Name, CreatedAt: p.CreatedAt, LastUsedAt: p.LastUsedAt})
	}
	writeJSON(w, http.StatusOK, map[string]any{"passkeys": out})
}

func (s *Server) passkeyRegisterBegin(w http.ResponseWriter, r *http.Request) {
	rpID, origin, ok := s.relyingParty(r)
	if !ok {
		writeErr(w, http.StatusBadRequest, "bad_origin", "passkeys need the vault on HTTPS at its own domain")
		return
	}
	u, keys, ok := s.loadUser(w, r, sessionFrom(r).UserID)
	if !ok {
		return
	}
	email, err := keys.Unwrap(u.EmailEnc, "users.email:"+u.ID)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	existing, err := s.store.PasskeysForUser(r.Context(), u.ID)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	exclude := []map[string]any{}
	for _, p := range existing {
		exclude = append(exclude, map[string]any{"type": "public-key", "id": vcrypto.B64().EncodeToString(p.ID)})
	}
	ch := vcrypto.RandomBytes(32)
	id := putChallenge(&pendingChallenge{challenge: ch, userID: u.ID, kind: "register", rpID: rpID, origin: origin})
	writeJSON(w, http.StatusOK, map[string]any{
		"challenge_id": id,
		"options": map[string]any{
			"challenge":          vcrypto.B64().EncodeToString(ch),
			"rp":                 map[string]any{"id": rpID, "name": "xVault"},
			"user":               map[string]any{"id": vcrypto.B64().EncodeToString([]byte(u.ID)), "name": string(email), "displayName": string(email)},
			"pubKeyCredParams":   []map[string]any{{"type": "public-key", "alg": -8}, {"type": "public-key", "alg": -7}, {"type": "public-key", "alg": -257}},
			"timeout":            int(challengeTTL / time.Millisecond),
			"attestation":        "none",
			"excludeCredentials": exclude,
			"authenticatorSelection": map[string]any{
				"residentKey": "required", "requireResidentKey": true, "userVerification": "required",
			},
		},
	})
}

type passkeyRegisterFinish struct {
	ChallengeID       string `json:"challenge_id"`
	Name              string `json:"name"`
	ClientDataJSON    string `json:"client_data_json"`
	AttestationObject string `json:"attestation_object"`
	WrappedAccountKey string `json:"wrapped_account_key"`
	AuthKey           string `json:"auth_key"`
}

func (s *Server) passkeyRegisterFinish(w http.ResponseWriter, r *http.Request) {
	var req passkeyRegisterFinish
	if !decode(w, r, &req) {
		return
	}
	sess := sessionFrom(r)
	u, keys, ok := s.loadUser(w, r, sess.UserID)
	if !ok {
		return
	}
	// Adding a way into the vault needs the master password again.
	if !s.checkAuthKey(keys, u, req.AuthKey) {
		writeErr(w, http.StatusUnauthorized, "bad_password", "master password is wrong")
		return
	}
	c := takeChallenge(req.ChallengeID, "register")
	if c == nil || c.userID != u.ID {
		writeErr(w, http.StatusBadRequest, "challenge", "the passkey request expired; try again")
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" || len(name) > 60 || !vcrypto.Valid(req.WrappedAccountKey, vcrypto.AlgXC20P) {
		writeErr(w, http.StatusBadRequest, "bad_request", "invalid passkey request")
		return
	}
	cdj, err1 := webauthn.B64(req.ClientDataJSON)
	att, err2 := webauthn.B64(req.AttestationObject)
	if err1 != nil || err2 != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", "invalid passkey response")
		return
	}
	cred, err := webauthn.VerifyRegistration(cdj, att, webauthn.Expect{RPID: c.rpID, Origins: []string{c.origin}, Challenge: c.challenge})
	if err != nil {
		writeErr(w, http.StatusBadRequest, "passkey_rejected", err.Error())
		return
	}
	credB64 := vcrypto.B64().EncodeToString(cred.ID)
	wak, err := keys.Wrap([]byte(req.WrappedAccountKey), "passkeys.wrapped_account_key:"+credB64)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	err = s.store.CreatePasskey(r.Context(), &store.Passkey{ID: cred.ID, UserID: u.ID, Name: name, PublicKey: cred.PublicKey, SignCount: cred.SignCount, WrappedAccountKey: wak})
	if errors.Is(err, store.ErrConflict) {
		writeErr(w, http.StatusConflict, "exists", "this passkey is already added")
		return
	}
	if err != nil {
		s.internal(w, r, err)
		return
	}
	s.audit(r, u.ID, evPasskeyAdded, name)
	writeJSON(w, http.StatusCreated, map[string]any{"id": credB64})
}

func (s *Server) deletePasskey(w http.ResponseWriter, r *http.Request) {
	id, err := webauthn.B64(r.PathValue("id"))
	if err != nil {
		writeErr(w, http.StatusNotFound, "not_found", "passkey not found")
		return
	}
	uid := sessionFrom(r).UserID
	err = s.store.DeletePasskey(r.Context(), uid, id)
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "not_found", "passkey not found")
		return
	}
	if err != nil {
		s.internal(w, r, err)
		return
	}
	s.audit(r, uid, evPasskeyRemoved, "")
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) passkeyLoginBegin(w http.ResponseWriter, r *http.Request) {
	rpID, origin, ok := s.relyingParty(r)
	if !ok {
		writeErr(w, http.StatusBadRequest, "bad_origin", "passkeys need the vault on HTTPS at its own domain")
		return
	}
	ch := vcrypto.RandomBytes(32)
	id := putChallenge(&pendingChallenge{challenge: ch, kind: "login", rpID: rpID, origin: origin})
	writeJSON(w, http.StatusOK, map[string]any{
		"challenge_id": id,
		"options": map[string]any{
			"challenge":        vcrypto.B64().EncodeToString(ch),
			"rpId":             rpID,
			"timeout":          int(challengeTTL / time.Millisecond),
			"userVerification": "required",
		},
	})
}

type passkeyLoginFinish struct {
	ChallengeID       string `json:"challenge_id"`
	CredentialID      string `json:"credential_id"`
	ClientDataJSON    string `json:"client_data_json"`
	AuthenticatorData string `json:"authenticator_data"`
	Signature         string `json:"signature"`
	UserHandle        string `json:"user_handle"`
}

func (s *Server) passkeyLoginFinish(w http.ResponseWriter, r *http.Request) {
	var req passkeyLoginFinish
	if !decode(w, r, &req) {
		return
	}
	keys, err := s.seal.Keys()
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "sealed", "the server is sealed")
		return
	}
	c := takeChallenge(req.ChallengeID, "login")
	if c == nil {
		writeErr(w, http.StatusBadRequest, "challenge", "the passkey request expired; try again")
		return
	}
	credID, e1 := webauthn.B64(req.CredentialID)
	cdj, e2 := webauthn.B64(req.ClientDataJSON)
	ad, e3 := webauthn.B64(req.AuthenticatorData)
	sig, e4 := webauthn.B64(req.Signature)
	uh, e5 := webauthn.B64(req.UserHandle)
	if e1 != nil || e2 != nil || e3 != nil || e4 != nil || e5 != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", "invalid passkey response")
		return
	}
	reject := func() {
		s.log.Warn("passkey sign-in rejected", "ip", s.clientIP(r))
		writeErr(w, http.StatusUnauthorized, "bad_passkey", "this passkey is not registered for xVault on this server")
	}
	pk, err := s.store.PasskeyByID(r.Context(), credID)
	if errors.Is(err, store.ErrNotFound) {
		reject()
		return
	}
	if err != nil {
		s.internal(w, r, err)
		return
	}
	if string(uh) != pk.UserID {
		reject()
		return
	}
	count, err := webauthn.VerifyAssertion(cdj, ad, sig, &webauthn.Credential{ID: pk.ID, PublicKey: pk.PublicKey, SignCount: pk.SignCount},
		webauthn.Expect{RPID: c.rpID, Origins: []string{c.origin}, Challenge: c.challenge})
	if err != nil {
		s.log.Warn("passkey assertion failed", "err", err.Error(), "ip", s.clientIP(r))
		s.audit(r, pk.UserID, evLoginFailed, "passkey: "+err.Error())
		writeErr(w, http.StatusUnauthorized, "bad_passkey", err.Error())
		return
	}
	if err := s.store.UsePasskey(r.Context(), pk.ID, pk.SignCount, count); err != nil {
		writeErr(w, http.StatusConflict, "retry", "this passkey was just used; try again")
		return
	}
	u, err := s.store.UserByID(r.Context(), pk.UserID)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	wak, err := keys.Unwrap(pk.WrappedAccountKey, "passkeys.wrapped_account_key:"+vcrypto.B64().EncodeToString(pk.ID))
	if err != nil {
		s.internal(w, r, err)
		return
	}
	b, err := s.bundle(r, keys, u)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	tok, exp, err := s.newSession(r, keys, u.ID, "full")
	if err != nil {
		s.internal(w, r, err)
		return
	}
	s.audit(r, u.ID, evPasskeyLogin, pk.Name)
	s.seeDevice(r, u.ID)
	writeJSON(w, http.StatusOK, map[string]any{"token": tok, "expires_at": exp, "account": b, "passkey_wrapped_account_key": string(wak)})
}
