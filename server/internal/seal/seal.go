// SPDX-License-Identifier: AGPL-3.0-only

// Package seal holds the server's own key material and the seal/unseal
// state machine.
//
//	unseal key (never stored, split into Shamir shares)
//	  └─ seals the root key (stored as seal_config.root_key_enc)
//	       └─ seals the keyring of data keys (seal_config.keyring_enc)
//	            └─ derived server keys: envelope, email index, sessions...
//
// Even unsealed, the server cannot read vault items: those are encrypted by
// clients. The seal protects server-side metadata and makes a stolen,
// powered-off disk or backup useless without the shares.
package seal

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/FOZAEL/xVault/server/internal/shamir"
	"github.com/FOZAEL/xVault/server/internal/store"
	"github.com/FOZAEL/xVault/server/internal/vcrypto"
)

const (
	SharePrefix    = "xvs1_"
	PendingTimeout = 10 * time.Minute
	ctxRootKey     = "root-key"
	ctxKeyring     = "keyring"
)

var (
	ErrSealed         = errors.New("server is sealed")
	ErrNotInitialized = errors.New("server is not initialized")
	ErrInitialized    = errors.New("server is already initialized")
	ErrUnsealed       = errors.New("server is already unsealed")
	ErrStaleKey       = errors.New("unseal key id is stale; fetch seal status and retry")
	ErrBadShare       = errors.New("share could not be decrypted or is malformed")
	ErrDuplicateShare = errors.New("this share was already entered")
	ErrWrongShares    = errors.New("the shares entered do not unseal this server; progress was reset")
)

// Backend is the persistence the manager needs.
type Backend interface {
	GetSealConfig(ctx context.Context) (*store.SealConfig, error)
	CreateSealConfig(ctx context.Context, c *store.SealConfig) error
	DeleteAllSessions(ctx context.Context) error
}

type keyringTerm struct {
	Term    int       `json:"term"`
	Key     []byte    `json:"key"`
	Created time.Time `json:"created"`
}

type keyring struct {
	Active int           `json:"active"`
	Terms  []keyringTerm `json:"terms"`
}

// Keys are the derived server keys available while unsealed.
type Keys struct {
	activeTerm int
	envelope   map[int][]byte // term -> envelope key
	emailIndex []byte
	session    []byte
	recovery   []byte
	fakeSalt   []byte
}

func deriveKeys(kr *keyring) *Keys {
	k := &Keys{activeTerm: kr.Active, envelope: map[int][]byte{}}
	for _, t := range kr.Terms {
		k.envelope[t.Term] = vcrypto.Subkey(t.Key, "xvault/v1/server-envelope")
		if t.Term == 1 {
			// Blind-index style keys stay on term 1 so lookups survive rotation.
			k.emailIndex = vcrypto.Subkey(t.Key, "xvault/v1/email-index")
			k.session = vcrypto.Subkey(t.Key, "xvault/v1/session")
			k.recovery = vcrypto.Subkey(t.Key, "xvault/v1/recovery-verifier")
			k.fakeSalt = vcrypto.Subkey(t.Key, "xvault/v1/fake-salt")
		}
	}
	return k
}

func (k *Keys) wipe() {
	for _, v := range k.envelope {
		vcrypto.Wipe(v)
	}
	vcrypto.Wipe(k.emailIndex, k.session, k.recovery, k.fakeSalt)
}

func mac(key []byte, parts ...string) []byte {
	m := hmac.New(sha256.New, key)
	for _, p := range parts {
		m.Write([]byte(p))
		m.Write([]byte{0})
	}
	return m.Sum(nil)
}

// EmailIndex is the HMAC blind index used to look up accounts.
func (k *Keys) EmailIndex(email string) []byte { return mac(k.emailIndex, "email", email) }

// SessionHash maps a bearer token to its stored hash.
func (k *Keys) SessionHash(token string) []byte { return mac(k.session, "session", token) }

// RecoveryVerifier maps a 256-bit recovery auth key to its stored verifier.
func (k *Keys) RecoveryVerifier(userID string, authKey []byte) []byte {
	return mac(k.recovery, "recovery", userID, string(authKey))
}

// FakeSalt returns a stable salt for unknown emails so accounts cannot be enumerated.
func (k *Keys) FakeSalt(email string) []byte { return mac(k.fakeSalt, "fake-salt", email) }

// Wrap seals a value at rest with the active envelope key, bound to context.
func (k *Keys) Wrap(plaintext []byte, context string) (string, error) {
	return vcrypto.Seal(k.envelope[k.activeTerm], plaintext, fmt.Sprintf("t%d", k.activeTerm), "srv:"+context, nil)
}

// Unwrap opens a value sealed by Wrap under any known term.
func (k *Keys) Unwrap(env, context string) ([]byte, error) {
	e, err := vcrypto.Parse(env)
	if err != nil {
		return nil, err
	}
	var term int
	if _, err := fmt.Sscanf(e.Kid, "t%d", &term); err != nil {
		return nil, vcrypto.ErrFormat
	}
	key, ok := k.envelope[term]
	if !ok {
		return nil, fmt.Errorf("unknown keyring term %d", term)
	}
	return vcrypto.Open(key, env, "srv:"+context, e.Kid)
}

// Status is the public seal status.
type Status struct {
	Initialized bool          `json:"initialized"`
	Sealed      bool          `json:"sealed"`
	Shares      int           `json:"shares,omitempty"`
	Threshold   int           `json:"threshold,omitempty"`
	Progress    int           `json:"progress"`
	UnsealKey   *TransportKey `json:"unseal_key,omitempty"`
}

// TransportKey is the one-time X-Wing key clients encrypt shares to.
type TransportKey struct {
	ID        string `json:"id"`
	PublicKey string `json:"public_key"`
}

type transport struct {
	id     string
	sk, pk []byte
}

type Manager struct {
	backend Backend
	now     func() time.Time

	mu           sync.RWMutex
	initialized  bool
	sealed       bool
	shares       int
	threshold    int
	rootKeyEnc   string
	keyringEnc   string
	pending      [][]byte
	pendingSince time.Time
	tk           *transport
	keys         *Keys
}

func NewManager(b Backend) *Manager {
	return &Manager{backend: b, now: time.Now, sealed: true}
}

// Load reads the seal configuration. The server always starts sealed.
func (m *Manager) Load(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, err := m.backend.GetSealConfig(ctx)
	if errors.Is(err, store.ErrNotFound) {
		m.initialized = false
		return m.rotateTransportLocked()
	}
	if err != nil {
		return err
	}
	m.initialized = true
	m.shares, m.threshold = c.Shares, c.Threshold
	m.rootKeyEnc, m.keyringEnc = c.RootKeyEnc, c.KeyringEnc
	return m.rotateTransportLocked()
}

func (m *Manager) rotateTransportLocked() error {
	if m.tk != nil {
		vcrypto.Wipe(m.tk.sk)
	}
	sk, pk, err := vcrypto.XWingKeygen(nil)
	if err != nil {
		return err
	}
	m.tk = &transport{id: vcrypto.B64().EncodeToString(vcrypto.RandomBytes(12)), sk: sk, pk: pk}
	return nil
}

func (m *Manager) expirePendingLocked() {
	if len(m.pending) > 0 && m.now().Sub(m.pendingSince) > PendingTimeout {
		m.resetPendingLocked()
	}
}

func (m *Manager) resetPendingLocked() {
	for _, s := range m.pending {
		vcrypto.Wipe(s)
	}
	m.pending = nil
}

func (m *Manager) Status() Status {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.expirePendingLocked()
	st := Status{Initialized: m.initialized, Sealed: m.sealed, Shares: m.shares, Threshold: m.threshold, Progress: len(m.pending)}
	if m.sealed && m.initialized && m.tk != nil {
		st.UnsealKey = &TransportKey{ID: m.tk.id, PublicKey: vcrypto.B64().EncodeToString(m.tk.pk)}
	}
	return st
}

// Keys returns the derived server keys, or ErrSealed.
func (m *Manager) Keys() (*Keys, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.sealed || m.keys == nil {
		return nil, ErrSealed
	}
	return m.keys, nil
}

func (m *Manager) Sealed() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.sealed
}

// Init creates the unseal key, root key and keyring and returns the shares.
// The server stays sealed: the operator proves they saved the shares by
// unsealing with them.
func (m *Manager) Init(ctx context.Context, shares, threshold int) ([]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.initialized {
		return nil, ErrInitialized
	}
	if threshold < 2 || shares < threshold || shares > 16 {
		return nil, fmt.Errorf("need 2 <= threshold <= shares <= 16")
	}
	unsealKey := vcrypto.RandomBytes(32)
	rootKey := vcrypto.RandomBytes(32)
	defer vcrypto.Wipe(unsealKey, rootKey)
	kr := keyring{Active: 1, Terms: []keyringTerm{{Term: 1, Key: vcrypto.RandomBytes(32), Created: m.now().UTC()}}}
	krJSON, err := json.Marshal(kr)
	if err != nil {
		return nil, err
	}
	defer vcrypto.Wipe(krJSON, kr.Terms[0].Key)
	rootEnc, err := vcrypto.Seal(unsealKey, rootKey, "unseal", ctxRootKey, nil)
	if err != nil {
		return nil, err
	}
	krEnc, err := vcrypto.Seal(rootKey, krJSON, "root", ctxKeyring, nil)
	if err != nil {
		return nil, err
	}
	parts, err := shamir.Split(unsealKey, shares, threshold)
	if err != nil {
		return nil, err
	}
	cfg := &store.SealConfig{Shares: shares, Threshold: threshold, RootKeyEnc: rootEnc, KeyringEnc: krEnc}
	if err := m.backend.CreateSealConfig(ctx, cfg); err != nil {
		if errors.Is(err, store.ErrConflict) {
			return nil, ErrInitialized
		}
		return nil, err
	}
	m.initialized = true
	m.shares, m.threshold = shares, threshold
	m.rootKeyEnc, m.keyringEnc = rootEnc, krEnc
	out := make([]string, len(parts))
	for i, p := range parts {
		out[i] = SharePrefix + vcrypto.B64().EncodeToString(p)
		vcrypto.Wipe(p)
	}
	return out, m.rotateTransportLocked()
}

// ParseShare decodes the printable share format.
func ParseShare(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if !strings.HasPrefix(s, SharePrefix) {
		return nil, ErrBadShare
	}
	b, err := vcrypto.B64().DecodeString(s[len(SharePrefix):])
	if err != nil || len(b) != 33 {
		return nil, ErrBadShare
	}
	return b, nil
}

// SubmitShare accepts one share, encrypted to the current transport key.
func (m *Manager) SubmitShare(ctx context.Context, keyID, envelope string) (Status, error) {
	if err := m.submit(keyID, envelope); err != nil {
		return m.Status(), err
	}
	return m.Status(), nil
}

func (m *Manager) submit(keyID, envelope string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.initialized {
		return ErrNotInitialized
	}
	if !m.sealed {
		return ErrUnsealed
	}
	m.expirePendingLocked()
	if m.tk == nil || !hmac.Equal([]byte(keyID), []byte(m.tk.id)) {
		return ErrStaleKey
	}
	share, err := vcrypto.OpenWith(m.tk.sk, envelope, "unseal:"+m.tk.id, "unseal")
	// One transport key per share: a captured request cannot be replayed.
	if rerr := m.rotateTransportLocked(); rerr != nil {
		return rerr
	}
	if err != nil || len(share) != 33 {
		return ErrBadShare
	}
	for _, p := range m.pending {
		if p[32] == share[32] {
			vcrypto.Wipe(share)
			return ErrDuplicateShare
		}
	}
	if len(m.pending) == 0 {
		m.pendingSince = m.now()
	}
	m.pending = append(m.pending, share)
	if len(m.pending) < m.threshold {
		return nil
	}
	unsealKey, err := shamir.Combine(m.pending)
	m.resetPendingLocked()
	if err != nil {
		return ErrWrongShares
	}
	defer vcrypto.Wipe(unsealKey)
	rootKey, err := vcrypto.Open(unsealKey, m.rootKeyEnc, ctxRootKey, "unseal")
	if err != nil {
		return ErrWrongShares
	}
	defer vcrypto.Wipe(rootKey)
	krJSON, err := vcrypto.Open(rootKey, m.keyringEnc, ctxKeyring, "root")
	if err != nil {
		return fmt.Errorf("keyring could not be opened: %w", err)
	}
	defer vcrypto.Wipe(krJSON)
	var kr keyring
	if err := json.Unmarshal(krJSON, &kr); err != nil {
		return fmt.Errorf("keyring is corrupt: %w", err)
	}
	m.keys = deriveKeys(&kr)
	for _, t := range kr.Terms {
		vcrypto.Wipe(t.Key)
	}
	m.sealed = false
	return nil
}

// ResetProgress drops shares entered so far.
func (m *Manager) ResetProgress() Status {
	m.mu.Lock()
	m.resetPendingLocked()
	m.mu.Unlock()
	return m.Status()
}

// Seal wipes keys from memory and ends every session.
func (m *Manager) Seal(ctx context.Context) error {
	m.mu.Lock()
	if m.keys != nil {
		m.keys.wipe()
		m.keys = nil
	}
	m.sealed = true
	m.resetPendingLocked()
	err := m.rotateTransportLocked()
	m.mu.Unlock()
	if err != nil {
		return err
	}
	return m.backend.DeleteAllSessions(ctx)
}
