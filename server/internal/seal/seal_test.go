// SPDX-License-Identifier: AGPL-3.0-only
package seal

import (
	"context"
	"testing"
	"time"

	"github.com/FOZAEL/xVault/server/internal/store"
	"github.com/FOZAEL/xVault/server/internal/vcrypto"
)

type memBackend struct {
	cfg      *store.SealConfig
	sessions int
}

func (b *memBackend) GetSealConfig(context.Context) (*store.SealConfig, error) {
	if b.cfg == nil {
		return nil, store.ErrNotFound
	}
	c := *b.cfg
	return &c, nil
}
func (b *memBackend) CreateSealConfig(_ context.Context, c *store.SealConfig) error {
	if b.cfg != nil {
		return store.ErrConflict
	}
	cc := *c
	b.cfg = &cc
	return nil
}
func (b *memBackend) DeleteAllSessions(context.Context) error { b.sessions = 0; return nil }

func submit(t *testing.T, m *Manager, share string) (Status, error) {
	t.Helper()
	st := m.Status()
	pk, _ := vcrypto.B64().DecodeString(st.UnsealKey.PublicKey)
	raw, err := ParseShare(share)
	if err != nil {
		t.Fatal(err)
	}
	env, err := vcrypto.SealTo(pk, raw, "unseal", "unseal:"+st.UnsealKey.ID, nil)
	if err != nil {
		t.Fatal(err)
	}
	return m.SubmitShare(context.Background(), st.UnsealKey.ID, env)
}

func TestLifecycle(t *testing.T) {
	ctx := context.Background()
	b := &memBackend{}
	m := NewManager(b)
	if err := m.Load(ctx); err != nil {
		t.Fatal(err)
	}
	if st := m.Status(); st.Initialized || !st.Sealed {
		t.Fatal("fresh server must be uninitialized and sealed")
	}
	shares, err := m.Init(ctx, 3, 2)
	if err != nil || len(shares) != 3 {
		t.Fatal(err)
	}
	if _, err := m.Init(ctx, 3, 2); err != ErrInitialized {
		t.Fatal("double init allowed")
	}
	if _, err := m.Keys(); err != ErrSealed {
		t.Fatal("keys available while sealed")
	}

	// Duplicate share is refused.
	if _, err := submit(t, m, shares[0]); err != nil {
		t.Fatal(err)
	}
	if _, err := submit(t, m, shares[0]); err != ErrDuplicateShare {
		t.Fatalf("duplicate: %v", err)
	}
	st, err := submit(t, m, shares[2])
	if err != nil || st.Sealed {
		t.Fatalf("unseal failed: %v %+v", err, st)
	}
	k1, err := m.Keys()
	if err != nil {
		t.Fatal(err)
	}
	env, _ := k1.Wrap([]byte("hello"), "test")
	idx1 := k1.EmailIndex("a@b.c")

	// Restart: a new manager on the same backend comes up sealed.
	m2 := NewManager(b)
	m2.Load(ctx)
	if !m2.Sealed() {
		t.Fatal("restart must be sealed")
	}
	submit(t, m2, shares[1])
	if _, err := submit(t, m2, shares[0]); err != nil {
		t.Fatal(err)
	}
	k2, _ := m2.Keys()
	if pt, err := k2.Unwrap(env, "test"); err != nil || string(pt) != "hello" {
		t.Fatal("data from before restart unreadable")
	}
	if _, err := k2.Unwrap(env, "other"); err == nil {
		t.Fatal("context not bound")
	}
	if string(k2.EmailIndex("a@b.c")) != string(idx1) {
		t.Fatal("blind index unstable")
	}

	// Seal wipes keys.
	m2.Seal(ctx)
	if _, err := m2.Keys(); err != ErrSealed {
		t.Fatal("still unsealed")
	}
}

func TestWrongSharesAndStaleKey(t *testing.T) {
	ctx := context.Background()
	b1, b2 := &memBackend{}, &memBackend{}
	m1, m2 := NewManager(b1), NewManager(b2)
	m1.Load(ctx)
	m2.Load(ctx)
	s1, _ := m1.Init(ctx, 3, 2)
	s2, _ := m2.Init(ctx, 3, 2)
	submit(t, m1, s1[0])
	if _, err := submit(t, m1, s2[1]); err != ErrWrongShares {
		t.Fatalf("mixed shares: %v", err)
	}
	if m1.Status().Progress != 0 {
		t.Fatal("progress not reset")
	}
	// A share wrapped to an old transport key is refused.
	st := m1.Status()
	pk, _ := vcrypto.B64().DecodeString(st.UnsealKey.PublicKey)
	raw, _ := ParseShare(s1[0])
	env, _ := vcrypto.SealTo(pk, raw, "unseal", "unseal:"+st.UnsealKey.ID, nil)
	m1.SubmitShare(ctx, st.UnsealKey.ID, env)
	if _, err := m1.SubmitShare(ctx, st.UnsealKey.ID, env); err != ErrStaleKey {
		t.Fatalf("replay: %v", err)
	}
}

func TestPendingTimeout(t *testing.T) {
	ctx := context.Background()
	m := NewManager(&memBackend{})
	m.Load(ctx)
	s, _ := m.Init(ctx, 3, 2)
	now := time.Now()
	m.now = func() time.Time { return now }
	submit(t, m, s[0])
	now = now.Add(PendingTimeout + time.Second)
	if m.Status().Progress != 0 {
		t.Fatal("partial shares should expire")
	}
}
