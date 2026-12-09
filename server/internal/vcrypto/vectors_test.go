// SPDX-License-Identifier: AGPL-3.0-only
package vcrypto

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"golang.org/x/crypto/argon2"
)

type vectors struct {
	Argon2id struct {
		Password  string
		Salt      string
		M, T, P   uint32
		MasterKey string `json:"master_key"`
		AuthKey   string `json:"auth_key"`
		WrapKey   string `json:"wrap_key"`
	}
	Recovery struct {
		RecoveryKey string `json:"recovery_key"`
		AuthKey     string `json:"auth_key"`
		WrapKey     string `json:"wrap_key"`
	}
	XC20P struct {
		Key, Kid, Context, Plaintext, Envelope string
	} `json:"xc20p"`
	XWing struct {
		Seed                              string
		PublicKey                         string `json:"public_key"`
		Kid, Context, Plaintext, Envelope string
	} `json:"xwing"`
	HybridSign struct {
		Seed      string
		PublicKey string `json:"public_key"`
		Message   string
		Signature string
	} `json:"hybrid_sign"`
}

func h(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func load(t *testing.T) vectors {
	raw, err := os.ReadFile("../../../testvectors/v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var v vectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func TestVectorsKDF(t *testing.T) {
	v := load(t)
	a := v.Argon2id
	mk := argon2.IDKey([]byte(a.Password), h(t, a.Salt), a.T, a.M, uint8(a.P), 32)
	if hex.EncodeToString(mk) != a.MasterKey {
		t.Fatalf("argon2id mismatch")
	}
	if hex.EncodeToString(Subkey(mk, "xvault/v1/auth")) != a.AuthKey {
		t.Fatal("auth key mismatch")
	}
	if hex.EncodeToString(Subkey(mk, "xvault/v1/wrap")) != a.WrapKey {
		t.Fatal("wrap key mismatch")
	}
	rk := h(t, v.Recovery.RecoveryKey)
	if hex.EncodeToString(Subkey(rk, "xvault/v1/recovery-auth")) != v.Recovery.AuthKey ||
		hex.EncodeToString(Subkey(rk, "xvault/v1/recovery-wrap")) != v.Recovery.WrapKey {
		t.Fatal("recovery subkeys mismatch")
	}
}

func TestVectorsXC20P(t *testing.T) {
	v := load(t).XC20P
	pt, err := Open(h(t, v.Key), v.Envelope, v.Context, v.Kid)
	if err != nil || hex.EncodeToString(pt) != v.Plaintext {
		t.Fatalf("open: %v", err)
	}
	e, _ := Parse(v.Envelope)
	again, err := Seal(h(t, v.Key), pt, v.Kid, v.Context, e.P4)
	if err != nil || again != v.Envelope {
		t.Fatalf("seal not byte-identical: %v", err)
	}
	if _, err := Open(h(t, v.Key), v.Envelope, "other", ""); err == nil {
		t.Fatal("wrong context accepted")
	}
}

func TestVectorsXWing(t *testing.T) {
	v := load(t).XWing
	sk, pk, err := XWingKeygen(h(t, v.Seed))
	if err != nil {
		t.Fatal(err)
	}
	if B64().EncodeToString(pk) != v.PublicKey {
		t.Fatal("x-wing public key differs from TypeScript")
	}
	pt, err := OpenWith(sk, v.Envelope, v.Context, v.Kid)
	if err != nil || hex.EncodeToString(pt) != v.Plaintext {
		t.Fatalf("x-wing open: %v", err)
	}
	// Go -> Go round trip, and a wrong key must fail.
	env, err := SealTo(pk, []byte("hi"), "k", "c", nil)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := OpenWith(sk, env, "c", "k"); err != nil || !bytes.Equal(got, []byte("hi")) {
		t.Fatal("round trip failed")
	}
	sk2, _, _ := XWingKeygen(nil)
	if _, err := OpenWith(sk2, env, "c", "k"); err == nil {
		t.Fatal("wrong key accepted")
	}
}

func TestVectorsHybridSign(t *testing.T) {
	v := load(t).HybridSign
	seed := h(t, v.Seed)
	pkWant, _ := B64().DecodeString(v.PublicKey)
	sig, _ := B64().DecodeString(v.Signature)
	msg := h(t, v.Message)

	pq, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed[:32])
	if err != nil {
		t.Fatal(err)
	}
	edPub := ed25519.NewKeyFromSeed(seed[32:]).Public().(ed25519.PublicKey)
	pk := append(pq.PublicKey().Bytes(), edPub...)
	if !bytes.Equal(pk, pkWant) {
		t.Fatal("hybrid public key differs from TypeScript")
	}
	if !VerifyHybrid(pk, msg, sig) {
		t.Fatal("hybrid signature did not verify")
	}
	sig[0] ^= 1
	if VerifyHybrid(pk, msg, sig) {
		t.Fatal("tampered signature verified")
	}
}
