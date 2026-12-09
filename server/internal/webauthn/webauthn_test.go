// SPDX-License-Identifier: AGPL-3.0-only
package webauthn

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"sort"
	"testing"
)

// --- a tiny CBOR encoder for building test authenticator output -----------------

func head(major byte, n uint64) []byte {
	switch {
	case n < 24:
		return []byte{major<<5 | byte(n)}
	case n < 256:
		return []byte{major<<5 | 24, byte(n)}
	default:
		b := []byte{major<<5 | 25, 0, 0}
		binary.BigEndian.PutUint16(b[1:], uint16(n))
		return b
	}
}

func enc(v any) []byte {
	switch x := v.(type) {
	case int:
		if x >= 0 {
			return head(0, uint64(x))
		}
		return head(1, uint64(-1-x))
	case []byte:
		return append(head(2, uint64(len(x))), x...)
	case string:
		return append(head(3, uint64(len(x))), x...)
	case map[any]any:
		keys := make([]any, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool { return string(enc(keys[i])) < string(enc(keys[j])) })
		out := head(5, uint64(len(x)))
		for _, k := range keys {
			out = append(out, enc(k)...)
			out = append(out, enc(x[k])...)
		}
		return out
	}
	panic("enc")
}

type fakeKey struct {
	cose []byte
	sign func([]byte) []byte
}

func es256() fakeKey {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	x, y := make([]byte, 32), make([]byte, 32)
	k.X.FillBytes(x)
	k.Y.FillBytes(y)
	cose := enc(map[any]any{1: 2, 3: -7, -1: 1, -2: x, -3: y})
	return fakeKey{cose, func(m []byte) []byte {
		h := sha256.Sum256(m)
		s, _ := ecdsa.SignASN1(rand.Reader, k, h[:])
		return s
	}}
}

func eddsa() fakeKey {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	return fakeKey{enc(map[any]any{1: 1, 3: -8, -1: 6, -2: []byte(pub)}), func(m []byte) []byte { return ed25519.Sign(priv, m) }}
}

func mkAuthData(rp string, flags byte, count uint32, credID, cose []byte) []byte {
	h := sha256.Sum256([]byte(rp))
	b := append(h[:], flags)
	b = binary.BigEndian.AppendUint32(b, count)
	if credID != nil {
		b = append(b, make([]byte, 16)...) // aaguid
		b = binary.BigEndian.AppendUint16(b, uint16(len(credID)))
		b = append(b, credID...)
		b = append(b, cose...)
	}
	return b
}

func cdata(typ string, ch []byte, origin string) []byte {
	j, _ := json.Marshal(map[string]any{"type": typ, "challenge": b64.EncodeToString(ch), "origin": origin})
	return j
}

func TestRegisterAndAssert(t *testing.T) {
	for name, k := range map[string]fakeKey{"es256": es256(), "eddsa": eddsa()} {
		t.Run(name, func(t *testing.T) {
			rp, origin := "vault.example.com", "https://vault.example.com"
			ch := []byte("register-challenge-0123456789abc")
			credID := []byte("credential-id-1")
			att := enc(map[any]any{"fmt": "none", "attStmt": map[any]any{}, "authData": mkAuthData(rp, flagUP|flagUV|flagAT, 0, credID, k.cose)})
			e := Expect{RPID: rp, Origins: []string{origin}, Challenge: ch}
			cred, err := VerifyRegistration(cdata("webauthn.create", ch, origin), att, e)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(cred.ID, credID) {
				t.Fatal("credential id")
			}

			// Wrong origin, wrong challenge, no user verification: all refused.
			if _, err := VerifyRegistration(cdata("webauthn.create", ch, "https://evil.example"), att, e); err == nil {
				t.Fatal("accepted another origin")
			}
			if _, err := VerifyRegistration(cdata("webauthn.create", []byte("other"), origin), att, e); err == nil {
				t.Fatal("accepted another challenge")
			}
			noUV := enc(map[any]any{"fmt": "none", "attStmt": map[any]any{}, "authData": mkAuthData(rp, flagUP|flagAT, 0, credID, k.cose)})
			if _, err := VerifyRegistration(cdata("webauthn.create", ch, origin), noUV, e); err == nil {
				t.Fatal("accepted without user verification")
			}
			otherRP := enc(map[any]any{"fmt": "none", "attStmt": map[any]any{}, "authData": mkAuthData("evil.example", flagUP|flagUV|flagAT, 0, credID, k.cose)})
			if _, err := VerifyRegistration(cdata("webauthn.create", ch, origin), otherRP, e); err == nil {
				t.Fatal("accepted another rpId")
			}

			ch2 := []byte("login-challenge-0123456789abcdef")
			e2 := Expect{RPID: rp, Origins: []string{origin}, Challenge: ch2}
			ad := mkAuthData(rp, flagUP|flagUV, 5, nil, nil)
			cd := cdata("webauthn.get", ch2, origin)
			h := sha256.Sum256(cd)
			sig := k.sign(append(bytes.Clone(ad), h[:]...))
			n, err := VerifyAssertion(cd, ad, sig, cred, e2)
			if err != nil || n != 5 {
				t.Fatalf("assertion: %v %d", err, n)
			}
			bad := bytes.Clone(sig)
			bad[len(bad)-1] ^= 1
			if _, err := VerifyAssertion(cd, ad, bad, cred, e2); err == nil {
				t.Fatal("accepted a bad signature")
			}
			cred.SignCount = 5
			if _, err := VerifyAssertion(cd, ad, sig, cred, e2); err == nil {
				t.Fatal("accepted a replayed counter")
			}
		})
	}
}

func TestCBORLimits(t *testing.T) {
	for _, b := range [][]byte{{}, {0x5f}, {0x9b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, {0x58, 0xff}} {
		if _, _, err := decodeCBOR(b, 0); err == nil {
			t.Fatalf("accepted %x", b)
		}
	}
}
