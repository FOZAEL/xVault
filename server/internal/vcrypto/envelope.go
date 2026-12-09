// SPDX-License-Identifier: AGPL-3.0-only

// Package vcrypto implements the xVault v1 envelope format (docs/FORMAT.md).
// It must stay byte-compatible with packages/crypto; testvectors/v1.json
// checks that.
package vcrypto

import (
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/cloudflare/circl/kem/xwing"
	"golang.org/x/crypto/chacha20poly1305"
)

const (
	AlgXC20P = "xc20p"
	AlgXWing = "xwing"
)

var (
	kidRE      = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
	ErrFormat  = errors.New("envelope: bad format")
	ErrDecrypt = errors.New("envelope: decryption failed")
	b64        = base64.RawURLEncoding
)

// AAD binds the envelope header and a caller context.
func AAD(alg, kid, context string) []byte {
	return []byte("xvault/v1|" + alg + "|" + kid + "|" + context)
}

// Envelope is a parsed v1 envelope.
type Envelope struct {
	Alg, Kid string
	P4, P5   []byte
}

// Parse splits and decodes an envelope string.
func Parse(env string) (*Envelope, error) {
	parts := strings.Split(env, ".")
	if len(parts) != 5 || parts[0] != "v1" || !kidRE.MatchString(parts[2]) {
		return nil, ErrFormat
	}
	p4, err := b64.DecodeString(parts[3])
	if err != nil {
		return nil, ErrFormat
	}
	p5, err := b64.DecodeString(parts[4])
	if err != nil {
		return nil, ErrFormat
	}
	return &Envelope{Alg: parts[1], Kid: parts[2], P4: p4, P5: p5}, nil
}

// Valid reports whether s is a well-formed envelope of one of the given algorithms.
func Valid(s string, algs ...string) bool {
	if len(s) > 16<<20 {
		return false
	}
	e, err := Parse(s)
	if err != nil {
		return false
	}
	for _, a := range algs {
		if e.Alg == a {
			return true
		}
	}
	return len(algs) == 0
}

// Seal encrypts with XChaCha20-Poly1305. nonce may be nil for a random one.
func Seal(key, plaintext []byte, kid, context string, nonce []byte) (string, error) {
	if !kidRE.MatchString(kid) {
		return "", fmt.Errorf("envelope: bad key id %q", kid)
	}
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return "", err
	}
	if nonce == nil {
		nonce = make([]byte, chacha20poly1305.NonceSizeX)
		if _, err := rand.Read(nonce); err != nil {
			return "", err
		}
	}
	if len(nonce) != chacha20poly1305.NonceSizeX {
		return "", errors.New("envelope: bad nonce size")
	}
	ct := aead.Seal(nil, nonce, plaintext, AAD(AlgXC20P, kid, context))
	return "v1." + AlgXC20P + "." + kid + "." + b64.EncodeToString(nonce) + "." + b64.EncodeToString(ct), nil
}

// Open decrypts an xc20p envelope. If wantKid is non-empty the key id must match.
func Open(key []byte, env, context, wantKid string) ([]byte, error) {
	e, err := Parse(env)
	if err != nil {
		return nil, err
	}
	if e.Alg != AlgXC20P || (wantKid != "" && e.Kid != wantKid) || len(e.P4) != chacha20poly1305.NonceSizeX {
		return nil, ErrFormat
	}
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, err
	}
	pt, err := aead.Open(nil, e.P4, e.P5, AAD(e.Alg, e.Kid, context))
	if err != nil {
		return nil, ErrDecrypt
	}
	return pt, nil
}

// Subkey derives a 32-byte key with HKDF-SHA-256, empty salt, label as info.
func Subkey(ikm []byte, label string) []byte {
	k, err := hkdf.Key(sha256.New, ikm, nil, label, 32)
	if err != nil {
		panic(err) // only fails for absurd lengths
	}
	return k
}

func xwingDataKey(ss []byte, kid, context string) []byte {
	k, err := hkdf.Key(sha256.New, ss, nil, string(AAD(AlgXWing, kid, context)), 32)
	if err != nil {
		panic(err)
	}
	return k
}

// XWingKeygen derives an X-Wing key pair from a 32-byte seed (random if nil).
// It returns the 32-byte secret seed and the 1216-byte public key.
func XWingKeygen(seed []byte) (sk, pk []byte, err error) {
	if seed == nil {
		seed = make([]byte, xwing.SeedSize)
		if _, err := rand.Read(seed); err != nil {
			return nil, nil, err
		}
	}
	if len(seed) != xwing.SeedSize {
		return nil, nil, errors.New("xwing: bad seed size")
	}
	sk, pk = xwing.DeriveKeyPairPacked(seed)
	return sk, pk, nil
}

// SealTo encrypts to an X-Wing public key. eseed may be nil for random.
func SealTo(pk, plaintext []byte, kid, context string, eseed []byte) (string, error) {
	if !kidRE.MatchString(kid) {
		return "", fmt.Errorf("envelope: bad key id %q", kid)
	}
	if eseed == nil {
		eseed = make([]byte, xwing.EncapsulationSeedSize)
		if _, err := rand.Read(eseed); err != nil {
			return "", err
		}
	}
	ss, ct, err := xwing.Encapsulate(pk, eseed)
	if err != nil {
		return "", err
	}
	k := xwingDataKey(ss, kid, context)
	defer Wipe(k, ss)
	aead, err := chacha20poly1305.NewX(k)
	if err != nil {
		return "", err
	}
	body := aead.Seal(nil, make([]byte, chacha20poly1305.NonceSizeX), plaintext, AAD(AlgXWing, kid, context))
	return "v1." + AlgXWing + "." + kid + "." + b64.EncodeToString(ct) + "." + b64.EncodeToString(body), nil
}

// OpenWith decrypts an xwing envelope with the 32-byte secret seed.
func OpenWith(sk []byte, env, context, wantKid string) ([]byte, error) {
	e, err := Parse(env)
	if err != nil {
		return nil, err
	}
	if e.Alg != AlgXWing || (wantKid != "" && e.Kid != wantKid) || len(e.P4) != xwing.CiphertextSize {
		return nil, ErrFormat
	}
	ss := xwing.Decapsulate(e.P4, sk)
	k := xwingDataKey(ss, e.Kid, context)
	defer Wipe(k, ss)
	aead, err := chacha20poly1305.NewX(k)
	if err != nil {
		return nil, err
	}
	pt, err := aead.Open(nil, make([]byte, chacha20poly1305.NonceSizeX), e.P5, AAD(e.Alg, e.Kid, context))
	if err != nil {
		return nil, ErrDecrypt
	}
	return pt, nil
}

// Wipe zeroes byte slices (best effort; Go may have copied them).
func Wipe(bufs ...[]byte) {
	for _, b := range bufs {
		clear(b)
	}
}

// B64 exposes the unpadded base64url codec used on the wire.
func B64() *base64.Encoding { return b64 }

// RandomBytes returns n bytes from the OS CSPRNG.
func RandomBytes(n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return b
}
