// SPDX-License-Identifier: AGPL-3.0-only

// Package webauthn verifies passkey registrations and assertions: just what
// xVault needs (no attestation trust, "none" format), with ES256, EdDSA and
// RS256 keys.
package webauthn

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
)

var b64 = base64.RawURLEncoding

const (
	flagUP = 0x01
	flagUV = 0x04
	flagAT = 0x40
)

type clientData struct {
	Type        string `json:"type"`
	Challenge   string `json:"challenge"`
	Origin      string `json:"origin"`
	CrossOrigin bool   `json:"crossOrigin"`
}

// Expect is what a ceremony must match.
type Expect struct {
	RPID      string
	Origins   []string // allowed origins, e.g. https://vault.example.com
	Challenge []byte
}

func checkClientData(raw []byte, typ string, e Expect) error {
	var c clientData
	if err := json.Unmarshal(raw, &c); err != nil {
		return errors.New("clientDataJSON is not valid JSON")
	}
	if c.Type != typ {
		return fmt.Errorf("clientData type is %q, want %q", c.Type, typ)
	}
	ch, err := b64.DecodeString(c.Challenge)
	if err != nil || subtle.ConstantTimeCompare(ch, e.Challenge) != 1 {
		return errors.New("challenge does not match")
	}
	ok := false
	for _, o := range e.Origins {
		if c.Origin == o {
			ok = true
		}
	}
	if !ok {
		return fmt.Errorf("origin %q is not this server", c.Origin)
	}
	if c.CrossOrigin {
		return errors.New("cross-origin ceremonies are not allowed")
	}
	return nil
}

type authData struct {
	rpIDHash []byte
	flags    byte
	count    uint32
	credID   []byte
	pubKey   []byte // COSE, raw CBOR
}

func parseAuthData(b []byte, wantCred bool) (*authData, error) {
	if len(b) < 37 {
		return nil, errors.New("authenticator data too short")
	}
	a := &authData{rpIDHash: b[:32], flags: b[32], count: binary.BigEndian.Uint32(b[33:37])}
	if !wantCred {
		return a, nil
	}
	if a.flags&flagAT == 0 || len(b) < 55 {
		return nil, errors.New("no attested credential in authenticator data")
	}
	n := int(binary.BigEndian.Uint16(b[53:55]))
	if n == 0 || n > 1023 || len(b) < 55+n {
		return nil, errors.New("bad credential id length")
	}
	a.credID = b[55 : 55+n]
	rest := b[55+n:]
	// The COSE key is the next CBOR item; extensions may follow it.
	_, used, err := decodeCBOR(rest, 0)
	if err != nil {
		return nil, fmt.Errorf("credential public key: %w", err)
	}
	a.pubKey = rest[:used]
	return a, nil
}

func checkAuthData(a *authData, rpID string) error {
	want := sha256.Sum256([]byte(rpID))
	if subtle.ConstantTimeCompare(a.rpIDHash, want[:]) != 1 {
		return errors.New("passkey belongs to another site (rpId hash)")
	}
	if a.flags&flagUP == 0 {
		return errors.New("user presence was not confirmed")
	}
	if a.flags&flagUV == 0 {
		return errors.New("the authenticator did not verify the user (PIN or biometrics are required)")
	}
	return nil
}

// Credential is what to store after a registration.
type Credential struct {
	ID        []byte
	PublicKey []byte // COSE key, CBOR
	SignCount uint32
}

// VerifyRegistration checks a navigator.credentials.create() result.
func VerifyRegistration(clientDataJSON, attestationObject []byte, e Expect) (*Credential, error) {
	if err := checkClientData(clientDataJSON, "webauthn.create", e); err != nil {
		return nil, err
	}
	obj, _, err := decodeCBOR(attestationObject, 0)
	if err != nil {
		return nil, fmt.Errorf("attestationObject: %w", err)
	}
	m, ok := obj.(map[any]any)
	if !ok {
		return nil, errors.New("attestationObject is not a map")
	}
	ad, ok := m["authData"].([]byte)
	if !ok {
		return nil, errors.New("attestationObject has no authData")
	}
	a, err := parseAuthData(ad, true)
	if err != nil {
		return nil, err
	}
	if err := checkAuthData(a, e.RPID); err != nil {
		return nil, err
	}
	if _, err := publicKey(a.pubKey); err != nil {
		return nil, err
	}
	return &Credential{ID: bytes.Clone(a.credID), PublicKey: bytes.Clone(a.pubKey), SignCount: a.count}, nil
}

// VerifyAssertion checks a navigator.credentials.get() result against a stored
// credential and returns the new signature counter.
func VerifyAssertion(clientDataJSON, authenticatorData, signature []byte, cred *Credential, e Expect) (uint32, error) {
	if err := checkClientData(clientDataJSON, "webauthn.get", e); err != nil {
		return 0, err
	}
	a, err := parseAuthData(authenticatorData, false)
	if err != nil {
		return 0, err
	}
	if err := checkAuthData(a, e.RPID); err != nil {
		return 0, err
	}
	pk, err := publicKey(cred.PublicKey)
	if err != nil {
		return 0, err
	}
	h := sha256.Sum256(clientDataJSON)
	msg := append(bytes.Clone(authenticatorData), h[:]...)
	if !verify(pk, msg, signature) {
		return 0, errors.New("passkey signature does not verify")
	}
	// Counters only ever grow; 0 means the authenticator does not count (passkeys synced across devices).
	if a.count != 0 || cred.SignCount != 0 {
		if a.count <= cred.SignCount {
			return 0, errors.New("signature counter went backwards: this passkey may have been cloned")
		}
	}
	return a.count, nil
}

// --- COSE keys ----------------------------------------------------------------------

func publicKey(cose []byte) (crypto.PublicKey, error) {
	v, _, err := decodeCBOR(cose, 0)
	if err != nil {
		return nil, err
	}
	m, ok := v.(map[any]any)
	if !ok {
		return nil, errors.New("COSE key is not a map")
	}
	kty, _ := m[int64(1)].(int64)
	alg, _ := m[int64(3)].(int64)
	switch {
	case kty == 2 && alg == -7: // EC2, ES256
		if crv, _ := m[int64(-1)].(int64); crv != 1 {
			return nil, errors.New("only P-256 EC keys are supported")
		}
		x, _ := m[int64(-2)].([]byte)
		y, _ := m[int64(-3)].([]byte)
		if len(x) != 32 || len(y) != 32 {
			return nil, errors.New("bad P-256 key")
		}
		pk := &ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).SetBytes(x), Y: new(big.Int).SetBytes(y)}
		if !pk.Curve.IsOnCurve(pk.X, pk.Y) {
			return nil, errors.New("P-256 point is not on the curve")
		}
		return pk, nil
	case kty == 1 && alg == -8: // OKP, EdDSA
		if crv, _ := m[int64(-1)].(int64); crv != 6 {
			return nil, errors.New("only Ed25519 OKP keys are supported")
		}
		x, _ := m[int64(-2)].([]byte)
		if len(x) != ed25519.PublicKeySize {
			return nil, errors.New("bad Ed25519 key")
		}
		return ed25519.PublicKey(x), nil
	case kty == 3 && alg == -257: // RSA, RS256
		n, _ := m[int64(-1)].([]byte)
		e, _ := m[int64(-2)].([]byte)
		if len(n) < 256 || len(e) == 0 || len(e) > 4 {
			return nil, errors.New("RSA keys must be at least 2048 bits")
		}
		return &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}, nil
	}
	return nil, fmt.Errorf("unsupported passkey algorithm (kty %d, alg %d)", kty, alg)
}

func verify(pk crypto.PublicKey, msg, sig []byte) bool {
	switch k := pk.(type) {
	case *ecdsa.PublicKey:
		h := sha256.Sum256(msg)
		return ecdsa.VerifyASN1(k, h[:], sig)
	case ed25519.PublicKey:
		return ed25519.Verify(k, msg, sig)
	case *rsa.PublicKey:
		h := sha256.Sum256(msg)
		return rsa.VerifyPKCS1v15(k, crypto.SHA256, h[:], sig) == nil
	}
	return false
}

// --- a small CBOR decoder (RFC 8949 subset: what WebAuthn uses) -------------------

func decodeCBOR(b []byte, depth int) (any, int, error) {
	if depth > 16 {
		return nil, 0, errors.New("cbor: nested too deep")
	}
	if len(b) == 0 {
		return nil, 0, errors.New("cbor: unexpected end")
	}
	major, info := b[0]>>5, b[0]&0x1f
	off := 1
	var arg uint64
	switch {
	case info < 24:
		arg = uint64(info)
	case info == 24:
		if len(b) < 2 {
			return nil, 0, errors.New("cbor: short")
		}
		arg, off = uint64(b[1]), 2
	case info == 25:
		if len(b) < 3 {
			return nil, 0, errors.New("cbor: short")
		}
		arg, off = uint64(binary.BigEndian.Uint16(b[1:3])), 3
	case info == 26:
		if len(b) < 5 {
			return nil, 0, errors.New("cbor: short")
		}
		arg, off = uint64(binary.BigEndian.Uint32(b[1:5])), 5
	case info == 27:
		if len(b) < 9 {
			return nil, 0, errors.New("cbor: short")
		}
		arg, off = binary.BigEndian.Uint64(b[1:9]), 9
	default:
		return nil, 0, errors.New("cbor: indefinite lengths are not supported")
	}
	switch major {
	case 0:
		if arg > 1<<62 {
			return nil, 0, errors.New("cbor: integer too large")
		}
		return int64(arg), off, nil
	case 1:
		if arg > 1<<62 {
			return nil, 0, errors.New("cbor: integer too large")
		}
		return -1 - int64(arg), off, nil
	case 2, 3:
		if arg > uint64(len(b)-off) {
			return nil, 0, errors.New("cbor: string runs past the end")
		}
		s := b[off : off+int(arg)]
		if major == 3 {
			return string(s), off + int(arg), nil
		}
		return s, off + int(arg), nil
	case 4:
		if arg > 4096 {
			return nil, 0, errors.New("cbor: array too long")
		}
		out := make([]any, 0, arg)
		for i := uint64(0); i < arg; i++ {
			v, n, err := decodeCBOR(b[off:], depth+1)
			if err != nil {
				return nil, 0, err
			}
			out = append(out, v)
			off += n
		}
		return out, off, nil
	case 5:
		if arg > 1024 {
			return nil, 0, errors.New("cbor: map too long")
		}
		out := make(map[any]any, arg)
		for i := uint64(0); i < arg; i++ {
			k, n, err := decodeCBOR(b[off:], depth+1)
			if err != nil {
				return nil, 0, err
			}
			off += n
			v, n, err := decodeCBOR(b[off:], depth+1)
			if err != nil {
				return nil, 0, err
			}
			off += n
			switch k.(type) {
			case int64, string:
				out[k] = v
			default:
				return nil, 0, errors.New("cbor: unsupported map key")
			}
		}
		return out, off, nil
	case 6: // tag: skip it, keep the value
		v, n, err := decodeCBOR(b[off:], depth+1)
		return v, off + n, err
	case 7:
		switch info {
		case 20:
			return false, off, nil
		case 21:
			return true, off, nil
		case 22, 23:
			return nil, off, nil
		}
		return nil, 0, errors.New("cbor: floats are not supported")
	}
	return nil, 0, errors.New("cbor: bad major type")
}

// B64 decodes base64url without padding (as browsers encode WebAuthn buffers).
func B64(s string) ([]byte, error) { return b64.DecodeString(s) }
