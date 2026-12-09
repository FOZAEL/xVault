// SPDX-License-Identifier: AGPL-3.0-only

// Package shamir implements Shamir's secret sharing over GF(2^8) with the AES
// polynomial (x^8 + x^4 + x^3 + x + 1). Field arithmetic avoids lookup tables
// and data-dependent branches.
//
// A share is len(secret)+1 bytes: the y values followed by the x coordinate.
package shamir

import (
	"crypto/rand"
	"crypto/subtle"
	"errors"
)

var (
	ErrParams      = errors.New("shamir: need 2 <= threshold <= shares <= 255")
	ErrShares      = errors.New("shamir: shares are malformed")
	ErrDuplicate   = errors.New("shamir: duplicate share")
	ErrNotEnough   = errors.New("shamir: not enough shares")
	ErrEmptySecret = errors.New("shamir: empty secret")
)

// mul multiplies in GF(2^8) in constant time.
func mul(a, b byte) byte {
	var p byte
	for i := 0; i < 8; i++ {
		p ^= -(b & 1) & a
		hi := a >> 7
		a = (a << 1) ^ (-hi & 0x1b)
		b >>= 1
	}
	return p
}

// inv returns a^254 = a^-1 (inv(0) = 0).
func inv(a byte) byte {
	r := a
	for i := 0; i < 6; i++ {
		r = mul(r, r)
		r = mul(r, a)
	}
	return mul(r, r)
}

func div(a, b byte) byte { return mul(a, inv(b)) }

// evaluate computes the polynomial with the given coefficients at x.
func evaluate(coeffs []byte, x byte) byte {
	var out byte
	for i := len(coeffs) - 1; i >= 0; i-- {
		out = mul(out, x) ^ coeffs[i]
	}
	return out
}

// Split divides secret into n shares, any k of which recover it.
func Split(secret []byte, n, k int) ([][]byte, error) {
	if k < 2 || n < k || n > 255 {
		return nil, ErrParams
	}
	if len(secret) == 0 {
		return nil, ErrEmptySecret
	}
	// Distinct non-zero x coordinates, randomly permuted.
	xs := make([]byte, 255)
	for i := range xs {
		xs[i] = byte(i + 1)
	}
	for i := len(xs) - 1; i > 0; i-- {
		var b [2]byte
		if _, err := rand.Read(b[:]); err != nil {
			return nil, err
		}
		j := int(uint16(b[0])<<8|uint16(b[1])) % (i + 1)
		xs[i], xs[j] = xs[j], xs[i]
	}
	shares := make([][]byte, n)
	for i := range shares {
		shares[i] = make([]byte, len(secret)+1)
		shares[i][len(secret)] = xs[i]
	}
	coeffs := make([]byte, k)
	defer clear(coeffs)
	for idx, s := range secret {
		coeffs[0] = s
		if _, err := rand.Read(coeffs[1:]); err != nil {
			return nil, err
		}
		for i := range shares {
			shares[i][idx] = evaluate(coeffs, xs[i])
		}
	}
	return shares, nil
}

// Combine recovers the secret from k or more shares using Lagrange
// interpolation at x = 0. With too few shares it returns garbage, which the
// caller detects with an AEAD check on the recovered key.
func Combine(shares [][]byte) ([]byte, error) {
	if len(shares) < 2 {
		return nil, ErrNotEnough
	}
	l := len(shares[0])
	if l < 2 {
		return nil, ErrShares
	}
	xs := make([]byte, len(shares))
	for i, s := range shares {
		if len(s) != l {
			return nil, ErrShares
		}
		xs[i] = s[l-1]
		if xs[i] == 0 {
			return nil, ErrShares
		}
		for j := 0; j < i; j++ {
			if subtle.ConstantTimeByteEq(xs[i], xs[j]) == 1 {
				return nil, ErrDuplicate
			}
		}
	}
	secret := make([]byte, l-1)
	for i := range shares {
		// basis = prod_{j != i} x_j / (x_j - x_i); subtraction is XOR in GF(2^8)
		basis := byte(1)
		for j := range shares {
			if i == j {
				continue
			}
			basis = mul(basis, div(xs[j], xs[j]^xs[i]))
		}
		for idx := 0; idx < l-1; idx++ {
			secret[idx] ^= mul(shares[i][idx], basis)
		}
	}
	return secret, nil
}
