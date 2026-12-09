// SPDX-License-Identifier: AGPL-3.0-only
package shamir

import (
	"bytes"
	"crypto/rand"
	"testing"
)

func TestField(t *testing.T) {
	for a := 1; a < 256; a++ {
		if mul(byte(a), inv(byte(a))) != 1 {
			t.Fatalf("inverse of %d wrong", a)
		}
	}
	// Known AES-field product: 0x57 * 0x83 = 0xc1 (FIPS-197 example).
	if mul(0x57, 0x83) != 0xc1 {
		t.Fatal("mul mismatch with FIPS-197")
	}
}

func TestSplitCombine(t *testing.T) {
	secret := make([]byte, 32)
	rand.Read(secret)
	for _, c := range []struct{ n, k int }{{3, 2}, {5, 3}, {10, 10}, {255, 2}} {
		shares, err := Split(secret, c.n, c.k)
		if err != nil {
			t.Fatal(err)
		}
		// every k-subset of the first few shares recovers
		for start := 0; start+c.k <= c.n && start < 5; start++ {
			got, err := Combine(shares[start : start+c.k])
			if err != nil || !bytes.Equal(got, secret) {
				t.Fatalf("n=%d k=%d start=%d: recovery failed", c.n, c.k, start)
			}
		}
		if c.k > 2 {
			got, _ := Combine(shares[:c.k-1])
			if bytes.Equal(got, secret) {
				t.Fatal("recovered with fewer than k shares")
			}
		}
	}
}

func TestErrors(t *testing.T) {
	if _, err := Split([]byte{1}, 3, 1); err == nil {
		t.Fatal("k=1 accepted")
	}
	if _, err := Split([]byte{1}, 2, 3); err == nil {
		t.Fatal("k>n accepted")
	}
	s, _ := Split([]byte("secret"), 3, 2)
	if _, err := Combine([][]byte{s[0], s[0]}); err != ErrDuplicate {
		t.Fatal("duplicate share accepted")
	}
	if _, err := Combine([][]byte{s[0], s[1][:3]}); err != ErrShares {
		t.Fatal("short share accepted")
	}
}
