// SPDX-License-Identifier: AGPL-3.0-only
package vcrypto

import (
	"crypto/ed25519"
	"crypto/mldsa"
)

const mldsa65PublicKeySize = 1952

// VerifyHybrid checks an ML-DSA-65 || Ed25519 signature; both must verify.
func VerifyHybrid(pk, msg, sig []byte) bool {
	if len(pk) != mldsa65PublicKeySize+ed25519.PublicKeySize || len(sig) <= ed25519.SignatureSize {
		return false
	}
	pq, err := mldsa.NewPublicKey(mldsa.MLDSA65(), pk[:mldsa65PublicKeySize])
	if err != nil {
		return false
	}
	pqSig, edSig := sig[:len(sig)-ed25519.SignatureSize], sig[len(sig)-ed25519.SignatureSize:]
	if err := mldsa.Verify(pq, msg, pqSig, nil); err != nil {
		return false
	}
	return ed25519.Verify(pk[mldsa65PublicKeySize:], msg, edSig)
}
