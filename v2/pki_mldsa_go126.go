//go:build !go1.27

/*
 * Copyright (c) Johan Stenstam, johan.stenstam@internetstiftelsen.se
 *
 * Before Go 1.27 there is no crypto/mldsa: ML-DSA certificate keys are
 * refused, naming the Go version they need (pki_mldsa.go has them).
 */

package tdns

import "crypto"

func generateMLDSAKey(alg CertAlgorithm) (crypto.Signer, error) {
	return nil, errMLDSANeedsGo127(alg)
}
