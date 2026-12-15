//go:build go1.27

/*
 * Copyright (c) Johan Stenstam, johan.stenstam@internetstiftelsen.se
 *
 * ML-DSA certificate keys, from Go 1.27's crypto/mldsa. go.mod stays at an
 * older Go, so this file builds only with a Go 1.27 or later toolchain;
 * pki_mldsa_go126.go refuses ML-DSA otherwise.
 */

package tdns

import (
	"crypto"
	"crypto/mldsa"
	"fmt"
)

func generateMLDSAKey(alg CertAlgorithm) (crypto.Signer, error) {
	var params mldsa.Parameters
	switch alg {
	case CertAlgMLDSA65:
		params = mldsa.MLDSA65()
	case CertAlgMLDSA87:
		params = mldsa.MLDSA87()
	default:
		return nil, fmt.Errorf("pki: %q is not an ML-DSA algorithm", alg)
	}
	key, err := mldsa.GenerateKey(params)
	if err != nil {
		return nil, fmt.Errorf("pki: generate %s key: %v", alg, err)
	}
	return key, nil
}
