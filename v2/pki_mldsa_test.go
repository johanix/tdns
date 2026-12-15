//go:build go1.27

/*
 * Copyright (c) Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */
package tdns

import (
	"crypto"
	"crypto/mldsa"
	"fmt"
	"testing"
)

func TestPKI_MLDSA(t *testing.T) {
	for alg, params := range map[CertAlgorithm]mldsa.Parameters{
		CertAlgMLDSA65: mldsa.MLDSA65(),
		CertAlgMLDSA87: mldsa.MLDSA87(),
	} {
		checkCertAlgorithm(t, alg, func(pub crypto.PublicKey) error {
			k, ok := pub.(*mldsa.PublicKey)
			if !ok || k.Parameters() != params {
				return fmt.Errorf("key is %T, want an %s key", pub, params)
			}
			return nil
		})
	}
}
