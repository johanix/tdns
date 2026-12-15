//go:build !go1.27

/*
 * Copyright (c) Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */
package tdns

import (
	"strings"
	"testing"
)

// Built with a Go older than 1.27, every ML-DSA path refuses, saying why.
func TestPKI_MLDSARefusedBeforeGo127(t *testing.T) {
	for _, alg := range []CertAlgorithm{CertAlgMLDSA65, CertAlgMLDSA87} {
		_, err := CreateCA(CAOptions{Name: "ca", Alg: alg})
		if err == nil || !strings.Contains(err.Error(), "needs a tdns-cli built with Go 1.27 or later") {
			t.Errorf("%s CA: err = %v, want the Go 1.27 refusal", alg, err)
		}
		_, err = CreateSelfSignedLeaf(LeafOptions{Name: "n", Server: true, Alg: alg})
		if err == nil || !strings.Contains(err.Error(), "Go 1.27") {
			t.Errorf("%s self-signed: err = %v, want the Go 1.27 refusal", alg, err)
		}
		_, _, err = CreateCSR(CSROptions{Name: "n", Alg: alg})
		if err == nil || !strings.Contains(err.Error(), "Go 1.27") {
			t.Errorf("%s CSR: err = %v, want the Go 1.27 refusal", alg, err)
		}
	}
}
