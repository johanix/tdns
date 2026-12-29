/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */
package tdns

import (
	"fmt"

	"github.com/miekg/dns"
)

// sig0RefusedAlgorithms are the DNSSEC algorithms an UPDATE Receiver does not
// accept for a child's SIG(0) key: those listed as "MUST NOT" in the "Use for
// DNSSEC Signing" column of the DNSSEC algorithm registry, as RFC 9904 records
// the recommendations there (RFC 9905 moved RSASHA1 and RSASHA1-NSEC3-SHA1 to
// it). draft-ietf-dnsop-delegation-mgmt-via-ddns-03 §"Choice of SIG(0)
// Signature Algorithm": "UPDATE Receivers MUST NOT accept keys of such an
// algorithm".
//
// The one list: the bootstrap arm of ValidateUpdate, the re-bootstrap of a
// known key (reBootstrapDecision), a stored key signing an UPDATE, and the key
// a trusted UPDATE adds (ApproveTrustUpdate) all ask sig0AlgorithmRefused. If
// the registry moves another algorithm to "MUST NOT", it is added here and
// nowhere else.
var sig0RefusedAlgorithms = map[uint8]string{
	dns.RSAMD5:           "RSAMD5",             // 1
	dns.DSA:              "DSA",                // 3
	dns.RSASHA1:          "RSASHA1",            // 5 (RFC 9905)
	dns.DSANSEC3SHA1:     "DSA-NSEC3-SHA1",     // 6
	dns.RSASHA1NSEC3SHA1: "RSASHA1-NSEC3-SHA1", // 7 (RFC 9905)
	dns.ECCGOST:          "ECC-GOST",           // 12
}

// sig0AlgorithmRefused reports whether a SIG(0) key of algorithm alg is
// refused by the UPDATE Receiver (sig0RefusedAlgorithms).
func sig0AlgorithmRefused(alg uint8) bool {
	_, refused := sig0RefusedAlgorithms[alg]
	return refused
}

// sig0AlgorithmName names alg for a log line or an EDE text.
func sig0AlgorithmName(alg uint8) string {
	if name, ok := sig0RefusedAlgorithms[alg]; ok {
		return fmt.Sprintf("%s (%d)", name, alg)
	}
	if name, ok := dns.AlgorithmToString[alg]; ok {
		return fmt.Sprintf("%s (%d)", name, alg)
	}
	return fmt.Sprintf("algorithm %d", alg)
}

// sig0AlgorithmRefusedText is the EXTRA-TEXT of EDESig0AlgorithmNotAccepted
// for a key of algorithm alg.
func sig0AlgorithmRefusedText(alg uint8) string {
	return fmt.Sprintf("SIG(0) key algorithm %s is MUST NOT for DNSSEC signing (RFC 9904) and is not accepted",
		sig0AlgorithmName(alg))
}
