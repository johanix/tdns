/*
 * Copyright (c) Johan Stenstam, johan.stenstam@internetstiftelsen.se
 *
 * Per-zone transfer authentication — the downstream-auth mechanism ladder
 * (docs/2026-07-21-peers-xfr-auth-design.md §5/§6). Policy lives on the
 * zone (zd.DownstreamAuth: which proof classes are acceptable), credentials
 * live on the matched downstreams entries (prefix/key inline; tls-identity
 * via peers references). Enforcement happens at TRANSFER time, never at the
 * TLS handshake: the DoT listener merely REQUESTS a client certificate
 * (tls.RequestClientCert) and verifies nothing, so cert-less DoT query
 * clients and every non-TLS transport are unaffected.
 */
package tdns

import (
	"context"
	"crypto/subtle"
	"crypto/x509"
	"fmt"
	"strings"

	imrcore "github.com/johanix/tdns/v2/imr"

	"github.com/miekg/dns"
)

var validMechanisms = map[string]bool{
	MechPrefix: true, MechTsig: true, MechTLSPin: true,
	MechTLSPkix: true, MechTLSDane: true, MechAny: true,
}

// daneClientTLSAPort is the port used to form the TLSA owner
// (_853._tcp.<name>) when verifying a DOWNSTREAM's client certificate via
// tls-dane: the secondary publishes the TLSA record for its own DoT service
// port, which is what tdns-cli cert init emits.
const daneClientTLSAPort = "853"

// pinMatches reports whether the leaf's SPKI SHA-256 matches any pin
// (constant-time per comparison).
func pinMatches(leaf *x509.Certificate, pins []string) bool {
	got := SPKISHA256(leaf)
	for _, want := range pins {
		if subtle.ConstantTimeCompare([]byte(got), []byte(want)) == 1 {
			return true
		}
	}
	return false
}

// verifyClientCertPKIX chain-verifies the presented client certificate
// against the entry's trust anchors (roots only; intermediates come from
// the client's presented chain) and, when a name is known, requires the
// leaf to carry it as a DNS SAN — chain membership alone is not an
// identity. The listener used RequestClientCert, so nothing was verified
// during the handshake; this is the verification.
func verifyClientCertPKIX(leaf *x509.Certificate, presented []*x509.Certificate, caFile, name string) error {
	roots, err := imrcore.LoadCAPool(caFile)
	if err != nil {
		return err
	}
	inters := x509.NewCertPool()
	for _, c := range presented {
		inters.AddCert(c)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: inters,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}); err != nil {
		return fmt.Errorf("chain: %v", err)
	}
	if name != "" {
		if err := leaf.VerifyHostname(name); err != nil {
			return fmt.Errorf("identity: %v", err)
		}
	}
	return nil
}

// verifyClientCertDANE matches the presented client certificate against the
// DNSSEC-validated TLSA RRset at _853._tcp.<name>. Fails closed: no IMR,
// lookup failure, or a not-secure state all refuse (the lab-mode
// require-dnssec-validation escape hatch is honored inside the lookup).
func verifyClientCertDANE(ctx context.Context, leaf *x509.Certificate, name string, imr *Imr) error {
	if imr == nil {
		return fmt.Errorf("tls-dane requires the built-in IMR")
	}
	// An unvalidated TLSA (lab mode) is logged inside the lookup, and the
	// zone's tls-dane downstreams are named at config load
	// (daneDownstreamWarnings); the result stays the same.
	rrset, _, err := lookupTLSAValidatedIMR(ctx, imr, name, daneClientTLSAPort)
	if err != nil {
		return err
	}
	for _, rr := range rrset.RRs {
		if tlsa, ok := rr.(*dns.TLSA); ok {
			if err := VerifyCertAgainstTlsaRR(tlsa, leaf); err == nil {
				return nil
			}
		}
	}
	return fmt.Errorf("no TLSA record at _%s._tcp.%s matches the client certificate", daneClientTLSAPort, dns.Fqdn(name))
}

// validateDownstreamAuth normalizes (lowercase, in place) and validates a
// zone's downstream-auth list. Returns an error for unknown mechanism names
// (quarantines the zone).
func validateDownstreamAuth(mechs []string) error {
	for i, m := range mechs {
		m = strings.ToLower(strings.TrimSpace(m))
		mechs[i] = m
		if !validMechanisms[m] {
			return fmt.Errorf("unknown downstream-auth mechanism %q (supported: prefix, tsig, tls-pin, tls-pkix, tls-dane, any)", m)
		}
	}
	return nil
}

// mechanismsProducible returns the set of mechanisms one ACL entry can ever
// yield, given its key and (for peer-expanded downstreams entries) its
// tls-identity credentials.
func mechanismsProducible(e AclEntry) []string {
	var can []string
	if e.Key == NOKEY || e.Key == "" {
		can = append(can, MechPrefix)
	} else {
		can = append(can, MechTsig)
	}
	if ti := e.TLSIdentity; ti != nil {
		if len(ti.Pins) > 0 {
			can = append(can, MechTLSPin)
		}
		if ti.CAFile != "" {
			can = append(can, MechTLSPkix)
		}
		if ti.Dane && ti.Name != "" {
			can = append(can, MechTLSDane)
		}
	}
	return can
}

// crossCheckDownstreamAuth emits load-time warnings (never errors) for
// configurations that cannot work as written: a listed mechanism no entry
// can ever satisfy, an entry that can only produce disallowed mechanisms
// (dead entry), and tls-dane without an IMR.
func crossCheckDownstreamAuth(zname string, mechs []string, acl []AclEntry, haveIMR bool) {
	if len(mechs) == 0 {
		return
	}
	allowed := map[string]bool{}
	for _, m := range mechs {
		allowed[m] = true
	}
	if allowed[MechAny] {
		return
	}
	producible := map[string]bool{}
	for _, e := range acl {
		if e.Key == BLOCKED {
			continue
		}
		for _, m := range mechanismsProducible(e) {
			producible[m] = true
		}
	}
	for m := range allowed {
		if !producible[m] {
			lgConfig.Warn("downstream-auth mechanism is allowed but no downstreams entry can satisfy it", "zone", zname, "mechanism", m)
		}
	}
	if allowed[MechTLSDane] && !haveIMR {
		lgConfig.Warn("downstream-auth lists tls-dane but the IMR is not active — the mechanism will be unsatisfiable (fail closed)", "zone", zname)
	}
	for _, e := range acl {
		if e.Key == BLOCKED {
			continue
		}
		can := mechanismsProducible(e)
		dead := true
		for _, m := range can {
			if allowed[m] {
				dead = false
				break
			}
		}
		if dead {
			lgConfig.Warn("downstreams entry can never satisfy this zone's downstream-auth (dead entry)", "zone", zname, "prefix", e.Prefix, "key", e.Key, "peer", e.PeerName, "produces", can, "allowed", mechs)
		}
	}
}
