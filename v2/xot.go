/*
 * Copyright (c) Johan Stenstam, johan.stenstam@internetstiftelsen.se
 *
 * XoT (XFR-over-TLS, RFC 9103) in the daemon: the client certificate and the
 * DANE lookup it brings to the check in v2/xfr, and the DoT listener's TLS
 * configuration.
 */
package tdns

import (
	"context"
	"crypto/tls"
	"fmt"
	"time"

	cache "github.com/johanix/tdns/v2/cache"
	core "github.com/johanix/tdns/v2/core"
	"github.com/johanix/tdns/v2/xfr"
	"github.com/miekg/dns"
)

// validatePrimariesXoT validates and normalizes (in place) the XoT fields of
// every primary in the slice — the dynamic/API analogue of the per-primary
// validatePeerXoT call the static secondary-zone path makes. Without it a
// programmatic PeerConf can carry an unnormalized "DoT" transport (silently
// pulling plaintext) or a malformed pin/ca-file.
func validatePrimariesXoT(primaries []PeerConf) error {
	for i := range primaries {
		if err := validatePeerXoT(&primaries[i]); err != nil {
			return fmt.Errorf("primary %s: %v", primaries[i].Addr, err)
		}
	}
	return nil
}

// daneLookupTimeout bounds the TLSA lookup performed inside the TLS handshake
// callback so a slow resolver cannot hang an outbound transfer indefinitely.
const daneLookupTimeout = 5 * time.Second

// ClientTLSConfigForPeer builds the *tls.Config for an outbound XoT connection
// to peer, dispatching certificate verification to the configured tls-auth
// mode. Returns (nil, nil) when the peer is not configured for DoT: the
// caller stays on plain TCP/Do53 (a nil *tls.Config is the Do53 signal
// throughout the transfer path).
func (conf *Config) ClientTLSConfigForPeer(peer PeerConf) (*tls.Config, error) {
	return conf.clientTLSConfigForPeer(peer, nil)
}

// clientTLSConfigForPeer is ClientTLSConfigForPeer with a hook for DANE:
// onUnvalidatedTLSA (if not nil) is called during the handshake when the
// TLSA record was taken without DNSSEC validation (lab mode, see
// lookupTLSAValidatedIMR). The serial probe uses it to show that in `zone
// desc`. The check itself is xfr.ClientTLSConfig.
func (conf *Config) clientTLSConfigForPeer(peer PeerConf, onUnvalidatedTLSA func()) (*tls.Config, error) {
	if !peerUsesDoT(peer) {
		return nil, nil
	}

	// Present OUR OWN certificate when the server requests one (the primary's
	// listener always RequestClientCert): this is how a secondary satisfies
	// the primary's per-zone downstream-auth tls-* mechanisms. The daemon's
	// listeners: cert/key (loaded at DnsEngine start into Internal.CertData/
	// KeyData; cert init issues it with both server and client EKU) doubles
	// as the client identity. Absent cert material (e.g. dog's synthetic
	// Config, or a Do53-only daemon) simply presents nothing — servers that
	// do not request a cert never notice either way.
	var clientCert *tls.Certificate
	if conf.Internal.CertData != "" && conf.Internal.KeyData != "" {
		if cert, err := tls.X509KeyPair([]byte(conf.Internal.CertData), []byte(conf.Internal.KeyData)); err == nil {
			clientCert = &cert
		} else {
			lg.Warn("xot: cannot load own cert/key as client identity; connecting without a client certificate", "err", err)
		}
	}
	return xfr.ClientTLSConfig(peer, clientCert, conf.lookupTLSAValidated, onUnvalidatedTLSA)
}

// ServerTLSConfigForDoT builds the DoT listener's tls.Config. With
// requestClientCert true (the auth listener) the server REQUESTS — never
// requires — a client certificate: cert-less clients (ordinary ADoT query
// traffic) handshake exactly as before, and nothing is verified here.
// Verification of a presented client cert happens per zone, at transfer
// time, against the matched downstreams entry's tls-identity (see
// authorizeTransfer, v2/downstream_auth.go). The IMR's DoT front end
// passes false and never requests certificates. There is deliberately no
// listener-level client-cert POLICY: dropping non-TLS traffic is
// listeners.transports, and transfer authentication is per-zone
// downstream-auth (docs/2026-07-21-peers-xfr-auth-design.md D6).
func ServerTLSConfigForDoT(conf *Config, cert *tls.Certificate, requestClientCert bool) (*tls.Config, error) {
	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{*cert},
		MinVersion:   tls.VersionTLS13,
		NextProtos:   []string{"dot"},
	}
	if requestClientCert {
		tlsCfg.ClientAuth = tls.RequestClientCert
	}
	return tlsCfg, nil
}

// lookupTLSAValidated returns the TLSA RRset at _<port>._tcp.<name>. DANE over
// an unvalidated lookup is meaningless, so this fails closed: no IMR, lookup
// failure, or a not-secure validation state are all errors. The per-server
// TLSA cache (populated, with validation state, by SVCB/TSYNC discovery and
// direct TLSA answers) is consulted first; otherwise the RRset is fetched and
// validated through the in-process IMR. The imr.RequireDnssecValidation
// lab-mode escape hatch (config: imrengine.require-dnssec-validation) is
// honored, with a loud warning, to match how the rest of tdns treats TLSA;
// validated is then false when the RRset returned is not DNSSEC-secure.
func (conf *Config) lookupTLSAValidated(name, port string) (rrset *core.RRset, validated bool, err error) {
	// Outbound secondary-pull path: a background refresh, not a request, so it
	// uses context.Background() (the DANE lookup's own timeout still applies).
	rrset, unvalidated, err := lookupTLSAValidatedIMR(context.Background(), conf.Internal.ImrEngine, name, port)
	return rrset, !unvalidated, err
}

// lookupTLSAValidatedIMR is the IMR-based core of lookupTLSAValidated, usable
// where no *Config is in reach (the transfer-time downstream-auth tls-dane
// check receives the imr through QueryResponder). unvalidated is true when it
// returns a TLSA RRset that is not DNSSEC-secure, which it does only while
// require-dnssec-validation is off: the caller must not treat that check as
// proof of anything, and says so where the operator looks.
func lookupTLSAValidatedIMR(ctx context.Context, imr *Imr, name, port string) (rrset *core.RRset, unvalidated bool, err error) {
	if imr == nil {
		return nil, false, fmt.Errorf("xot: dane requires the built-in IMR to be active")
	}
	fqdn := dns.Fqdn(name)
	owner := fmt.Sprintf("_%s._tcp.%s", port, fqdn)

	requireSecure := imr.RequireDnssecValidation
	acceptState := func(state cache.ValidationState) bool {
		if state == cache.ValidationStateSecure {
			return true
		}
		if !requireSecure {
			lg.Warn("xot: accepting non-secure TLSA RRset because require-dnssec-validation is disabled (lab mode)", "owner", owner, "state", cache.ValidationStateToString[state])
			return true
		}
		return false
	}

	if cr := imr.Cache.LookupTLSAForServer(fqdn, owner); cr != nil && cr.RRset != nil && len(cr.RRset.RRs) > 0 && acceptState(cr.State) {
		return cr.RRset, cr.State != cache.ValidationStateSecure, nil
	}

	ctx, cancel := context.WithTimeout(ctx, daneLookupTimeout)
	defer cancel()
	// Query's verdict, not one on the RRset alone: a TLSA reached through a
	// CNAME chain from owner is no better than the chain's weakest link.
	resp, err := imr.Query(ctx, owner, dns.TypeTLSA, dns.ClassINET)
	switch {
	case err != nil:
	case resp == nil:
		err = fmt.Errorf("no response")
	case resp.Error:
		err = fmt.Errorf("%s", resp.ErrorMsg)
	case resp.RRset == nil || len(resp.RRset.RRs) == 0:
		err = fmt.Errorf("no TLSA RRset")
	}
	if err != nil {
		return nil, false, fmt.Errorf("xot: TLSA lookup for %s failed: %v", owner, err)
	}
	rrset, vstate := resp.RRset, resp.ValidationState
	if vstate == 0 {
		return nil, false, fmt.Errorf("xot: TLSA validation for %s failed", owner)
	}
	if !acceptState(vstate) {
		return nil, false, fmt.Errorf("xot: TLSA RRset for %s is not DNSSEC-secure (state %s); refusing DANE (fail closed)", owner, cache.ValidationStateToString[vstate])
	}
	return rrset, vstate != cache.ValidationStateSecure, nil
}
