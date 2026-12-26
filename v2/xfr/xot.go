/*
 * Copyright (c) Johan Stenstam, johan.stenstam@internetstiftelsen.se
 *
 * XoT (XFR-over-TLS, RFC 9103), the client side: the check of the settings a
 * PeerConf has for it, and the TLS configuration that verifies the peer's
 * certificate by pin, DANE or PKIX.
 */
package xfr

import (
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"net"
	"os"
	"strings"

	core "github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
)

// PeerConf.TLSAuth values (how the peer's certificate is authenticated).
const (
	TLSAuthPin  = "pin"  // static SPKI SHA-256 pin(s)
	TLSAuthDANE = "dane" // TLSA at _<port>._tcp.<tls-name>, DNSSEC-validated
	TLSAuthPKIX = "pkix" // CA chain (ca-file, or system roots if empty)
)

// TLSALookup returns the TLSA RRset at _<port>._tcp.<name>, for tls-auth: dane.
// validated is true when the RRset is DNSSEC-secure. It is called during the
// TLS handshake, and bounds its own time.
//
// Whether an RRset that is not validated may be used is the lookup's decision:
// ClientTLSConfig matches the certificate against whatever it returns without
// an error. Keys takes that decision itself, and refuses.
type TLSALookup func(name, port string) (rrset *core.RRset, validated bool, err error)

// XoTSettings is what Keys adds to a PeerConf to reach a peer over TLS. The
// zero value does for tls-auth pin and pkix.
type XoTSettings struct {
	// Certificate is presented to a peer that asks for a client certificate.
	// nil: none.
	Certificate *tls.Certificate
	// LookupTLSA is what tls-auth dane needs; nil: a dane peer is an error. An
	// RRset it reports as not validated is refused.
	LookupTLSA TLSALookup
}

// validatedOnly is lookup, refusing what it reports as not validated.
func validatedOnly(lookup TLSALookup) TLSALookup {
	if lookup == nil {
		return nil
	}
	return func(name, port string) (*core.RRset, bool, error) {
		rrset, validated, err := lookup(name, port)
		if err == nil && !validated {
			err = fmt.Errorf("xot: TLSA RRset at _%s._tcp.%s is not DNSSEC-validated; refusing DANE (fail closed)", port, dns.Fqdn(name))
		}
		return rrset, validated, err
	}
}

// peerHostIsIPLiteral reports whether the host part of p.Addr is an IP
// literal (as opposed to a DNS name).
func peerHostIsIPLiteral(p PeerConf) bool {
	host := p.Addr
	if h, _, err := net.SplitHostPort(p.Addr); err == nil {
		host = h
	}
	return net.ParseIP(host) != nil
}

// ValidatePeerXoT validates (and normalizes in place) the XoT fields of one
// primary entry. Called from the secondary-zone config validation loop; an
// error quarantines the zone. The empty/do53 case must stay cheap and always
// succeed for a plain {addr, key} entry, so pre-XoT configs parse unchanged.
func ValidatePeerXoT(p *PeerConf) error {
	p.Transport = strings.ToLower(strings.TrimSpace(p.Transport))
	p.TLSAuth = strings.ToLower(strings.TrimSpace(p.TLSAuth))

	switch p.Transport {
	case "", TransportDo53:
		// Plain Do53: the TLS-only knobs are meaningless there — reject
		// loudly rather than silently ignoring a security setting.
		if p.TLSAuth != "" || p.TLSName != "" || len(p.Pins) > 0 || p.CAFile != "" {
			return fmt.Errorf("tls-auth/tls-name/pins/ca-file require transport: dot")
		}
		return nil
	case TransportDoT:
		// validated below
	default:
		return fmt.Errorf("unknown transport %q (supported: do53, dot)", p.Transport)
	}

	switch p.TLSAuth {
	case TLSAuthPin:
		if len(p.Pins) == 0 {
			return fmt.Errorf("tls-auth: pin requires at least one pin in pins:")
		}
		for _, pin := range p.Pins {
			raw, err := base64.StdEncoding.DecodeString(pin)
			if err != nil || len(raw) != sha256.Size {
				return fmt.Errorf("pin %q is not a base64 SHA-256 SPKI digest", pin)
			}
		}
	case TLSAuthDANE:
		// DANE needs a DNS name to form the TLSA base (_<port>._tcp.<name>).
		// A hostname primary provides it implicitly; an IP literal cannot.
		if peerHostIsIPLiteral(*p) && p.TLSName == "" {
			return fmt.Errorf("tls-auth: dane with an IP-literal primary requires tls-name")
		}
	case TLSAuthPKIX:
		// Empty ca-file means system roots. An IP-literal primary without
		// tls-name is allowed: the cert must then carry an IP SAN.
		if p.CAFile != "" {
			if err := CheckPEMCertFile(p.CAFile); err != nil {
				return fmt.Errorf("ca-file %q: %v", p.CAFile, err)
			}
		}
	case "":
		return fmt.Errorf("transport: dot requires tls-auth (pin | dane | pkix)")
	default:
		return fmt.Errorf("unknown tls-auth %q (supported: pin, dane, pkix)", p.TLSAuth)
	}
	return nil
}

// CheckPEMCertFile verifies that path is readable and contains at least one
// CERTIFICATE PEM block, so a broken ca-file is caught at config load rather
// than at the first transfer attempt.
func CheckPEMCertFile(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	for block, rest := pem.Decode(data); block != nil; block, rest = pem.Decode(rest) {
		if block.Type == "CERTIFICATE" {
			return nil
		}
	}
	return fmt.Errorf("no CERTIFICATE PEM block found")
}

// ClientTLSConfig builds the *tls.Config for an outbound XoT connection to
// peer, dispatching certificate verification to the configured tls-auth mode.
// Returns (nil, nil) when the peer is not configured for DoT: the caller stays
// on plain TCP/Do53 (a nil *tls.Config is the Do53 signal throughout the
// transfer path). The TLSAuth of peer is taken as ValidatePeerXoT leaves it.
//
// clientCert is presented when the peer asks for a client certificate; nil:
// none. lookup is what tls-auth: dane needs. onUnvalidatedTLSA (if not nil) is
// called during the handshake when lookup's RRset is not DNSSEC-validated.
func ClientTLSConfig(peer PeerConf, clientCert *tls.Certificate, lookup TLSALookup, onUnvalidatedTLSA func()) (*tls.Config, error) {
	if !PeerUsesDoT(peer) {
		return nil, nil
	}

	host, port, err := net.SplitHostPort(peer.Addr)
	if err != nil {
		host, port = peer.Addr, DefaultPortForPeer(peer)
	}
	serverName := peer.TLSName
	if serverName == "" && net.ParseIP(host) == nil {
		serverName = host
	}

	tlsCfg := &tls.Config{
		// SNI: with DANE-EE the name match is not strictly required, but we
		// send it for interop with primaries that vhost on SNI. For an
		// IP-literal peer with no tls-name it stays empty and crypto/tls
		// fills it from the dial address.
		ServerName: serverName,
		MinVersion: tls.VersionTLS13,
		NextProtos: []string{"dot"},
	}
	if clientCert != nil {
		tlsCfg.Certificates = []tls.Certificate{*clientCert}
	}

	switch peer.TLSAuth {
	case TLSAuthPin:
		// Pinning replaces PKIX chain building entirely: InsecureSkipVerify
		// disables the default chain+hostname verification and
		// VerifyConnection (which still runs) becomes the sole gate.
		pins := append([]string(nil), peer.Pins...)
		tlsCfg.InsecureSkipVerify = true
		tlsCfg.VerifyConnection = func(cs tls.ConnectionState) error {
			return verifyPeerCertPins(cs, pins)
		}
	case TLSAuthDANE:
		if serverName == "" {
			// ValidatePeerXoT enforces this at config load; kept as a
			// backstop for PeerConfs built programmatically.
			return nil, fmt.Errorf("xot: dane peer %s has no DNS name for the TLSA base (set tls-name)", peer.Addr)
		}
		if lookup == nil {
			return nil, fmt.Errorf("xot: dane peer %s: there is no TLSA lookup", peer.Addr)
		}
		name, lookupPort := serverName, port
		tlsCfg.InsecureSkipVerify = true // DANE-EE replaces PKIX; VerifyConnection is the gate
		tlsCfg.VerifyConnection = func(cs tls.ConnectionState) error {
			return verifyPeerCertDANE(cs, name, lookupPort, lookup, onUnvalidatedTLSA)
		}
	case TLSAuthPKIX:
		if peer.CAFile != "" {
			data, err := os.ReadFile(peer.CAFile)
			if err != nil {
				return nil, fmt.Errorf("xot: peer %s: reading ca-file: %v", peer.Addr, err)
			}
			pool := x509.NewCertPool()
			if !pool.AppendCertsFromPEM(data) {
				return nil, fmt.Errorf("xot: peer %s: no usable certificates in ca-file %s", peer.Addr, peer.CAFile)
			}
			tlsCfg.RootCAs = pool
		}
		// RootCAs nil = system roots. Standard chain + hostname/IP-SAN
		// verification; no callback needed.
	default:
		return nil, fmt.Errorf("xot: peer %s: unsupported tls-auth %q", peer.Addr, peer.TLSAuth)
	}
	return tlsCfg, nil
}

// verifyPeerCertPins is the VerifyConnection gate for tls-auth: pin. The
// leaf certificate's SPKI SHA-256 must match one of the configured pins.
func verifyPeerCertPins(cs tls.ConnectionState, pins []string) error {
	if len(cs.PeerCertificates) == 0 {
		return fmt.Errorf("xot: peer presented no certificate")
	}
	got := SPKISHA256(cs.PeerCertificates[0])
	for _, want := range pins {
		if subtle.ConstantTimeCompare([]byte(got), []byte(want)) == 1 {
			return nil
		}
	}
	return fmt.Errorf("xot: peer SPKI digest %s matches none of the %d configured pin(s)", got, len(pins))
}

// verifyPeerCertDANE is the VerifyConnection gate for tls-auth: dane: the
// leaf certificate must match a TLSA record at _<port>._tcp.<name> obtained
// through lookup. onUnvalidatedTLSA (if not nil) is called when lookup returns
// a TLSA RRset that is not DNSSEC-validated.
func verifyPeerCertDANE(cs tls.ConnectionState, name, port string, lookup TLSALookup, onUnvalidatedTLSA func()) error {
	if len(cs.PeerCertificates) == 0 {
		return fmt.Errorf("xot: peer presented no certificate")
	}
	leaf := cs.PeerCertificates[0]
	rrset, validated, err := lookup(name, port)
	if err != nil {
		return err
	}
	if !validated && onUnvalidatedTLSA != nil {
		onUnvalidatedTLSA()
	}
	if rrset != nil {
		for _, rr := range rrset.RRs {
			tlsa, ok := rr.(*dns.TLSA)
			if !ok {
				continue
			}
			if err := VerifyCertAgainstTlsaRR(tlsa, leaf); err == nil {
				return nil
			}
		}
	}
	return fmt.Errorf("xot: no TLSA record at _%s._tcp.%s matches the peer certificate", port, name)
}

// VerifyCertAgainstTlsaRR checks a presented certificate against one TLSA
// record. Only usage 3 (DANE-EE) is supported. The Selector field decides
// which certificate bytes the association data is computed over (0 = full
// cert, 1 = SPKI); taking the parsed certificate (rather than raw bytes)
// ensures the caller cannot hash the wrong form.
func VerifyCertAgainstTlsaRR(tlsarr *dns.TLSA, cert *x509.Certificate) error {
	decodedCert, err := hex.DecodeString(tlsarr.Certificate)
	if err != nil {
		return fmt.Errorf("failed to decode TLSA certificate: %v", err)
	}
	if tlsarr.Usage != 3 {
		return fmt.Errorf("only TLSA usage 3 is supported (this TLSA has usage %d)", tlsarr.Usage)
	}
	data, err := tlsaSelectorBytes(cert, tlsarr.Selector)
	if err != nil {
		return err
	}
	switch tlsarr.MatchingType {
	case 1: // SHA-256
		hash := sha256.Sum256(data)
		if subtle.ConstantTimeCompare(hash[:], decodedCert) == 1 {
			return nil
		}
	case 2: // SHA-512
		hash := sha512.Sum512(data)
		if subtle.ConstantTimeCompare(hash[:], decodedCert) == 1 {
			return nil
		}
	default:
		return fmt.Errorf("unsupported TLSA matching type: %d", tlsarr.MatchingType)
	}
	return fmt.Errorf("TLSA RR %s did not match cert", tlsarr.String())
}

// tlsaSelectorBytes returns the certificate bytes that a TLSA record's
// Selector field says the association data is computed over.
func tlsaSelectorBytes(cert *x509.Certificate, selector uint8) ([]byte, error) {
	switch selector {
	case 0: // full certificate
		return cert.Raw, nil
	case 1: // SubjectPublicKeyInfo
		return cert.RawSubjectPublicKeyInfo, nil
	default:
		return nil, fmt.Errorf("unsupported TLSA selector: %d", selector)
	}
}

// SPKISHA256 returns the base64 (standard encoding) SHA-256 digest of the
// certificate's SubjectPublicKeyInfo. This is the value used for static
// certificate pinning (tls-auth: pin) and matches the digest carried in a
// TLSA 3-1-1 record (which encodes the same bytes in hex).
func SPKISHA256(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	return base64.StdEncoding.EncodeToString(sum[:])
}

// NewTlsaRRProto builds a DANE-EE / SPKI / SHA-256 ("3 1 1") TLSA record for
// cert at the given service name and port over proto, "tcp" or "udp": the
// owner is _<port>._<proto>.<name>. A DoQ service's is _853._udp.<name>.
func NewTlsaRRProto(name string, port uint16, proto string, cert *x509.Certificate) (*dns.TLSA, error) {
	hash := sha256.Sum256(cert.RawSubjectPublicKeyInfo)

	tlsa := &dns.TLSA{
		Usage:        3, // DANE-EE
		Selector:     1, // SPKI
		MatchingType: 1, // SHA-256
		Certificate:  hex.EncodeToString(hash[:]),
	}
	tlsa.Hdr = dns.RR_Header{
		Name:   fmt.Sprintf("_%d._%s.%s", port, proto, name),
		Rrtype: dns.TypeTLSA,
		Class:  dns.ClassINET,
		Ttl:    120,
	}
	return tlsa, nil
}
