/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package dog

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	core "github.com/johanix/tdns/v2/core"
	"github.com/johanix/tdns/v2/xfr"
	"github.com/miekg/dns"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

// buildTLSConfig returns the outbound tls.Config: how we verify the
// server's certificate (serverVerifyConfig) plus, when +cert=/+key= are
// given, our own client identity to present for the server's mutual-TLS /
// per-zone downstream-auth check.
func (r *run) buildTLSConfig(ctx context.Context) (*tls.Config, error) {
	cfg, err := r.serverVerifyConfig(ctx)
	if err != nil {
		return nil, err
	}
	if err := attachClientCert(cfg, r.options); err != nil {
		return nil, err
	}
	return cfg, nil
}

// attachClientCert loads +cert=/+key= into cfg.Certificates so dog can
// present a client identity. No-op when neither is set.
func attachClientCert(cfg *tls.Config, options map[string]string) error {
	cc, ck := options["clientcert"], options["clientkey"]
	if cc == "" && ck == "" {
		return nil
	}
	if cc == "" || ck == "" {
		return fmt.Errorf("+cert= and +key= must be given together")
	}
	pair, err := tls.LoadX509KeyPair(cc, ck)
	if err != nil {
		return fmt.Errorf("loading client cert/key (+cert/+key): %v", err)
	}
	cfg.Certificates = []tls.Certificate{pair}
	return nil
}

// serverVerifyConfig is how the server's certificate is verified: with +pin or
// +cafile through xfr.ClientTLSConfig, with +tlsa against its TLSA RRset
// (daneTLSConfig), and with none of them not at all, with a warning.
func (r *run) serverVerifyConfig(ctx context.Context) (*tls.Config, error) {
	options := r.options
	server := options["server"]
	port := options["port"]

	nVerify := 0
	if options["tlsa"] == "true" {
		nVerify++
	}
	if options["pins"] != "" {
		nVerify++
	}
	if options["cafile"] != "" {
		nVerify++
	}
	switch nVerify {
	case 0:
		fmt.Fprintf(r.errOut, ";; WARNING: server certificate NOT verified; use +tlsa, +pin=<spki-b64> or +cafile=<pem>\n")
		return &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}, nil
	case 1:
	default:
		return nil, fmt.Errorf("choose ONE of +tlsa, +pin=, +cafile=")
	}

	if options["tlsa"] == "true" {
		return r.daneTLSConfig(ctx, server, port)
	}

	peer := xfr.PeerConf{
		Addr:      net.JoinHostPort(server, port),
		Key:       xfr.NOKEY,
		Transport: xfr.TransportDoT,
	}
	if options["pins"] != "" {
		peer.TLSAuth = xfr.TLSAuthPin
		peer.Pins = strings.Split(options["pins"], ",")
	} else {
		peer.TLSAuth = xfr.TLSAuthPKIX
		peer.CAFile = options["cafile"]
		if net.ParseIP(server) != nil {
			// PKIX against an IP literal matches the cert's IP SANs; a
			// verify failure here is usually a missing IP SAN, not a bad CA.
			fmt.Fprintf(r.errOut, ";; note: server %s is an IP literal — PKIX will match the certificate's IP SANs (a name-mismatch failure usually means the cert lacks this IP SAN)\n", server)
		}
	}
	return xfr.ClientTLSConfig(peer, nil, nil, nil)
}

// daneTLSConfig implements +tlsa: fetch and chain-validate (from the root
// trust anchors, via the system resolver) the TLSA RRset at
// _<port>._<proto>.<server> (daneTLSAOwner: _udp for +doq and +h3, _tcp
// otherwise), then pin the TLS handshake to it. Fails closed when
// the chain is not provably secure. The lookup goes through the system
// resolver rather than @server because @server is typically the
// authoritative primary being transferred from, not a recursive.
//
// -4/-6 applies to that lookup too: the resolver is the first
// nameserver of the family and the queries to it stay on the family. A -6 run
// that sent its TLSA lookups over IPv4 would not be IPv6-only.
func (r *run) daneTLSConfig(ctx context.Context, server, port string) (*tls.Config, error) {
	if net.ParseIP(server) != nil {
		return nil, fmt.Errorf("+tlsa needs a server NAME for the TLSA base; got IP literal %s (use +pin= or +cafile=)", server)
	}
	resolver, err := r.systemResolver()
	if err != nil {
		return nil, fmt.Errorf("+tlsa: cannot determine system resolver: %v", err)
	}
	client := r.tlsaClient
	if client == nil {
		client = r.newClient(core.TransportDo53, "53", nil, append(timeoutOptions(r.options), familyOptions(r.family)...)...)
	}
	dss, taSource := r.loadChaserAnchors()
	chaser := NewChaser(client, resolver, dss)
	chaser.TrustAnchorSource = taSource
	owner := daneTLSAOwner(r.options, server, port)
	res, err := chaser.Chase(ctx, owner, dns.TypeTLSA)
	if err != nil {
		return nil, fmt.Errorf("+tlsa: TLSA chase for %s failed: %w", owner, err)
	}
	if res.Status != ChainStatusSecure || res.Leaf.RRset == nil || len(res.Leaf.RRset.RRs) == 0 {
		return nil, fmt.Errorf("+tlsa: TLSA RRset for %s is not provably secure; refusing (fail closed)", owner)
	}
	tlsaRRs := res.Leaf.RRset.RRs
	if r.Verbose {
		for _, rr := range tlsaRRs {
			fmt.Fprintf(r.errOut, ";; validated TLSA: %s\n", rr.String())
		}
	}
	return &tls.Config{
		ServerName: server,
		MinVersion: tls.VersionTLS13,
		NextProtos: []string{"dot"},
		// DANE-EE replaces PKIX chain building; VerifyConnection is the gate.
		InsecureSkipVerify: true,
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return fmt.Errorf("server presented no certificate")
			}
			for _, rr := range tlsaRRs {
				if tlsa, ok := rr.(*dns.TLSA); ok {
					if err := xfr.VerifyCertAgainstTlsaRR(tlsa, cs.PeerCertificates[0]); err == nil {
						return nil
					}
				}
			}
			return fmt.Errorf("no validated TLSA record at %s matches the server certificate", owner)
		},
	}, nil
}

// loadChaserAnchors resolves DS trust anchors via the standard priority
// chain (--trust-anchor flag -> ImrConfig, if given -> compiled-in). Some TA files
// (autotrust / RFC 5011 managed) hold DNSKEY records rather than DS; each
// KSK DNSKEY is converted to its SHA-256 DS equivalent so the chaser, which
// keys off DS, can anchor the root regardless of file format.
//
// It also returns where the anchors came from, with their count, which the
// chase prints: the fallback to the compiled-in root anchors is otherwise
// invisible, and a chase run with other anchors than the operator meant
// reports a verdict that looks like any other.
func (r *run) loadChaserAnchors() ([]*dns.DS, string) {
	// Not gated on --verbose. Every message on this path means an anchor the
	// operator configured is NOT being used -- a stale key spelling, an
	// unreadable file, an RR that would not parse. The chase still produces a
	// verdict afterwards, and a verdict reached with the wrong anchors is the
	// one failure a user cannot spot from the output.
	taLogf := func(format string, args ...any) {
		fmt.Fprintf(r.errOut, ";; "+format+"\n", args...)
	}
	dss, keys, taSource := LoadDefaultTrustAnchors(r.TrustAnchorFile, r.ImrConfig, taLogf)
	for _, k := range keys {
		if k.Flags&dns.SEP == 0 {
			continue
		}
		if ds := k.ToDS(dns.SHA256); ds != nil {
			dss = append(dss, ds)
		}
	}
	if r.Verbose {
		fmt.Fprintf(r.errOut, ";; trust anchor source: %s (%d DS records, %d DNSKEYs)\n", taSource, len(dss), len(keys))
	}
	return dss, fmt.Sprintf("%s (%d DS)", taSource, len(dss))
}

// showServerPin implements +showpin: connect over TLS (unverified — this IS
// the bootstrap step), print the server certificate's SPKI SHA-256 pin,
// which it returns, and the equivalent TLSA 3-1-1 record. A plain-Do53 transport
// implies DoT on port 853. The connection is the one the transport makes
// (pinDial): QUIC for DoQ and for DoH over HTTP/3, TCP otherwise.
func (r *run) showServerPin(ctx context.Context) (string, error) {
	options := r.options
	server := options["server"]
	port := options["port"]
	if PlainDo53(options["transport"]) {
		port = "853"
		fmt.Fprintf(r.errOut, ";; +showpin: assuming DoT on port %s (use +dot with -p to override)\n", port)
	}
	addr := net.JoinHostPort(server, port)
	certs, err := fetchServerCerts(ctx, options, r.family, &tls.Config{ServerName: server, InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}, addr)
	if err != nil {
		return "", r.fail(fmt.Errorf("cannot fetch server certificate from %s: %w", addr, err))
	}
	if len(certs) == 0 {
		return "", r.fail(fmt.Errorf("%s presented no certificate", addr))
	}
	leaf := certs[0]
	fmt.Fprintf(r.out, ";; server:  %s\n", addr)
	fmt.Fprintf(r.out, ";; subject: %s\n", leaf.Subject)
	pin := xfr.SPKISHA256(leaf)
	fmt.Fprintf(r.out, ";; SPKI pin (for pins: / +pin=): %s\n", pin)
	if portNum, perr := strconv.ParseUint(port, 10, 16); perr == nil {
		if tlsa, terr := showpinTLSA(options, server, uint16(portNum), leaf); terr == nil {
			fmt.Fprintf(r.out, ";; TLSA:    %s\n", tlsa.String())
		}
	}
	return pin, nil
}

// showpinTLSA is the TLSA 3-1-1 record for leaf at the service +showpin
// reached, under the owner +tlsa looks up (tlsaProto).
func showpinTLSA(options map[string]string, server string, port uint16, leaf *x509.Certificate) (*dns.TLSA, error) {
	return xfr.NewTlsaRRProto(dns.Fqdn(server), port, tlsaProto(options), leaf)
}

// tlsaProto is the protocol label of the TLSA owner for the service the
// transport in options reaches: "udp" over QUIC (DoQ, and DoH over HTTP/3:
// pinDial), as a DoQ client looks up _853._udp.<server>, and "tcp"
// otherwise. +showpin prints the record there, and +tlsa looks it up there.
func tlsaProto(options map[string]string) string {
	if overQUIC, _ := pinDial(options); overQUIC {
		return "udp"
	}
	return "tcp"
}

// daneTLSAOwner is the owner +tlsa looks up for server and port:
// _<port>._<tlsaProto>.<server>.
func daneTLSAOwner(options map[string]string, server, port string) string {
	return fmt.Sprintf("_%s._%s.%s", port, tlsaProto(options), dns.Fqdn(server))
}

// pinDial is how +showpin reaches the server: over QUIC or TCP, and with
// the ALPN the transport's listener expects. A server whose listener offers
// other protocols refuses the handshake (Go's does), so DoH is offered h2
// and http/1.1, not dot, and DoQ and DoH over HTTP/3 (+h3) go over QUIC: a
// service on UDP alone has no TCP listener to fetch the certificate from.
func pinDial(options map[string]string) (overQUIC bool, alpn []string) {
	t, _ := core.StringToTransport(options["transport"])
	switch {
	case t == core.TransportDoH && options["h3"] == "true":
		return true, []string{http3.NextProtoH3}
	case t == core.TransportDoQ:
		return true, []string{"doq"}
	case t == core.TransportDoH:
		return false, []string{"h2", "http/1.1"}
	}
	return false, []string{"dot"}
}

// fetchServerCerts is the certificates server presents at addr, reached as
// pinDial says, under -4/-6 when given. Verified only as cfg says: +showpin
// is the step that learns what to pin, and does not verify.
func fetchServerCerts(ctx context.Context, options map[string]string, fam core.AddrFamily, cfg *tls.Config, addr string) ([]*x509.Certificate, error) {
	overQUIC, alpn := pinDial(options)
	cfg.NextProtos = alpn
	wait := 5 * time.Second
	if n, err := strconv.Atoi(options["timeout"]); err == nil && n > 0 {
		wait = time.Duration(n) * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	if !overQUIC {
		// "tcp4" / "tcp6" under -4 / -6, "tcp" otherwise.
		d := tls.Dialer{NetDialer: core.Dialer(0), Config: cfg}
		conn, err := d.DialContext(ctx, fam.Network("tcp"), addr)
		if err != nil {
			return nil, err
		}
		defer conn.Close()
		return conn.(*tls.Conn).ConnectionState().PeerCertificates, nil
	}
	network := fam.Network("udp")
	raddr, err := core.ResolveQUIC(ctx, fam, addr)
	if err != nil {
		return nil, err
	}
	pc, err := net.ListenUDP(network, nil)
	if err != nil {
		return nil, err
	}
	defer pc.Close()
	cfg.MinVersion = tls.VersionTLS13 // all that QUIC has
	conn, err := quic.Dial(ctx, pc, raddr, cfg, nil)
	if err != nil {
		return nil, err
	}
	defer conn.CloseWithError(0, "")
	return conn.ConnectionState().TLS.PeerCertificates, nil
}
