/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package discovery

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"strconv"
	"strings"

	core "github.com/johanix/tdns/v2/core"
	"github.com/quic-go/quic-go"
)

// Verdict is what discovery says of a resolver's endpoint (RFC 9462).
type Verdict string

const (
	Verified      Verdict = "verified"      // RFC 9462 section 4.2 or 5
	Opportunistic Verdict = "opportunistic" // RFC 9462 section 4.3
	Unverified    Verdict = "unverified"
)

// Judgement says how a resolver's endpoints are judged.
type Judgement string

const (
	ByAddress Judgement = "address" // found through resolver.arpa
	ByName    Judgement = "name"    // found through _dns.<name>
)

// ddrVerdict judges an endpoint discovered through resolver.arpa at
// resolverIP. Verified (RFC 9462 section 4.2): the certificate chain verifies
// and the certificate names resolverIP in an iPAddress subjectAltName.
// Opportunistic (section 4.3): resolverIP is private or local, and the
// endpoint is at that same address. Otherwise unverified.
func ddrVerdict(chainOK bool, leaf *x509.Certificate, resolverIP, endpointIP net.IP) Verdict {
	if chainOK && leaf != nil {
		for _, ip := range leaf.IPAddresses {
			if ip.Equal(resolverIP) {
				return Verified
			}
		}
	}
	if isPrivateOrLocal(resolverIP) && endpointIP.Equal(resolverIP) {
		return Opportunistic
	}
	return Unverified
}

// nameVerdict judges an endpoint of a resolver given by name and found
// through _dns.<name> (RFC 9462 section 5): verified when the certificate
// chain verifies and the certificate holds name in a dNSName subjectAltName
// (a wildcard that covers it counts), else unverified.
func nameVerdict(chainOK bool, leaf *x509.Certificate, name string) Verdict {
	name = strings.TrimSuffix(name, ".")
	if chainOK && leaf != nil && name != "" && net.ParseIP(name) == nil &&
		leaf.VerifyHostname(name) == nil {
		return Verified
	}
	return Unverified
}

func isPrivateOrLocal(ip net.IP) bool {
	return ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast()
}

// judge handshakes with a resolver's endpoint and sets its verdict: by
// address (ddrVerdict) or by name (nameVerdict). The handshake is not a
// query, and is not paced. The chain is verified against cfg.RootCAs, the
// system roots when nil.
func (r *run) judge(ctx context.Context, e *Endpoint) {
	how, resolverIP, name := r.res.JudgedBy, r.res.Addrs[0], r.res.Name
	verdict := func(chainOK bool, leaf *x509.Certificate) Verdict {
		if how == ByName {
			return nameVerdict(chainOK, leaf, name)
		}
		return ddrVerdict(chainOK, leaf, resolverIP, e.IP)
	}
	certs, err := r.peerCerts(ctx, e)
	if err != nil {
		e.Verdict = verdict(false, nil)
		e.Note = "handshake: " + err.Error()
		return
	}
	if len(certs) == 0 {
		e.Verdict = verdict(false, nil)
		return
	}
	e.Leaf = certs[0]
	inter := x509.NewCertPool()
	for _, c := range certs[1:] {
		inter.AddCert(c)
	}
	_, verr := certs[0].Verify(x509.VerifyOptions{Intermediates: inter,
		Roots: r.cfg.RootCAs})
	chainOK := verr == nil
	if verr != nil {
		e.Note = "chain: " + verr.Error()
	}
	e.Verdict = verdict(chainOK, certs[0])
	if chainOK && e.Verdict != Verified {
		if how == ByName {
			e.Note = "no dNSName SAN " + name
		} else {
			e.Note = "no iPAddress SAN " + resolverIP.String()
		}
	}
}

// peerCerts handshakes with e, verifying nothing, and returns the chain the
// server sent.
func (r *run) peerCerts(ctx context.Context, e *Endpoint) ([]*x509.Certificate, error) {
	addr := net.JoinHostPort(e.IP.String(), strconv.Itoa(e.Port))
	sni := e.SNI
	if sni == "" {
		sni = e.IP.String()
	}
	cfg := &tls.Config{ServerName: sni, InsecureSkipVerify: true}
	ctx, cancel := context.WithTimeout(ctx, r.cfg.dialTimeout())
	defer cancel()
	switch e.Transport {
	case KindDoQ:
		cfg.NextProtos = []string{"doq"}
		raddr, err := core.ResolveQUIC(ctx, core.FamilyAny, addr)
		if err != nil {
			return nil, err
		}
		conn, err := quic.DialAddr(ctx, raddr.String(), cfg, nil)
		if err != nil {
			return nil, err
		}
		defer conn.CloseWithError(0, "")
		return conn.ConnectionState().TLS.PeerCertificates, nil
	case KindDoH:
		cfg.NextProtos = []string{"h2", "http/1.1"}
	default:
		cfg.NextProtos = []string{"dot"}
	}
	d := &tls.Dialer{NetDialer: core.Dialer(0), Config: cfg}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	return conn.(*tls.Conn).ConnectionState().PeerCertificates, nil
}
