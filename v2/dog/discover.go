/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package dog

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	core "github.com/johanix/tdns/v2/core"
	"github.com/johanix/tdns/v2/core/discovery"
	"github.com/miekg/dns"
)

// discoverTransports are the values +discover= takes, the transports
// discovery can find, and the transport dog then queries over. tcp is not
// among them: a signal's tcp weight caps only the TCP a client chooses to
// start, and discovery never draws it.
var discoverTransports = map[string]string{
	discovery.KindUDP: "Do53",
	discovery.KindDoT: "DoT",
	discovery.KindDoQ: "DoQ",
	discovery.KindDoH: "DoH",
}

// The other values +discover= takes: h3 is doh over HTTP/3, at an endpoint
// whose signal offers h3; list asks the server only, prints what it says
// about itself, and sends no query.
const (
	discoverH3   = "h3"
	discoverList = "list"
)

// checkDiscoverOptions refuses what +discover cannot be combined with. It
// picks the transport, so a transport given another way, by an option or a
// URL scheme (udp:// too), is refused rather than silently overridden; it
// verifies by RFC 9462, or with +tlsa by the TLSA record of the name @server
// was given by, so +pin= is refused; and it is for the plain query path only.
func checkDiscoverOptions(options map[string]string, rrtype uint16) error {
	_, disc := options["discover"]
	if !disc {
		if options["ddrstrict"] == "true" {
			return fmt.Errorf("+ddrstrict needs +discover")
		}
		return nil
	}
	if s := options["urlscheme"]; s != "" {
		return fmt.Errorf("+discover picks the transport; give @server without a URL scheme, not %s://", s)
	}
	if options["h3"] == "true" {
		return fmt.Errorf("+discover picks the transport; for DoH over HTTP/3 give +discover=h3, not +h3")
	}
	if t := options["transport"]; t != "" && t != "Do53" {
		return fmt.Errorf("+discover picks the transport; give it as +discover=<transport>, not as %s", t)
	}
	if options["pins"] != "" {
		return fmt.Errorf("+discover judges a resolver's endpoints by RFC 9462; not with +pin=")
	}
	tlsa := options["tlsa"] == "true"
	switch {
	case tlsa && net.ParseIP(options["server"]) != nil:
		// A name from the answer would not do: whoever forged the answer
		// can name a zone of their own, with a TLSA record that validates.
		return fmt.Errorf("+discover with +tlsa needs @server by NAME, not the address %s", options["server"])
	case tlsa && options["cafile"] != "":
		return fmt.Errorf("+discover: choose ONE of +tlsa, +cafile=")
	case tlsa && options["ddrstrict"] == "true":
		return fmt.Errorf("+ddrstrict is about RFC 9462; not with +discover +tlsa, which refuses what the TLSA record does not verify")
	case options["sigchase"] == "true":
		return fmt.Errorf("+discover is not for +sigchase")
	case options["showpin"] == "true":
		return fmt.Errorf("+discover is not for +showpin")
	case options["opcode"] != "" && options["opcode"] != "QUERY":
		return fmt.Errorf("+discover is for queries, not %s", options["opcode"])
	}
	if rrtype == dns.TypeAXFR || rrtype == dns.TypeIXFR {
		return fmt.Errorf("+discover is not for zone transfers")
	}
	return nil
}

// discover is +discover: it asks options["server"], on options["port"],
// which transports it offers, and prints what it found. With a query to send
// it then points options at the endpoint it chose (chooseEndpoint). What it
// found is returned beside an error in that last step too.
func (r *run) discover(ctx context.Context, sendQuery bool) (*discovery.Result, error) {
	options := r.options
	server := options["server"]
	tlsa := options["tlsa"] == "true"
	if tlsa && !sendQuery {
		return nil, fmt.Errorf("+discover with +tlsa verifies the endpoint a query goes over; give a name to query")
	}
	port, err := strconv.Atoi(options["port"])
	if err != nil {
		return nil, fmt.Errorf("port %q is not valid: %v", options["port"], err)
	}
	cfg := discovery.Config{
		Port:       port,
		Family:     r.family,
		Strict:     options["ddrstrict"] == "true",
		StrictFlag: "+ddrstrict",
		NoNameHint: "give @server by name",
		List:       options["discover"] == discoverList,
	}
	if cfg.List && sendQuery {
		return nil, fmt.Errorf("+discover=list sends no query; leave out the name and -x")
	}
	if r.Resolver != "" {
		cfg.SystemResolver = func() string {
			resolver, err := r.systemResolver()
			if err != nil {
				return ""
			}
			return net.JoinHostPort(resolver, "53")
		}
	}
	// +time= bounds each answer and each verdict handshake alike.
	if n, err := strconv.Atoi(options["timeout"]); err == nil && n > 0 {
		cfg.Timeout = time.Duration(n) * time.Second
		cfg.DialTimeout = cfg.Timeout
	}
	// +cafile= gives the roots a resolver's endpoints are verified against
	// for the verdict. The query's own connection is then pinned to what
	// was verified (applyEndpoint), so the option is used up here.
	if f := options["cafile"]; f != "" {
		if cfg.RootCAs, err = loadCAFile(f); err != nil {
			return nil, err
		}
		delete(options, "cafile")
	}
	res, err := discovery.Discover(ctx, server, cfg)
	if err != nil {
		return nil, fmt.Errorf("discover %s: %w", server, err)
	}
	if !sendQuery {
		printReport(r.out, res)
		return res, nil
	}
	want := options["discover"]
	e, err := chooseEndpoint(res, want)
	if err == nil && tlsa {
		err = r.verifyByTLSA(ctx, res, &e, server, want == discoverH3)
	}
	printReport(r.out, res)
	if err != nil {
		return res, err
	}
	return res, r.applyEndpoint(e, want == discoverH3)
}

// verifyByTLSA checks the certificate at e against the validated TLSA RRset
// of server, the name the user gave, for e's port and transport. When it
// matches, e is verified, in res too, and applyEndpoint pins the query's
// connection to that certificate.
func (r *run) verifyByTLSA(ctx context.Context, res *discovery.Result, e *discovery.Endpoint, server string, h3 bool) error {
	if e.Transport == discovery.KindUDP {
		return fmt.Errorf("+tlsa needs an encrypted endpoint, and discovery chose udp")
	}
	r.options["transport"] = discoverTransports[e.Transport]
	if h3 {
		r.options["h3"] = "true"
	}
	port := strconv.Itoa(e.Port)
	cfg, err := r.daneTLSConfig(ctx, server, port)
	if err == nil {
		err = attachClientCert(cfg, r.options)
	}
	if err != nil {
		return err
	}
	name := strings.TrimSuffix(server, ".")
	cfg.ServerName, cfg.MinVersion = name, tls.VersionTLS12
	certs, err := fetchServerCerts(ctx, r.options, r.family, cfg, e.Addr())
	if err != nil {
		return fmt.Errorf("+tlsa: %s %s: %w", e.Transport, e.Addr(), err)
	}
	if e.HTTPHost == e.SNI { // not the address that DDR has there
		e.HTTPHost = name
	}
	e.SNI, e.Leaf, e.Verdict = name, certs[0], discovery.Verified
	e.Note = "TLSA " + daneTLSAOwner(r.options, server, port)
	for i, o := range res.Endpoints {
		if o.Transport == e.Transport && o.Addr() == e.Addr() && slices.Equal(o.HTTP, e.HTTP) {
			o.SNI, o.HTTPHost, o.Leaf, o.Verdict, o.Note = e.SNI, e.HTTPHost, e.Leaf, e.Verdict, e.Note
			res.Endpoints[i] = o
		}
	}
	return nil
}

// printReport writes what discovery found as dig comments: each line of the
// report behind ";; ".
func printReport(w io.Writer, res *discovery.Result) {
	var b strings.Builder
	res.Print(&b)
	for _, line := range strings.Split(strings.TrimSuffix(b.String(), "\n"), "\n") {
		fmt.Fprintln(w, ";; "+line)
	}
}

func loadCAFile(path string) (*x509.CertPool, error) {
	pem, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("+cafile: %v", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("+cafile: no certificate in %s", path)
	}
	return pool, nil
}

// chooseEndpoint picks the endpoint the query goes over, among those
// discovery says may be used: with +discover=<transport> the first of that
// transport, and with +discover=h3 the first doh endpoint that offers h3; with bare +discover the encrypted one with the largest share,
// the first of those on a tie, which is the signal's own order; and with no
// encrypted one, the first, which is udp.
func chooseEndpoint(res *discovery.Result, want string) (discovery.Endpoint, error) {
	eps := res.Usable()
	if want == discoverH3 {
		for _, e := range eps {
			if e.Transport == discovery.KindDoH && slices.Contains(e.HTTP, "h3") {
				return e, nil
			}
		}
		return discovery.Endpoint{}, fmt.Errorf("discovery found no usable doh endpoint that offers h3")
	}
	if want != "" && want != "any" {
		for _, e := range eps {
			if e.Transport == want {
				return e, nil
			}
		}
		if want == discovery.KindUDP && res.Type == discovery.Resolver {
			return discovery.Endpoint{}, fmt.Errorf("a resolver's signal names no udp endpoint; leave out +discover to query it over udp")
		}
		return discovery.Endpoint{}, fmt.Errorf("discovery found no usable %s endpoint", want)
	}
	best := -1
	for i, e := range eps {
		if e.Transport == discovery.KindUDP || e.Transport == discovery.KindTCP {
			continue
		}
		if best < 0 || e.Share > eps[best].Share {
			best = i
		}
	}
	switch {
	case best >= 0:
		return eps[best], nil
	case len(eps) > 0:
		return eps[0], nil
	}
	return discovery.Endpoint{}, fmt.Errorf("discovery found nothing usable")
}

// applyEndpoint points the query at e: its address, port and transport, and
// for an encrypted one the TLS name it was found with. A verified endpoint's
// connection is pinned to the certificate the verdict was made on, so that
// the verdict holds for the connection the query goes over; any other is not
// verified, and dog says so, as it does for any unverified server. With h3
// the query goes over HTTP/3, as with +h3.
func (r *run) applyEndpoint(e discovery.Endpoint, h3 bool) error {
	options := r.options
	options["server"] = e.IP.String()
	options["port"] = strconv.Itoa(e.Port)
	options["transport"] = discoverTransports[e.Transport]
	over := e.Transport
	if h3 {
		options["h3"] = "true"
		over += "/h3"
	}
	line := ";; query over " + over + " " + e.Addr()
	if e.Verdict != "" {
		line += " (" + string(e.Verdict) + ")"
	}
	fmt.Fprintln(r.out, line)
	if e.Transport == discovery.KindUDP {
		return nil
	}
	cfg := &tls.Config{ServerName: e.SNI, MinVersion: tls.VersionTLS12,
		InsecureSkipVerify: true}
	if cfg.ServerName == "" {
		cfg.ServerName = e.IP.String()
	}
	switch e.Transport {
	case discovery.KindDoT:
		cfg.NextProtos = []string{"dot"}
	case discovery.KindDoQ:
		cfg.NextProtos = []string{"doq"}
	}
	if e.Verdict == discovery.Verified && e.Leaf != nil {
		leaf := e.Leaf.Raw
		cfg.VerifyConnection = func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 ||
				!bytes.Equal(cs.PeerCertificates[0].Raw, leaf) {
				return fmt.Errorf("not the certificate discovery verified")
			}
			return nil
		}
	} else {
		why := "an auth server's endpoint"
		if e.Verdict != "" {
			why = string(e.Verdict)
		}
		fmt.Fprintf(r.errOut, ";; WARNING: server certificate NOT verified (%s)\n", why)
	}
	if err := attachClientCert(cfg, options); err != nil {
		return err
	}
	r.discoveredTLS = cfg
	if e.Transport == discovery.KindDoH {
		options["dohpath"] = e.DoHPath // for the SERVER line
		r.discoveredOpts = append(r.discoveredOpts, core.WithDoHTemplate(e.DoHPath))
		if e.HTTPHost != "" {
			r.discoveredOpts = append(r.discoveredOpts,
				core.WithDoHHost(dohHost(e.HTTPHost, e.Port)))
		}
	}
	return nil
}

// dohHost is the Host of a DoH request to host on port: the port left out
// when it is 443, and an IPv6 address bracketed.
func dohHost(host string, port int) string {
	if port == 443 {
		if strings.Contains(host, ":") {
			return "[" + host + "]"
		}
		return host
	}
	return net.JoinHostPort(host, strconv.Itoa(port))
}
