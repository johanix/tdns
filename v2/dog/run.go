/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package dog

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	core "github.com/johanix/tdns/v2/core"
	"github.com/johanix/tdns/v2/core/discovery"
	edns0 "github.com/johanix/tdns/v2/edns0"
	"github.com/miekg/dns"
)

// Request is one run of dog: what the command line says.
type Request struct {
	// Args are the arguments dog takes in any order: @server or a server
	// URL, names, a type, IXFR=serial and +options.
	Args    []string
	Reverse []string // -x: addresses to look up the names of
	Port    string   // -p: overrides any other port; "" if not given

	Short              bool   // --short, as +short
	IPv4Only, IPv6Only bool   // -4, -6
	TrustAnchorFile    string // -k
	TsigKey            string // -y: [algorithm:]name:secret
	Verbose, Debug     bool   // -v, -d

	// Resolver is the IP address of the system's resolver, for a caller on a
	// system without /etc/resolv.conf, which is where dog looks when it is
	// "". It is asked when Args name no server, and by +tlsa and +discover
	// beside the server.
	Resolver string
}

// Query is one question: the name, and the type to ask for.
type Query struct {
	Name string
	Type uint16
}

// Result is what came of one query. A zone transfer leaves neither a Msg nor
// a Chain: its records are only printed. +showpin, and +discover without a
// name, send no query: their one Result has the Pin or the Discovery only.
type Result struct {
	Query      Query
	Msg        *dns.Msg     // the response
	Chain      *ChainResult // with +sigchase, instead of Msg
	Elapsed    time.Duration
	Server     string // as asked for, or as +discover chose it
	RemoteAddr string // the ip:port that answered, if known
	Transport  string // Do53, Do53-TCP, DoT, DoH or DoQ

	Discovery *discovery.Result // what +discover found
	Pin       string            // +showpin: the server's pin, as +pin= takes it
}

// run is a Request being run.
type run struct {
	Request
	out, errOut io.Writer
	options     map[string]string
	family      core.AddrFamily

	// What +discover chose for the query path: the TLS config for the
	// endpoint, and the client options it needs (the DoH path and Host). Both
	// nil when +discover is not in use, or chose udp.
	discoveredTLS  *tls.Config
	discoveredOpts []core.DNSClientOption
}

// Run does what the request asks and writes what dog prints to out and
// errOut, its standard output and standard error. An error has been written
// there too when Run returns it, and ends the run: the results are those of
// the queries before it. A cancelled ctx stops the run.
func (rq Request) Run(ctx context.Context, out, errOut io.Writer) ([]Result, error) {
	r := &run{Request: rq, out: out, errOut: errOut, options: map[string]string{}}
	return r.do(ctx)
}

// fail reports err on errOut, and failOut on out.
func (r *run) fail(err error) error {
	fmt.Fprintf(r.errOut, "Error: %v\n", err)
	return err
}

func (r *run) failOut(err error) error {
	fmt.Fprintf(r.out, "Error: %v\n", err)
	return err
}

func (r *run) do(ctx context.Context) ([]Result, error) {
	var names []string
	var rrtype uint16
	var serial uint32
	var err error

	for _, arg := range r.Args {
		if strings.HasPrefix(arg, "@") || strings.Contains(arg, "://") {
			if r.options, err = ParseServer(strings.TrimPrefix(arg, "@"), r.options); err != nil {
				return nil, r.failOut(err)
			}
			continue
		}

		ucarg := strings.ToUpper(arg)
		if t, exist := dns.StringToType[ucarg]; exist {
			rrtype = t
			continue
		}

		if serialstr, ok := strings.CutPrefix(ucarg, "IXFR="); ok {
			n, err := strconv.Atoi(serialstr)
			if err != nil {
				return nil, r.fail(err)
			}
			serial = uint32(n)
			rrtype = dns.TypeIXFR // Set rrtype so the later switch on rrtype triggers IXFR logic
			fmt.Fprintf(r.out, "RRtype is IXFR, using base serial %d\n", serial)
			continue
		}

		if strings.HasPrefix(ucarg, "+") {
			if r.options, err = ProcessOptions(r.options, ucarg, arg); err != nil {
				return nil, r.failOut(err)
			}
			continue
		}

		names = append(names, arg)
	}
	options := r.options

	// -x names first, then the names given as they are. Each one keeps
	// the type given on the command line, or defaults by kind.
	queries, err := buildQueries(r.Reverse, names, rrtype)
	if err != nil {
		return nil, r.fail(err)
	}

	// +SHORT and --short: either source enables short mode.
	if options["short"] == "true" {
		r.Short = true
	}

	if _, exists := options["transport"]; !exists {
		options["transport"] = "Do53"
	}

	// -4 / -6: one family for every connection this run makes. Stored in
	// the option map too, for the code that is only handed the map.
	if r.family, err = addrFamilyFromFlags(r.IPv4Only, r.IPv6Only); err != nil {
		return nil, r.fail(err)
	}
	if r.family != core.FamilyAny {
		options[core.OptionAddrFamily] = r.family.Suffix()
	}

	// Discovery and -4/-6 take an address only, without brackets or a port.
	if r.Resolver != "" {
		if _, err := netip.ParseAddr(r.Resolver); err != nil {
			return nil, r.fail(fmt.Errorf("the system's resolver %q is not an IP address", r.Resolver))
		}
	}

	if options["server"] == "" {
		// With -4/-6 the default server is the first nameserver of that
		// family: dig does the same with its resolv.conf list.
		server, err := r.systemResolver()
		if err != nil {
			fmt.Fprintln(r.out, err)
			return nil, err
		}
		options["server"] = server
	}
	if err := checkServerFamily(r.family, options["server"]); err != nil {
		return nil, r.fail(err)
	}

	if r.Port != "" {
		options["port"] = r.Port
	}
	if options["port"] == "" {
		options["port"] = defaultPorts[options["transport"]]
		if options["port"] == "" {
			return nil, r.failOut(fmt.Errorf("port for transport %s not specified", options["transport"]))
		}
	}

	// Warn if strict privacy was requested over an unencrypted hop to the
	// resolver itself. Opportunistic gets no warning: accepting cleartext
	// is precisely what it asked for.
	// TODO: Once resolver supports encrypted transports, change this to hard fail
	_, discover := options["discover"]
	if !discover {
		transport, err := core.StringToTransport(options["transport"])
		if err != nil {
			return nil, r.failOut(fmt.Errorf("invalid transport %s: %v", options["transport"], err))
		}
		r.warnCleartext(transport)
	}

	if _, err = strconv.Atoi(options["port"]); err != nil {
		return nil, r.failOut(fmt.Errorf("port %q is not valid: %v", options["port"], err))
	}

	if options["opcode"] == "" {
		options["opcode"] = "QUERY"
	}

	if r.Debug {
		fmt.Fprintf(r.out, "*** Will send %s to server %s using transport %s, port %s\n",
			options["opcode"], options["server"], options["transport"], options["port"])
	}

	// +discover asks the server which transports it offers. With no
	// qname it prints that and is done; with one, it points the options
	// at the endpoint it chose, and the query goes there.
	if err := checkDiscoverOptions(options, rrtype); err != nil {
		return nil, r.fail(err)
	}
	var discovered *discovery.Result
	if discover {
		// A query is a name or an -x address.
		if discovered, err = r.discover(ctx, len(queries) > 0); err != nil {
			err = r.fail(err)
		}
		if err != nil || len(queries) == 0 {
			if discovered == nil {
				return nil, err
			}
			return []Result{{Discovery: discovered}}, err
		}
	}

	// +showpin needs no qname: connect, print the server cert's SPKI pin
	// (and TLSA 3-1-1 record) and exit. Bootstrap helper for pins: config
	// and TLSA publication.
	if options["showpin"] == "true" {
		pin, err := r.showServerPin(ctx)
		if err != nil {
			return nil, err
		}
		return []Result{{Pin: pin}}, nil
	}

	var results []Result
	for _, q := range queries {
		if r.Verbose {
			fmt.Fprintf(r.out, "*** %s for %s IN %s:\n", options["opcode"], q.Name, dns.TypeToString[q.Type])
		}

		var res Result
		var err error
		switch {
		case options["sigchase"] == "true":
			// +sigchase walks the chain against the configured server (which
			// must be a recursive resolver) and prints it, link by link. No
			// normal answer is printed.
			res, err = r.chase(ctx, q)
		case q.Type == dns.TypeAXFR || q.Type == dns.TypeIXFR:
			res, err = r.transfer(ctx, q, serial)
		default:
			res, err = r.query(ctx, q)
		}
		if err != nil {
			if len(results) == 0 && discovered != nil {
				results = []Result{{Discovery: discovered}}
			}
			return results, err
		}
		res.Discovery = discovered
		results = append(results, res)
	}
	return results, nil
}

// systemResolver is the resolver the system uses, of the run's family.
func (r *run) systemResolver() (string, error) {
	if r.Resolver == "" {
		return ParseResolvConfFamily(r.family)
	}
	return r.Resolver, checkServerFamily(r.family, r.Resolver)
}

// warnCleartext warns when strict privacy was asked for and t is not
// encrypted.
func (r *run) warnCleartext(t core.Transport) {
	if level, ok := privacyLevel(r.options); ok && level == edns0.PrivacyStrict && !core.IsEncryptedTransport(t) {
		fmt.Fprintf(r.errOut, "Warning: strict privacy requested but transport %s is unencrypted. This is unsafe and leaks information.\n", r.options["transport"])
	}
}

// showDNSMessageTrace enables outbound/incoming DNS message printouts for
// --verbose and --debug (the latter also prints lower-level parse tracing).
func (r *run) showDNSMessageTrace() bool {
	return r.Verbose || r.Debug
}

// newClient is a client that logs to the run's errOut, as every client of a
// run does, as a dig comment: the log package's logger belongs to the program.
func (r *run) newClient(t core.Transport, port string, tlsConfig *tls.Config, opts ...core.DNSClientOption) *core.DNSClient {
	return core.NewDNSClient(t, port, tlsConfig, append(opts, core.WithLogger(log.New(r.errOut, ";; ", 0)))...)
}

func (r *run) chase(ctx context.Context, q Query) (Result, error) {
	options := r.options
	transport, err := core.StringToTransport(options["transport"])
	if err != nil {
		return Result{}, r.fail(fmt.Errorf("invalid transport %s: %v", options["transport"], err))
	}
	// +time= bounds the chase too. This is the third client dog
	// builds, and it drifted for the same reason the TCP fallback
	// did -- a separate construction site with its own option
	// list. A chain walk is many queries rather than one, so an
	// unbounded chase is the place a timeout matters most.
	//
	// +tries and +adflag do not reach it: retries and the outgoing
	// AD bit are the chaser's own to decide, and neither is
	// reachable from here without changing its API.
	//
	// -4/-6 reaches it for the same reason: every query of the
	// walk goes through this one client.
	client := r.newClient(transport, options["port"], nil, chaserOptions(options, r.family)...)
	defer client.Close()
	dss, taSource := r.loadChaserAnchors()
	chaser := NewChaser(client, options["server"], dss)
	chaser.TrustAnchorSource = taSource
	start := time.Now()
	chain, err := chaser.Chase(ctx, q.Name, q.Type)
	if err != nil {
		return Result{}, r.fail(fmt.Errorf("chase failed: %w", err))
	}
	RenderChain(chain, r.out, options["algchase"] == "true")
	return Result{Query: q, Chain: chain, Elapsed: time.Since(start),
		Server: options["server"], Transport: options["transport"]}, nil
}

// tsigKey is -y, parsed; all empty when it was not given. Base64 secrets
// never contain ':'.
func (r *run) tsigKey() (name, algo, secret string, err error) {
	if r.TsigKey == "" {
		return "", "", "", nil
	}
	return parseTsigFlag(r.TsigKey)
}

func (r *run) transfer(ctx context.Context, q Query, serial uint32) (Result, error) {
	options := r.options
	tsigName, tsigAlgo, tsigSecret, err := r.tsigKey()
	if err != nil {
		return Result{}, r.fail(err)
	}
	upstream := net.JoinHostPort(options["server"], options["port"])
	if err := checkVerifiable(options, "+dot"); err != nil {
		return Result{}, r.fail(err)
	}
	var tlsConfig *tls.Config
	used := "DoT"
	switch {
	case PlainDo53(options["transport"]):
		// nil TLS config: plain TCP, unchanged.
		used = "Do53-TCP"
	case strings.EqualFold(options["transport"], "DoT"):
		if tlsConfig, err = r.buildTLSConfig(ctx); err != nil {
			return Result{}, r.fail(err)
		}
	default:
		err := fmt.Errorf("Zone transfer only supported over Do53/TCP and DoT, not %s", options["transport"])
		fmt.Fprintln(r.out, err)
		return Result{}, err
	}
	start := time.Now()
	if err := ZoneTransferPrint(ctx, r.out, q.Name, upstream, serial, q.Type, options, tsigName, tsigAlgo, tsigSecret, tlsConfig, r.Debug); err != nil {
		return Result{}, err
	}
	return Result{Query: q, Elapsed: time.Since(start),
		Server: options["server"], Transport: used}, nil
}

// checkVerifiable refuses the options that verify or authenticate a TLS
// connection when the transport is plain Do53: ignoring them silently would
// give a false sense of a verified, authenticated answer. use names the
// options that select an encrypted transport.
func checkVerifiable(options map[string]string, use string) error {
	if (verifyFlagsGiven(options) || clientIdentityGiven(options)) && PlainDo53(options["transport"]) {
		return fmt.Errorf("+pin/+cafile/+tlsa/+cert/+key require an encrypted transport (%s); refusing to ignore them over Do53", use)
	}
	return nil
}

// buildMsg is the message the options ask for.
func buildMsg(q Query, options map[string]string) (*dns.Msg, error) {
	m := new(dns.Msg)
	switch options["opcode"] {
	case "NOTIFY":
		m.SetNotify(q.Name)
		m.Question = []dns.Question{{Name: q.Name, Qtype: q.Type, Qclass: dns.ClassINET}}
	case "UPDATE":
		m.SetUpdate(q.Name)
	default:
		m.SetQuestion(q.Name, q.Type)
	}
	if options["cd_bit"] == "true" {
		m.CheckingDisabled = true
	}
	// The AD bit on the OUTGOING query (+adflag / +noadflag).
	// Absent unless asked for: dog's default stays off.
	if v, ok := options["ad_bit"]; ok {
		m.AuthenticatedData = v == "true"
	}
	// RD (+recurse / +norecurse). SetQuestion/SetUpdate leave it
	// set, so only an explicit +norec clears it.
	if v, ok := options["rd_bit"]; ok {
		m.RecursionDesired = v == "true"
	}
	ednsUDPSize, err := EDNSUDPSizeFromMap(options)
	if err != nil {
		return nil, err
	}
	opt := &dns.OPT{
		Hdr: dns.RR_Header{
			Name:   ".",
			Rrtype: dns.TypeOPT,
			Class:  ednsUDPSize, // EDNS UDP payload size (RFC 6891)
			Ttl:    0,           // Extended RCODE and flags
		},
	}
	if options["do_bit"] == "true" {
		// Set DO bit (bit 15)
		opt.Hdr.Ttl |= 1 << 15
	}
	if options["co_bit"] == "true" {
		// Set CO bit (bit 14)
		opt.Hdr.Ttl |= 1 << 14
	}
	if options["de_bit"] == "true" {
		// Set DE bit (bit 13) - Delegation Extension
		opt.Hdr.Ttl |= 1 << 13
	}
	if level, ok := privacyLevel(options); ok {
		if err := edns0.AddPrivacyOption(opt, uint8(level)); err != nil {
			return nil, fmt.Errorf("AddPrivacyOption: %v", err)
		}
	}
	if _, ok := options["oots"]; ok {
		// -03: zero-length OOTS option; presence is opt-in.
		if err := edns0.AddOOTSOption(opt); err != nil {
			return nil, fmt.Errorf("AddOOTSOption: %v", err)
		}
	}
	if erDomain, ok := options["er"]; ok {
		if err := edns0.AddEROption(opt, erDomain); err != nil {
			return nil, fmt.Errorf("AddEROption: %v", err)
		}
	}
	m.Extra = append(m.Extra, opt)
	return m, nil
}

// queryTLSConfig is the TLS config of an ordinary query; nil on plain Do53.
func (r *run) queryTLSConfig(ctx context.Context) (*tls.Config, error) {
	transport := r.options["transport"]
	// The endpoint +discover chose brings its own TLS config.
	if r.discoveredTLS != nil || PlainDo53(transport) {
		return r.discoveredTLS, nil
	}
	tlsConfig, err := r.buildTLSConfig(ctx)
	if err != nil {
		return nil, err
	}
	// ALPN is per-transport; a verifying config assumes DoT.
	switch transport {
	case "DoQ":
		tlsConfig.NextProtos = []string{"doq"}
	case "DoH":
		tlsConfig.NextProtos = nil // http client negotiates
	}
	return tlsConfig, nil
}

func (r *run) query(ctx context.Context, q Query) (Result, error) {
	options := r.options
	tsigName, tsigAlgo, tsigSecret, err := r.tsigKey()
	if err != nil {
		return Result{}, r.fail(err)
	}
	m, err := buildMsg(q, options)
	if err != nil {
		return Result{}, r.failOut(err)
	}

	start := time.Now()
	server := options["server"]

	if err := checkVerifiable(options, "+dot/+doh/+doq"); err != nil {
		return Result{}, r.fail(err)
	}
	tlsConfig, err := r.queryTLSConfig(ctx)
	if err != nil {
		return Result{}, r.fail(err)
	}

	transport := options["transport"]
	forceTCP := strings.EqualFold(transport, "Do53-TCP") || strings.EqualFold(transport, "tcp")
	t, err := core.StringToTransport(transport)
	if err != nil {
		return Result{}, r.fail(err)
	}
	var clientOpts []core.DNSClientOption
	if t == core.TransportDo53 {
		if forceTCP {
			clientOpts = append(clientOpts, core.WithForceTCP())
			options["transport"] = "Do53-TCP"
		} else {
			clientOpts = append(clientOpts, core.WithDisableFallback())
			options["transport"] = "do53"
		}
	}
	r.warnCleartext(t)

	// TSIG-sign the query (dig -y). Only the miekg-client transports
	// (Do53/Do53-TCP/DoT) have a TSIG path here; warn otherwise. The
	// option is reused on the TCP-fallback client below so a
	// truncated, retried query stays signed and verifiable.
	var tsigOpt core.DNSClientOption
	if r.TsigKey != "" {
		switch t {
		case core.TransportDo53, core.TransportDo53TCP, core.TransportDoT:
			m.SetTsig(dns.Fqdn(tsigName), tsigAlgo, 300, time.Now().Unix())
			tsigOpt = core.WithTsigSecret(tsigName, tsigSecret)
			clientOpts = append(clientOpts, tsigOpt)
		default:
			fmt.Fprintf(r.errOut, "Warning: -y (TSIG) is only supported on Do53/Do53-TCP/DoT; not signing over %s\n", transport)
		}
	}

	if r.showDNSMessageTrace() {
		fmt.Fprintln(r.out, "*** Outbound DNS message:")
		s := m.String()
		fmt.Fprint(r.out, s)
		if !strings.HasSuffix(s, "\n") {
			fmt.Fprintln(r.out)
		}
	}

	// +time=: bound each attempt. Without this the client's own
	// default applies and there is no way to shorten it from the
	// command line.
	clientOpts = append(clientOpts, timeoutOptions(options)...)
	// -4/-6, likewise applied again to the TCP retry below.
	clientOpts = append(clientOpts, familyOptions(r.family)...)
	clientOpts = append(clientOpts, dohPathOptions(options)...)
	clientOpts = append(clientOpts, h3Options(options)...)
	// The DoH path and Host of the endpoint +discover chose.
	// +discover is refused next to a URL, so it never meets a
	// URL's path.
	clientOpts = append(clientOpts, r.discoveredOpts...)
	client := r.newClient(t, options["port"], tlsConfig, clientOpts...)
	defer client.Close()

	res, xres, err := r.exchangeWithTries(ctx, client, m, server)
	if err == nil && res != nil && res.Truncated && t == core.TransportDo53 && !forceTCP {
		// Warn if strict privacy was requested and we are falling
		// back to unencrypted TCP.
		// TODO: Once resolver supports encrypted transports, change this to hard fail
		if level, ok := privacyLevel(options); ok && level == edns0.PrivacyStrict {
			fmt.Fprintf(r.errOut, "Warning: strict privacy requested but response was truncated, falling back to unencrypted Do53-TCP. This is unsafe and leaks information.\n")
		}
		fmt.Fprintln(r.out, ";; Truncated UDP response received; retrying over TCP")
		tcpOpts := []core.DNSClientOption{core.WithForceTCP()}
		if tsigOpt != nil {
			tcpOpts = append(tcpOpts, tsigOpt)
		}
		// The retry is a second client built from a separate
		// option list, so +time= has to be applied again here.
		// Without it the timeout silently stopped applying at
		// exactly the point a query got slower.
		tcpOpts = append(tcpOpts, timeoutOptions(options)...)
		tcpOpts = append(tcpOpts, familyOptions(r.family)...)
		tcpClient := r.newClient(core.TransportDo53, options["port"], tlsConfig, tcpOpts...)
		// dig's +tries is "the number of times to try UDP AND TCP
		// queries"; the fallback is a second client on a path that
		// is already slower than the one that truncated, so it gets
		// the same budget rather than a single shot.
		res, xres, err = r.exchangeWithTries(ctx, tcpClient, m, server)
		options["transport"] = "Do53-TCP"
	}

	elapsed := time.Since(start)
	// A TSIG issue does not mean "no answer": a bad response MAC
	// still returns the message, and an ABSENT response TSIG returns
	// no error at all (miekg only verifies a TSIG that is present).
	// So when we signed the query (-y) we always show the response
	// and append a dig-style TSIG status footer below, covering all
	// three cases: validated OK, failed to validate, or absent. A
	// real transport error with no response stays fatal.
	if err != nil && (tsigOpt == nil || res == nil) {
		fmt.Fprintf(r.out, "Error from %s: %v\n", server, err)
		fmt.Fprintf(r.out, "*** This is what we got: %+v\n", res)
		return Result{}, err
	}
	if r.showDNSMessageTrace() {
		fmt.Fprintln(r.out)
		fmt.Fprintln(r.out, "*** Incoming DNS response:")
	}
	// The footer shows the address the query went to, which for a
	// server given as a name only the connection knows.
	if xres.RemoteAddr != "" {
		options[OptionRemoteAddr] = xres.RemoteAddr
	}
	MsgPrint(r.out, res, server, elapsed, r.Short, options)
	if tsigOpt != nil {
		switch {
		case err != nil:
			fmt.Fprintf(r.out, ";; WARNING: response TSIG did not validate: %v\n", err)
		case res.IsTsig() != nil:
			fmt.Fprintf(r.out, ";; TSIG: response signature validated OK (key %s)\n", res.IsTsig().Hdr.Name)
		default:
			fmt.Fprintf(r.out, ";; WARNING: query was TSIG-signed but the response carried NO TSIG\n")
		}
	}

	used := options["transport"]
	if used == "do53" {
		used = "Do53"
	}
	return Result{Query: q, Msg: res, Elapsed: elapsed,
		Server: server, RemoteAddr: xres.RemoteAddr, Transport: used}, nil
}

// exchangeWithTries spends the +tries= budget on one client.
//
// Only a transport failure is retried. A response that came back at all is an
// answer -- SERVFAIL, NXDOMAIN, or one whose TSIG did not verify (miekg
// returns the message alongside that error, which is why the caller prints it)
// -- and asking the same server the same question again cannot change it,
// only make the failure slower and noisier. Nor is a cancelled ctx retried.
//
// The ExchangeResult is the last attempt's; its RemoteAddr is the address
// that attempt actually connected to.
func (r *run) exchangeWithTries(ctx context.Context, client *core.DNSClient, m *dns.Msg, server string) (*dns.Msg, core.ExchangeResult, error) {
	tries := triesFrom(r.options)
	for attempt := 1; ; attempt++ {
		res, _, xres, err := client.ExchangeContextWithResult(ctx, m, server, false)
		if err == nil || res != nil || attempt >= tries || ctx.Err() != nil {
			return res, xres, err
		}
		if r.Verbose {
			fmt.Fprintf(r.errOut, ";; attempt %d/%d failed: %v\n", attempt, tries, err)
		}
	}
}
