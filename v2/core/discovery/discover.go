/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package discovery

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	core "github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
)

// ServerType is the kind of server discovery found, decided by the RA bit of
// its answer to the first question.
type ServerType string

const (
	Resolver ServerType = "resolver"
	Auth     ServerType = "auth server"
)

// resolverArpa is the name a resolver is asked about itself under (RFC 9462
// section 4).
const resolverArpa = "resolver.arpa."

// authoritativeArpa is the name an auth server given as an address is asked
// about itself under, as a resolver is under resolver.arpa: tdns-auth answers
// _dns.authoritative.arpa SVCB with its own transport signal (the design
// note of 2026-12-02, r2; an experiment, not a standard).
const authoritativeArpa = "authoritative.arpa."

// Defaults for the Config fields left zero.
const (
	DefaultTimeout     = 2 * time.Second // per answer
	DefaultDialTimeout = 5 * time.Second // per verdict handshake
)

// ednsUDPSize is the EDNS(0) buffer size of discovery's queries.
const ednsUDPSize = 1232

// Config is what a discovery run takes from its caller. The zero value asks
// on port 53, over either family, with the system's resolver and roots.
type Config struct {
	// Port is the port the plain-DNS questions go to, and udp's port when
	// the signal names none. 0 is 53.
	Port int
	// ServerName is the name of a target given as an address, asked about
	// as _dns.<name> and sent as the TLS name. A target given as a name is
	// its own.
	ServerName string
	// Family restricts the addresses used, of the target and of every
	// endpoint: -4 and -6.
	Family core.AddrFamily
	// Timeout bounds each answer; 0 is DefaultTimeout.
	Timeout time.Duration
	// DialTimeout bounds each verdict handshake; 0 is DefaultDialTimeout.
	DialTimeout time.Duration
	// DoHPath is where doh goes when its record gives no dohpath; "" is
	// DefaultDoHPath, as tdns-imr has it.
	DoHPath string
	// RootCAs verify a resolver's endpoints for the verdict; nil is the
	// system roots.
	RootCAs *x509.CertPool
	// Strict refuses a resolver's endpoints that are neither verified nor
	// opportunistic: Usable leaves them out, and the report says so.
	Strict bool
	// StrictFlag names the caller's option for Strict in the report, such
	// as "--ddr-strict"; "" says "strict".
	StrictFlag string
	// NoNameHint ends the report of an auth server given as an address that
	// has no PTR, such as "give --server-name"; "" adds nothing.
	NoNameHint string
	// List asks the target only: no PTR, no system resolver, no address
	// lookup of a named endpoint, and no verdict handshakes. The report
	// then lists what the target said about itself, with the records of
	// the answer used.
	List bool

	// Prepare, when set, is called on each query discovery builds, before
	// it is sent: to add an EDNS(0) option, say.
	Prepare func(m *dns.Msg)
	// Pace, when set, is called before each query is sent, a retry over
	// TCP included: a rate limit. The verdict handshakes are not queries.
	Pace func()
	// LookupIP resolves a name to its addresses; nil is the system's. An
	// address is never looked up.
	LookupIP func(ctx context.Context, name string) ([]net.IP, error)
	// SystemResolver is the resolver asked when an auth server does not
	// serve its own _dns name, as host:port, "" for none; nil is the first
	// nameserver in /etc/resolv.conf of the family.
	SystemResolver func() string
	// LookupPTR names an auth server given as an address, "" for none; nil
	// asks the system resolver.
	LookupPTR func(ctx context.Context, ip net.IP) string
}

func (c Config) port() int {
	if c.Port > 0 {
		return c.Port
	}
	return 53
}

func (c Config) timeout() time.Duration {
	if c.Timeout > 0 {
		return c.Timeout
	}
	return DefaultTimeout
}

func (c Config) dialTimeout() time.Duration {
	if c.DialTimeout > 0 {
		return c.DialTimeout
	}
	return DefaultDialTimeout
}

func (c Config) familyOK(ip net.IP) bool {
	ok, _ := c.Family.Allows(ip.String())
	return ok
}

// Endpoint is one endpoint discovery found, at one address.
type Endpoint struct {
	// Transport is the oots token: udp, tcp, dot, doq or doh.
	Transport string
	IP        net.IP
	Port      int
	// SNI is the TLS name to send and check, "" for the address. For a
	// resolver found by name it is that name, whatever the TargetName (RFC
	// 9461 section 3, RFC 9462 section 5); otherwise the TargetName. Never
	// resolver.arpa, nor a _dns owner name (RFC 9462 section 6.3).
	SNI string
	// HTTPHost is the host of the DoH URI: the resolver's own address for
	// an endpoint found through resolver.arpa (RFC 9462 section 6.3), else
	// SNI (RFC 9461 section 5).
	HTTPHost string
	// DoHPath is the dohpath URI template, for doh.
	DoHPath string
	// HTTP are the HTTP versions doh is offered over, for doh: h2, and h3
	// too when the signal offers it. Discovery uses doh only where h2 is
	// among them.
	HTTP []string
	// Weight is the oots weight, -1 for none.
	Weight int
	// Share is the endpoint's weight in the draw over the target's
	// endpoints. The shares of a target add up to no more than
	// MaxShareTotal.
	Share int
	// Verdict is set for a resolver's endpoint, "" otherwise.
	Verdict Verdict
	// Leaf is the certificate the endpoint showed when it was judged, nil
	// when the handshake failed or the endpoint was not judged. A caller
	// that sends queries over a verified endpoint can pin its connection to
	// it, so that the verdict holds for that connection too.
	Leaf *x509.Certificate
	// Note says what went wrong in the handshake, or why a verified chain
	// did not make the endpoint verified.
	Note string
}

// Addr is the endpoint's address and port, as host:port.
func (e Endpoint) Addr() string {
	return net.JoinHostPort(e.IP.String(), strconv.Itoa(e.Port))
}

// CoreTransport is the endpoint's transport as core names it: udp is
// TransportDo53, tcp TransportDo53TCP.
func (e Endpoint) CoreTransport() (core.Transport, error) {
	return core.StringToTransport(e.Transport)
}

// Result is what discovery found for one target, and how.
type Result struct {
	Target string   // as given
	Addrs  []net.IP // the target's addresses, of the family asked for
	Server string   // Addrs[0] at the port discovery asked on
	Name   string   // the name asked about, "" for none
	Type   ServerType
	Why    string   // what told the type
	Asked  []string // a line per question asked, and its outcome
	// JudgedBy is how a resolver's endpoints were judged, "" when they
	// were not.
	JudgedBy  Judgement
	Endpoints []Endpoint
	Ignored   []string // what the signal held that is not used
	// Records are the answer records of the reply the endpoints came
	// from, as text; the report prints them in List mode.
	Records []string
	// UDPOnly marks an auth-style signal that leaves udp alone: not a
	// failure.
	UDPOnly bool
	// Outcome says why the target stays with udp, "" if it does not.
	Outcome string

	cfg Config
}

// run is one discovery: the caller's config and what it found so far.
type run struct {
	cfg Config
	res *Result
}

// Discover finds the transports target offers, and decides from the server's
// answer what kind of server it is:
//
//  1. The first question is a guess: _dns.<name> SVCB for a target with a
//     name (a hostname, or Config.ServerName), else _dns.resolver.arpa SVCB
//     (RFC 9462 section 4).
//  2. The RA bit of the response, whatever its rcode, gives the type: set, a
//     resolver; clear, an auth server. But a resolver-style answer to
//     _dns.resolver.arpa proves a resolver, whatever RA says
//     (proveResolver).
//  3. The right question for a resolver is _dns.resolver.arpa, for an auth
//     server _dns.<name>.
//  4. A positive answer whose style agrees with the type is used, whichever
//     question it answered. ServiceMode records with the oots SvcParam are an
//     auth-style signal, records with alpn and no oots a resolver-style one.
//     A resolver given by name that recursed for _dns.<name> answers with the
//     public record (RFC 9462 section 5), and its endpoints are judged by
//     that name.
//  5. A negative answer to the right question leaves the target with udp,
//     but first an auth server that said NOTAUTH or REFUSED, which it says
//     for a zone it does not serve, has the system resolver asked the same
//     question.
//  6. A negative or contradicting answer to the wrong question has the right
//     question asked once. An auth server given as an address has no name
//     to ask _dns.<name> with: it is asked _dns.authoritative.arpa SVCB
//     instead, and a signal in the answer is used as its own. Failing
//     that, it is named by its PTR (nameByAddress).
//  7. No response at all leaves the target with udp.
//  8. Config.List asks the target only: no PTR, no system resolver, and no
//     verdict handshakes.
//
// The error is for a target that cannot be asked at all: no address, or none
// of the family. Everything else is in the Result.
func Discover(ctx context.Context, target string, cfg Config) (*Result, error) {
	own, err := cfg.lookupIP(ctx, target)
	if err != nil {
		return nil, err
	}
	var fam []net.IP
	for _, ip := range own {
		if cfg.familyOK(ip) {
			fam = append(fam, ip)
		}
	}
	if len(fam) == 0 {
		return nil, fmt.Errorf("no address of the family asked for")
	}
	d := &run{cfg: cfg, res: &Result{Target: target, Addrs: fam,
		Server: net.JoinHostPort(fam[0].String(), strconv.Itoa(cfg.port())),
		Name:   strings.TrimSuffix(cfg.ServerName, "."), cfg: cfg}}
	res := d.res
	if net.ParseIP(target) == nil {
		res.Name = strings.TrimSuffix(target, ".")
	}
	first := "_dns." + resolverArpa
	if res.Name != "" {
		first = "_dns." + dns.Fqdn(res.Name)
	}

	r, err := d.svcbQuery(ctx, res.Server, first)
	if r == nil {
		d.note(first, "", "no answer")
		d.stayUDP("no answer to discovery")
		return res, nil
	}
	res.Type, res.Why = Auth, "RA clear"
	if r.RecursionAvailable {
		res.Type, res.Why = Resolver, "RA set"
	}
	got := d.read(ctx, res.Server, first, "", r, err)

	right := "_dns." + resolverArpa
	if res.Type == Auth {
		right = ""
		if res.Name != "" {
			right = "_dns." + dns.Fqdn(res.Name)
		}
	}
	if core.EqualNames(right, first) {
		d.settle(ctx, got)
		return res, nil
	}
	if got.matches(res.Type) {
		d.use(ctx, got)
		return res, nil
	}
	if right == "" {
		// An auth server given as an address is asked about itself first,
		// as a resolver is under resolver.arpa. Its answer is its own
		// transport signal.
		arpa := d.ask(ctx, res.Server, "_dns."+authoritativeArpa, "")
		if arpa.matches(Auth) {
			d.use(ctx, arpa)
			return res, nil
		}
		res.Ignored = dedup(append(res.Ignored, arpa.sig.ignored...))
		if d.cfg.List {
			d.stayUDP("no signal for _dns." + authoritativeArpa)
			return res, nil
		}
		name, why := d.nameByAddress(ctx)
		if name == "" {
			d.stayUDP(why)
			return res, nil
		}
		res.Name, right = name, "_dns."+dns.Fqdn(name)
	}
	d.settle(ctx, d.ask(ctx, res.Server, right, ""))
	return res, nil
}

// nameByAddress names an auth server that was given as an address and has no
// name to ask _dns.<name> with: by its PTR, through the system resolver. The
// name comes back without the final dot, "" for none, and why then says what
// was missing. Discover asks the server _dns.authoritative.arpa first.
func (d *run) nameByAddress(ctx context.Context) (name, why string) {
	ip := d.res.Addrs[0]
	name = strings.TrimSuffix(d.cfg.lookupPTR(ctx, d, ip), ".")
	found := name
	if found == "" {
		found = "none"
	}
	d.res.Asked = append(d.res.Asked, fmt.Sprintf(
		"asked PTR of %s (system resolver): %s", ip, found))
	if name == "" {
		why = "no name (no PTR)"
		if d.cfg.NoNameHint != "" {
			why += "; " + d.cfg.NoNameHint
		}
	}
	return name, why
}

// lookupIP is cfg.LookupIP, or the system's lookup; an address is never
// looked up.
func (c Config) lookupIP(ctx context.Context, name string) ([]net.IP, error) {
	if ip := net.ParseIP(name); ip != nil {
		return []net.IP{ip}, nil
	}
	if c.LookupIP != nil {
		return c.LookupIP(ctx, name)
	}
	return net.DefaultResolver.LookupIP(ctx, "ip", name)
}

// systemResolver is cfg.SystemResolver, or the first nameserver in
// /etc/resolv.conf of the family, as host:port; "" for none.
func (c Config) systemResolver() string {
	if c.SystemResolver != nil {
		return c.SystemResolver()
	}
	cc, err := dns.ClientConfigFromFile("/etc/resolv.conf")
	if err != nil {
		return ""
	}
	for _, s := range cc.Servers {
		if ok, literal := c.Family.Allows(s); ok && literal {
			return net.JoinHostPort(s, cc.Port)
		}
	}
	return ""
}

// lookupPTR is cfg.LookupPTR, or the first PTR the system resolver has for
// ip, asked as discovery asks everything; "" for none.
func (c Config) lookupPTR(ctx context.Context, d *run, ip net.IP) string {
	if c.LookupPTR != nil {
		return c.LookupPTR(ctx, ip)
	}
	res := c.systemResolver()
	rev, err := dns.ReverseAddr(ip.String())
	if res == "" || err != nil {
		return ""
	}
	r, err := d.query(ctx, res, rev, dns.TypePTR)
	if err != nil || r.Rcode != dns.RcodeSuccess {
		return ""
	}
	for _, rr := range r.Answer {
		if p, ok := rr.(*dns.PTR); ok {
			return p.Ptr
		}
	}
	return ""
}

// errTruncated marks a response with TC set that no complete TCP response
// replaced: a UDP one whose TCP retry failed, or a TCP one. Its header can be
// read; its records are not used (RFC 2181 section 9).
var errTruncated = errors.New("truncated")

// errNotAnswer is a message that came back but does not answer the query.
var errNotAnswer = errors.New("response does not answer the query")

// answers reports whether r is a response to m: QR set, m's ID, and m's
// question echoed, its name compared by the DNS rule. A response with no
// question section counts only with an error rcode: some servers leave the
// question out of a FORMERR or a REFUSED.
func answers(r, m *dns.Msg) bool {
	if r == nil || !r.Response || r.Id != m.Id {
		return false
	}
	switch len(r.Question) {
	case 0:
		return r.Rcode != dns.RcodeSuccess
	case 1:
		q, want := r.Question[0], m.Question[0]
		return q.Qtype == want.Qtype && q.Qclass == want.Qclass &&
			core.EqualNames(q.Name, want.Name)
	}
	return false
}

func orNotAnswer(err error) error {
	if err == nil {
		return errNotAnswer
	}
	return err
}

// query asks server for qname of qtype with RD set, over UDP, and over TCP
// when the answer is truncated or none comes. Each try is paced
// (Config.Pace). Any rcode is an answer, but only from a message that
// answers the query (answers): one that does not, such as the query echoed
// back, is no response, over UDP or TCP. A response that does not unpack in
// full (a malformed SvcParam fails the whole message) still has its header,
// and is returned with the error: the RA bit and the rcode can be read off
// it. So is a truncated one that no complete TCP response replaced, with
// errTruncated; a TCP response with TC set is truncated too. A truncated
// UDP response is retried over TCP whether it unpacks or not: one cut in
// the middle of a record, the usual kind, fails to unpack, but its TC bit
// is read before that. A TC bit is read the same way over TCP. Only no
// response at all leaves r nil.
func (d *run) query(ctx context.Context, server, qname string, qtype uint16) (*dns.Msg, error) {
	m := new(dns.Msg)
	m.SetQuestion(qname, qtype) // sets RD
	m.SetEdns0(ednsUDPSize, false)
	if d.cfg.Prepare != nil {
		d.cfg.Prepare(m)
	}
	pace := func() {
		if d.cfg.Pace != nil {
			d.cfg.Pace()
		}
	}
	c := &dns.Client{Net: "udp", Timeout: d.cfg.timeout(), Dialer: core.Dialer(d.cfg.timeout())}
	pace()
	r, _, err := c.ExchangeContext(ctx, m, server)
	// A response, even one that did not unpack: the client returns the
	// message with the unpack error, its header already read.
	udp := answers(r, m)
	switch {
	case udp && err == nil && !r.Truncated:
		return r, nil
	case udp && !r.Truncated:
		return r, err // malformed; over TCP it would be the same
	}
	c.Net = "tcp"
	pace()
	r2, _, err2 := c.ExchangeContext(ctx, m, server)
	tcp := answers(r2, m)
	switch {
	case tcp && r2.Truncated:
		// Cut, unpacked or not: truncated, not malformed.
		return r2, fmt.Errorf("%w over TCP", errTruncated)
	case tcp:
		return r2, err2 // nil, or malformed
	case udp: // and truncated
		return r, fmt.Errorf("%w, and TCP failed: %v", errTruncated, orNotAnswer(err2))
	}
	return nil, orNotAnswer(err)
}

// svcbQuery asks server for qname SVCB (query).
func (d *run) svcbQuery(ctx context.Context, server, qname string) (*dns.Msg, error) {
	return d.query(ctx, server, qname, dns.TypeSVCB)
}

// reply is what came of one question: the rcode of the last response (-1 for
// none, -2 for one that did not unpack, -3 for a truncated one that no
// complete TCP response replaced), an AliasMode record followed, and the
// signal read from it.
type reply struct {
	qname string // as asked
	owner string // whose records were read: qname, or where an alias or CNAME led
	// The server an AliasMode record led from to owner, for readSignal; ""
	// when owner is qname or a CNAME's.
	aliasFrom string
	rcode     int
	err       error
	sig       svcbSignal
	records   []string // the answer section, as text
}

const (
	rcodeNoAnswer  = -1
	rcodeMalformed = -2
	rcodeTruncated = -3
)

// matches says whether the reply is a signal whose style agrees with the
// server type: an auth server's signal is read from oots, or from alpn when
// no record has oots (R4), a resolver's from alpn. A reply that still holds
// an AliasMode record, the second one, or one to ".", is none: the
// ServiceMode records beside it do not count (RFC 9460 section 2.4.1).
func (r reply) matches(stype ServerType) bool {
	if r.rcode != dns.RcodeSuccess || r.sig.alias != "" {
		return false
	}
	switch r.sig.style {
	case styleAuth:
		return stype == Auth
	case styleResolver:
		return true
	}
	return false
}

// note adds a line on a question and its outcome.
func (d *run) note(qname, via, outcome string) {
	q := "asked " + qname + " SVCB"
	if via != "" {
		q += " (" + via + ")"
	}
	d.res.Asked = append(d.res.Asked, q+": "+outcome)
}

// describe says what a reply is, for its line.
func (d *run) describe(r reply) string {
	switch {
	case r.rcode == rcodeNoAnswer:
		return "no answer"
	case r.rcode == rcodeMalformed:
		return "malformed answer: " + r.err.Error()
	case r.rcode == rcodeTruncated:
		return r.err.Error()
	case r.rcode != dns.RcodeSuccess:
		if s, ok := dns.RcodeToString[r.rcode]; ok {
			return s
		}
		return "rcode " + strconv.Itoa(r.rcode)
	case r.sig.alias == ".":
		return "alias to ., no service"
	case r.sig.alias != "":
		return "alias again, to " + strings.TrimSuffix(r.sig.alias, ".") +
			"; not followed"
	case r.sig.cname != "":
		return "CNAME again, to " + strings.TrimSuffix(r.sig.cname, ".") +
			"; not followed"
	case r.sig.records == 0:
		return "no SVCB"
	case r.sig.style == "" && len(r.sig.ignored) > 0:
		return "no usable SVCB"
	case r.sig.style == "":
		return "SVCB without alpn or oots"
	case r.matches(d.res.Type) && d.res.Type == Auth && r.sig.style == styleResolver:
		return "alpn signal"
	case r.matches(d.res.Type):
		return r.sig.style + " signal"
	}
	return r.sig.style + " signal, contradicts the type"
}

// ask asks server for qname SVCB and reads the reply (read). via names a
// server other than the target.
func (d *run) ask(ctx context.Context, server, qname, via string) reply {
	r, err := d.svcbQuery(ctx, server, qname)
	return d.read(ctx, server, qname, via, r, err)
}

// read reads the response r to qname and notes each question asked and what
// came of it. Where the response leads on, by an AliasMode record or by a
// CNAME chain that ends at a name with no SVCB record in it, that name is
// asked once more, of the same server: one step, whichever kind. The reply
// keeps qname, the name discovery asked about.
func (d *run) read(ctx context.Context, server, qname, via string, r *dns.Msg, err error) reply {
	rep := reply{qname: qname, owner: qname}
	rep.take(r, err, d.cfg)
	next, how := rep.sig.alias, "alias"
	if next == "" {
		next, how = rep.sig.cname, "CNAME"
	}
	aliasFrom := "" // after an alias, "." may name another host (readSignal)
	if how == "alias" {
		aliasFrom = dnsHost(qname)
	}
	if next != "" && next != "." {
		d.note(qname, via, how+" to "+strings.TrimSuffix(next, "."))
		if via != "" {
			how = via + ", " + how
		}
		r, err = d.svcbQuery(ctx, server, next)
		rep = reply{qname: qname, owner: next, aliasFrom: aliasFrom}
		rep.take(r, err, d.cfg)
		d.proveResolver(server, rep)
		d.note(next, how, d.describe(rep))
		return rep
	}
	d.proveResolver(server, rep)
	d.note(qname, via, d.describe(rep))
	return rep
}

// proveResolver makes the target a resolver when it gave a resolver-style
// answer to _dns.resolver.arpa, whatever its RA bit said: only a resolver
// answers that special-use name (RFC 9462 section 4). Quad9 answers it with
// RA clear. It counts only for an answer from the target itself, first
// question or second.
func (d *run) proveResolver(server string, rep reply) {
	if server != d.res.Server || d.res.Type == Resolver ||
		!core.EqualNames(rep.qname, "_dns."+resolverArpa) ||
		!rep.matches(Resolver) {
		return
	}
	d.res.Type, d.res.Why = Resolver, "answers resolver.arpa"
}

// take fills in the reply from response r and error err.
func (rep *reply) take(r *dns.Msg, err error, cfg Config) {
	switch {
	case r == nil:
		rep.rcode, rep.err = rcodeNoAnswer, err
	case errors.Is(err, errTruncated):
		rep.rcode, rep.err = rcodeTruncated, err
	case err != nil:
		rep.rcode, rep.err = rcodeMalformed, err
	default:
		rep.rcode = r.Rcode
		for _, rr := range r.Answer {
			rep.records = append(rep.records, rr.String())
		}
		if r.Rcode == dns.RcodeSuccess {
			rep.sig = readSignal(r.Answer, r.Extra, rep.owner, SignalOptions{
				AliasFrom: rep.aliasFrom, UDPPort: cfg.port(), DoHPath: cfg.DoHPath})
		}
	}
}

// settle takes the answer to the right question: a signal that matches the
// type is used. Otherwise an auth server that said NOTAUTH or REFUSED has the
// system resolver asked the same question, and failing that, the target stays
// with udp, with what either answer held that was not used.
func (d *run) settle(ctx context.Context, got reply) {
	if got.matches(d.res.Type) {
		d.use(ctx, got)
		return
	}
	d.res.Ignored = dedup(append(d.res.Ignored, got.sig.ignored...))
	if d.res.Type == Auth && !d.cfg.List && (got.rcode == dns.RcodeNotAuth ||
		got.rcode == dns.RcodeRefused) {
		res := d.cfg.systemResolver()
		switch {
		case res == "":
			d.res.Asked = append(d.res.Asked, "no system resolver to ask")
		case res != d.res.Server:
			alt := d.ask(ctx, res, got.qname, "system resolver")
			if alt.matches(d.res.Type) {
				d.use(ctx, alt)
				return
			}
			d.res.Ignored = dedup(append(d.res.Ignored, alt.sig.ignored...))
		}
	}
	d.stayUDP("no transport signal")
}

// stayUDP gives the target the one endpoint it has without a signal: udp at
// its own address, on the port discovery asked on. why says what was
// missing.
func (d *run) stayUDP(why string) {
	d.res.Outcome, d.res.JudgedBy = why, ""
	d.res.Endpoints = []Endpoint{{Transport: KindUDP, IP: d.res.Addrs[0],
		Port: d.cfg.port(), Weight: -1, Share: 1}}
}

// use turns a signal into the target's endpoints: the addresses of each one's
// target name, its TLS name, and its share of the load. A resolver's
// endpoints are judged: by address when they came through resolver.arpa,
// else by the name asked about.
func (d *run) use(ctx context.Context, got reply) {
	res := d.res
	res.Records = got.records
	ddr := dns.IsSubDomain(resolverArpa, got.qname)
	arpa := dns.IsSubDomain(authoritativeArpa, got.qname)
	if res.Type == Resolver && !d.cfg.List {
		res.JudgedBy = ByName
		if ddr {
			res.JudgedBy = ByAddress
		}
	}
	res.Ignored = append(res.Ignored, got.sig.ignored...)
	// An auth server's signal read from alpn is used as if it were oots,
	// each transport at weight 100 (R4).
	eps, udp, offered := got.sig.eps, got.sig.udp, got.sig.offered
	if res.Type == Auth && got.sig.style == styleResolver {
		var ign []string
		eps, udp, offered, ign = got.sig.authEPs()
		res.Ignored = append(res.Ignored, ign...)
		sortEPs(eps)
	}
	family := func(ips []net.IP) []net.IP {
		var ok []net.IP
		for _, ip := range ips {
			if d.cfg.familyOK(ip) {
				ok = append(ok, ip)
			}
		}
		return ok
	}
	for _, ep := range eps {
		if ep.target == "" {
			// udp the signal does not name: the server itself.
			res.Endpoints = append(res.Endpoints, Endpoint{Transport: KindUDP,
				IP: res.Addrs[0], Port: d.cfg.port(), Weight: -1})
			continue
		}
		// A "." target stands for the target itself in an auth server's
		// signal, where ReadSignal left it as "." (no alias, or an alias
		// to the server's own name; after any other alias it is already
		// the alias target's host, as tdns-imr reads it); and in a
		// resolver's signal read at the name asked about. In a
		// resolver's signal reached through a CNAME it is the name the
		// record was read at (RFC 9460 section 2.5.2), and through an
		// alias the alias target's host, which have addresses of their
		// own. Never ask A or AAAA for resolver.arpa (RFC 9462 section
		// 4), nor for what stands for the target itself. A record whose
		// port was refused is the target itself wherever it was read.
		// Nor for authoritative.arpa, which stands for the server asked.
		self := ep.forced || ep.dot && (res.Type == Auth ||
			core.EqualNames(ep.target, got.qname))
		named := !self && !dns.IsSubDomain(resolverArpa, ep.target) &&
			!dns.IsSubDomain(authoritativeArpa, ep.target)
		// The addresses of the family asked for: from the additional
		// section, else from the hints, else, for a named target, looked
		// up. A list asks the target only: it looks up nothing, and an
		// endpoint the answer gave no address for is not listed (its
		// record is).
		ok := family(ep.extra)
		if len(ok) == 0 {
			ok = family(ep.hints)
		}
		if len(ok) == 0 && named && d.cfg.List {
			res.Ignored = append(res.Ignored, ep.kind+": "+
				strings.TrimSuffix(ep.target, ".")+" not looked up")
			continue
		}
		if len(ok) == 0 && named {
			ips, _ := d.cfg.lookupIP(ctx, ep.target)
			ok = family(ips)
		}
		if len(ok) == 0 && named {
			// The service is at its target's addresses: with none, of the
			// family asked for, it is not used, not sent to the address
			// discovery asked.
			res.Ignored = append(res.Ignored, ep.kind+": no address for "+
				strings.TrimSuffix(ep.target, "."))
			continue
		}
		// TLS sends and checks the target name, never resolver.arpa (RFC
		// 9462 section 6.3), nor a _dns owner name. A resolver found by
		// name is authenticated by that name whatever the TargetName (RFC
		// 9462 section 5), and that name is its DoH host too (RFC 9461
		// sections 3 and 5).
		sni := strings.TrimSuffix(ep.target, ".")
		if !named || (res.Type == Resolver && !ddr) {
			sni = res.Name
		}
		if !named && arpa {
			// The server itself, asked by address under authoritative.arpa:
			// that address is its name, for TLS and as the DoH host. Hints
			// say where to dial, never what to check: the answer is
			// unsigned, and a hint taken as the name would let whoever gave
			// it name the address its own certificate covers.
			sni = res.Addrs[0].String()
		}
		httpHost := sni
		if ddr {
			// The URI host is the resolver's own address (RFC 9462
			// section 6.3).
			httpHost = res.Addrs[0].String()
		}
		port := ep.port
		if port == 0 {
			port = d.cfg.port()
		}
		for _, ip := range chooseAddrs(ok, res.Addrs) {
			res.Endpoints = append(res.Endpoints, Endpoint{Transport: ep.kind,
				IP: ip, Port: port, SNI: sni, HTTPHost: httpHost,
				DoHPath: ep.path, HTTP: ep.http, Weight: ep.weight})
		}
	}
	res.Ignored = dedup(res.Ignored)
	if res.Type == Auth {
		d.shareOOTS(udp, offered)
	} else {
		for i := range res.Endpoints {
			res.Endpoints[i].Share = 1
		}
	}
	if len(res.Endpoints) == 0 {
		d.stayUDP("no usable transport in signal")
		return
	}
	if res.JudgedBy != "" {
		for i := range res.Endpoints {
			d.judge(ctx, &res.Endpoints[i])
		}
	}
}

// chooseAddrs picks where an endpoint's queries go: the target's own
// addresses among the candidates, if any, so the load stays where it was
// aimed; else the candidates; else the target's own, which only a "." or
// resolver.arpa target, standing for the target, reaches.
func chooseAddrs(candidates, own []net.IP) []net.IP {
	var both []net.IP
	for _, c := range candidates {
		for _, o := range own {
			if c.Equal(o) {
				both = append(both, c)
			}
		}
	}
	switch {
	case len(both) > 0:
		return both
	case len(candidates) > 0:
		return candidates
	default:
		return own
	}
}

// MaxShareTotal bounds the sum of a target's endpoint shares, so that the
// sum, and a weighted draw over it, fit in an int on a 32-bit platform too.
const MaxShareTotal = 1 << 20

// shareOOTS gives the endpoints of an auth server's signal their shares,
// TransportPool's over the transports that have an endpoint here: one with
// no address of the family asked for is left out, as if the signal did not
// name it. A transport at several addresses shares its part among them
// evenly, and keeps its part of the whole. Endpoints with no share are
// dropped. With no encrypted transport in the pool, udp has it all; if the
// signal offered some and none is usable, the target stays with udp. udp is
// the signal's udp weight, -1 for none; offered counts the encrypted
// transports it offered with a weight above 1.
func (d *run) shareOOTS(udp, offered int) {
	res := d.res
	enc := map[string]uint8{}
	n := map[string]int{}
	for _, e := range res.Endpoints {
		n[e.Transport]++
		if isEncrypted(e.Transport) {
			enc[e.Transport] = uint8(e.Weight)
		}
	}
	pool := ootsShares(enc, udp)
	if len(pool) == 0 || (len(pool) == 1 && pool[KindUDP] > 0) {
		if offered > 0 {
			res.Endpoints = nil // stayUDP says why
			return
		}
		res.UDPOnly = true
		pool = map[string]int{KindUDP: PoolScale}
		if n[KindUDP] == 0 {
			// udp:0 and nothing else: udp stays the last resort, at the
			// server itself.
			res.Endpoints = append(res.Endpoints, Endpoint{Transport: KindUDP,
				IP: res.Addrs[0], Port: d.cfg.port(), Weight: udp})
			n[KindUDP] = 1
		}
	}
	res.Endpoints = splitShares(res.Endpoints, pool, n)
}

// splitShares gives each endpoint whose transport has a weight in pool its
// share, and drops the others. n counts the endpoints of each transport.
//
// When it fits under MaxShareTotal, the split is exact: the weights are
// reduced by their greatest common divisor and scaled by the smallest number
// that each transport's weight times it divides evenly by the transport's
// address count, the least common multiple of count/gcd(count, weight), so
// no share is rounded. Otherwise each transport
// gets its part of a budget just under MaxShareTotal, rounded down, which
// moves its part of the whole by a few millionths at most, and splits it
// over its addresses as evenly as whole numbers allow. No endpoint gets
// less than 1; the budget leaves room for that. The arithmetic is in int64,
// with every product below MaxShareTotal times a weight or an address
// count, so nothing overflows.
func splitShares(eps []Endpoint, pool map[string]int, n map[string]int) []Endpoint {
	var g, sum int64
	for t, w := range pool {
		if w > 0 && n[t] > 0 {
			g = gcd(g, int64(w))
		}
	}
	if g == 0 {
		return nil
	}
	weight := map[string]int64{}
	for t, w := range pool {
		if w > 0 && n[t] > 0 {
			weight[t] = int64(w) / g
			sum += weight[t]
		}
	}
	scale := int64(1)
	for _, t := range sortedKinds(weight) {
		// weight[t]*scale must divide by n[t]: scale by n[t] over what it
		// shares with the weight. scale*sum stays at most MaxShareTotal, so
		// scale*k cannot overflow.
		k := int64(n[t]) / gcd(int64(n[t]), weight[t])
		scale = scale / gcd(scale, k) * k
		if scale*sum > MaxShareTotal {
			scale = 0
			break
		}
	}
	budget := max(int64(MaxShareTotal-len(eps)), 1)
	part := map[string]int64{} // a transport's total
	for t, w := range weight {
		if scale > 0 {
			part[t] = w * scale
		} else {
			part[t] = w * budget / sum
		}
	}
	var kept []Endpoint
	seen := map[string]int64{}
	for _, e := range eps {
		t := e.Transport
		if weight[t] == 0 {
			continue
		}
		cnt := int64(n[t])
		share := part[t] / cnt
		if seen[t] < part[t]%cnt {
			share++ // the remainder, one each, to the first addresses
		}
		seen[t]++
		e.Share = int(max(share, 1))
		kept = append(kept, e)
	}
	return kept
}

func gcd(a, b int64) int64 {
	for b != 0 {
		a, b = b, a%b
	}
	return a
}

// Usable returns the endpoints queries may go to: all of them, or with
// Config.Strict a resolver's that are verified or opportunistic.
func (r *Result) Usable() []Endpoint {
	if r.JudgedBy == "" || !r.cfg.Strict {
		return r.Endpoints
	}
	var ok []Endpoint
	for _, e := range r.Endpoints {
		if e.Verdict != Unverified {
			ok = append(ok, e)
		}
	}
	return ok
}
