package xfr

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	core "github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
)

// PeerConfigError marks a failure to prepare a connection to a peer (TLS or
// TSIG settings), as opposed to a failure to reach it.
type PeerConfigError struct{ Err error }

func (e *PeerConfigError) Error() string { return e.Err.Error() }
func (e *PeerConfigError) Unwrap() error { return e.Err }

// Probe is one SOA query round over a zone's upstreams.
type Probe struct {
	Zone      string
	Upstreams []PeerConf
	Security  Security
	// Sources are the addresses to bind, one per family; SourceTier names where
	// they came from, for the log.
	Sources    []string
	SourceTier string
	Timeout    time.Duration // one attempt; 0: DefaultProbeTimeout
	// Retries is how many extra passes go over the upstreams that did not
	// answer; Delay says how long to wait before each.
	Retries int
	Delay   func() time.Duration
	// Unanswered reports whether a failed probe is one a second try can cure.
	// nil means: a timeout over UDP.
	Unanswered func(network string, err error, budgetSpent bool) bool
	// Refuse, if set, passes over an upstream whose SOA it returns an error
	// for, as one that answered without a usable SOA.
	Refuse func(*dns.SOA) error
	// Serials, for the log line of the serial check only.
	IncomingSerial, CurrentSerial uint32
}

// errNotAuthoritative is a NOERROR answer without the AA bit: not an answer
// from a server that holds the zone.
var errNotAuthoritative = errors.New("NOERROR without AA: not authoritative for the zone")

// ProbeFailure is one upstream that could not be asked, or did not answer.
type ProbeFailure struct {
	Addr string
	Err  error
}

// ProbeResult is what a probe round learned.
type ProbeResult struct {
	SOA      *dns.SOA // the first usable SOA; nil if no upstream gave one
	Peer     PeerConf // the upstream that gave it
	Answered bool     // some upstream answered, usably or not
	Tried    []string // the addresses probed
	Failures []ProbeFailure
	// Unusable are the upstreams that answered without a usable SOA.
	Unusable []ProbeFailure
	LastErr  error
}

func setProbeFailure(failures []ProbeFailure, f ProbeFailure) []ProbeFailure {
	for i := range failures {
		if failures[i].Addr == f.Addr {
			failures[i] = f
			return failures
		}
	}
	return append(failures, f)
}

// budgetSpent: the attempt's deadline had passed. ExchangeCancellable closes the
// connection then, so a timeout often reads as "closed connection".
func probeTimedOut(network string, err error, budgetSpent bool) bool {
	if network != "" && !strings.HasPrefix(network, "udp") {
		return false
	}
	var ne net.Error
	return errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout()) ||
		(budgetSpent && errors.Is(err, net.ErrClosed))
}

// ProbeSOA asks the upstreams in turn for the zone's SOA and stops at the first
// usable one. The error is non-nil only when ctx ended.
func ProbeSOA(ctx context.Context, pr Probe) (ProbeResult, error) {
	var res ProbeResult
	if pr.Security == nil {
		pr.Security = &Keys{} // no keys and no TLS
	}
	if pr.Timeout <= 0 {
		pr.Timeout = DefaultProbeTimeout
	}
	unansweredFn := pr.Unanswered
	if unansweredFn == nil {
		unansweredFn = probeTimedOut
	}

	// Phase 1 -- resolve everything that reads config, in one pass, with NO
	// network I/O. Each upstream's TLS and TSIG material is resolved together,
	// here, and the probes below use what this pass resolved: resolving it
	// inside the probe loop would hand an upstream material from whatever the
	// program holds when its turn comes, a probe or two of blocking later. The
	// exception is a TSIG key's algorithm, read again when a message is signed:
	// the secret is read then in any case, and the two belong together.
	//
	// tdns.Config's implementation takes no lock here: see #1149.
	type probePlan struct {
		up       PeerConf
		upstream string
		client   *dns.Client
		keyName  string
		tsigAlgo string
		err      error // config-resolution failure; this upstream is skipped
	}
	plans := make([]probePlan, 0, len(pr.Upstreams))

	for _, up := range pr.Upstreams {
		p := probePlan{up: up, upstream: up.Addr}
		if full := withDefaultPort(p.upstream, DefaultPortForPeer(up)); full != p.upstream {
			p.upstream = full
			lg.Debug("DoTransfer: no port specified for upstream, using transport default", "zone", pr.Zone, "upstream", p.upstream)
		}
		p.client = new(dns.Client)
		// miekg tightens the socket deadlines to the EARLIER of the client's own
		// Timeout and the context's, and with Timeout unset that is its 2s
		// default -- so a configured probe budget LARGER than 2s would be
		// silently inert. Set it here; the per-attempt context in phase 2 still
		// bounds the dial and is what carries cancellation.
		p.client.Timeout = pr.Timeout
		// XoT peer: probe the SOA over the same verified-TLS channel the
		// transfer itself will use (same pin/dane/pkix gate).
		if tlsCfg, terr := clientTLS(pr.Security, up); terr != nil {
			p.err = &PeerConfigError{Err: terr}
			plans = append(plans, p)
			continue
		} else if tlsCfg != nil {
			p.client.Net = "tcp-tls"
			p.client.TLSConfig = tlsCfg
		}
		provider, algo, serr := pr.Security.TsigForPeer(up.Key)
		if serr != nil {
			p.err = &PeerConfigError{Err: serr}
			plans = append(plans, p)
			continue
		}
		p.client.TsigProvider = provider // nil for NOKEY => plain exchange (no MAC)
		if provider != nil {
			p.keyName, p.tsigAlgo = up.Key, algo
		}
		plans = append(plans, p)
	}

	// Phase 2 -- network only. Nothing here reads shared config.
	//
	// The upstreams to probe in the pass that is running: all of them in the
	// first, and in a retry pass only those whose probe got no answer.
	pending := make([]int, len(plans))
	for i := range plans {
		pending[i] = i
	}
	for pass := 0; ; pass++ {
		// Upstreams whose probe in this pass got no answer, in a way a second try
		// can cure.
		var unanswered []int
		for _, i := range pending {
			p := &plans[i]
			up, upstream := p.up, p.upstream

			// Nobody is waiting for this result any more; stop walking upstreams.
			if cerr := ctx.Err(); cerr != nil {
				return res, cerr
			}
			if p.err != nil {
				lg.Error("DoTransfer: peer config setup failed, trying next upstream", "zone", pr.Zone, "upstream", upstream, "key", up.Key, "err", p.err)
				res.LastErr = fmt.Errorf("%s: %w", upstream, p.err)
				res.Failures = append(res.Failures, ProbeFailure{Addr: upstream, Err: p.err})
				continue
			}

			// Fresh message per attempt: TSIG signing adds an RR with a per-attempt
			// timestamp and this upstream's key. Stamped here, not during the
			// snapshot above: the probes are sequential and each can block until it
			// times out, so a timestamp taken in phase 1 could be outside the fudge
			// window by the time a later message is sent, and the peer would answer
			// BADTIME.
			m := new(dns.Msg)
			m.SetQuestion(pr.Zone, dns.TypeSOA)
			if p.keyName != "" {
				// The provider reads the secret when it signs, so the algorithm
				// is read now too. A key that is gone fails at the signing.
				if _, algo, err := pr.Security.TsigForPeer(p.keyName); err == nil {
					p.tsigAlgo = algo
				}
				StampTsigForPeer(m, p.keyName, p.tsigAlgo)
			}
			// A copy: binding the source changes the client, and a retry starts
			// from the one planned.
			c := new(dns.Client)
			*c = *p.client
			// Bound THIS attempt, not the walk: the lookup for the source included.
			probeCtx, cancelProbe := context.WithTimeout(ctx, pr.Timeout)
			// Bind the source here, in phase 2, and not in the snapshot above: for
			// a hostname upstream the pick has to resolve it, and phase 1 does no
			// network I/O by design.
			if src := BindClientSrc(probeCtx, c, upstream, pr.Sources); src != nil {
				lg.Debug("DoTransfer: SOA probe binding source address",
					"zone", pr.Zone, "upstream", upstream, "src", src.String(),
					"net", c.Net, "from", pr.SourceTier)
			} else if len(pr.Sources) > 0 {
				// Not an error -- an operator naming only one family must not
				// thereby break every upstream in the other -- but the probe then
				// leaves from whatever the route picks, which is exactly what
				// transfer-src is configured to prevent. Say so rather than
				// letting it be invisible until an ACL refuses.
				lg.Warn("DoTransfer: no configured transfer-src matches this upstream's family; probing unbound",
					"zone", pr.Zone, "upstream", upstream, "configured", pr.Sources, "from", pr.SourceTier)
			}
			// ExchangeCancellable, not ExchangeContext: the latter never watches
			// ctx.Done(), so a read already in flight runs to the probe budget
			// no matter what the caller does (#409).
			r, _, err := ExchangeCancellable(probeCtx, c, m, upstream)
			// Read before cancelProbe, which ends the context whatever happened.
			budgetSpent := errors.Is(probeCtx.Err(), context.DeadlineExceeded)
			cancelProbe()
			if err == nil && p.keyName != "" && r.Rcode == dns.RcodeSuccess && !signedWith(r, p.keyName, p.tsigAlgo) {
				err = fmt.Errorf("the reply to a query signed with %s is not signed with it", p.keyName)
			}
			// Once per upstream, not once per attempt: it is the list of who was
			// asked, in the error an operator reads.
			if pass == 0 {
				res.Tried = append(res.Tried, upstream)
			}
			if err != nil {
				// A cancelled exchange is not a sick primary: every sibling would
				// fail the same way. Ask the PARENT context rather than the error --
				// the per-attempt deadline above also surfaces as DeadlineExceeded,
				// and THAT one means "this upstream did not answer in time, try the
				// next".
				if cerr := ctx.Err(); cerr != nil {
					return res, cerr
				}
				// Transport failure (or a TSIG response-verify failure) — try the next sibling.
				lg.Warn("DoTransfer: SOA probe failed, trying next upstream", "zone", pr.Zone, "upstream", upstream, "err", err)
				// Wrapped with the address: this error becomes the zone's
				// RefreshError, and "i/o timeout" on its own tells an operator
				// nothing about WHICH primary is unreachable (#502).
				res.LastErr = fmt.Errorf("%s: %w", upstream, err)
				res.Failures = setProbeFailure(res.Failures, ProbeFailure{Addr: upstream, Err: err})
				if unansweredFn(c.Net, err, budgetSpent) {
					unanswered = append(unanswered, i)
				}
				continue
			}
			res.Answered = true
			switch r.MsgHdr.Rcode {
			case dns.RcodeSuccess:
				// Only the zone's own servers answer for it with AA. An SOA
				// without it came from a cache or from a server that no
				// longer holds the zone (a resolver, or a primary that lost
				// it), and says nothing about the primary: taken as one it
				// would confirm our copy, and the copy would never expire.
				if !r.Authoritative {
					lg.Info("DoTransfer: answer without AA, trying next upstream", "zone", pr.Zone, "upstream", upstream)
					res.Unusable = append(res.Unusable, ProbeFailure{Addr: upstream, Err: errNotAuthoritative})
					continue
				}
				if len(r.Answer) == 0 {
					lg.Debug("DoTransfer: NOERROR but empty answer section, trying next upstream", "zone", pr.Zone, "upstream", upstream)
					res.Unusable = append(res.Unusable, ProbeFailure{Addr: upstream, Err: errors.New("NOERROR with an empty answer")})
					continue
				}
				if soa, ok := r.Answer[0].(*dns.SOA); ok && core.EqualNames(soa.Hdr.Name, dns.Fqdn(pr.Zone)) {
					if pr.Refuse != nil {
						if err := pr.Refuse(soa); err != nil {
							lg.Info("DoTransfer: SOA refused, trying next upstream", "zone", pr.Zone, "upstream", upstream, "err", err)
							res.Unusable = append(res.Unusable, ProbeFailure{Addr: upstream, Err: err})
							continue
						}
					}
					lg.Info("DoTransfer: serial check", "zone", pr.Zone, "upstream", upstream, "notify_serial", soa.Serial, "incoming_serial", pr.IncomingSerial, "current_serial", pr.CurrentSerial)
					res.SOA, res.Peer = soa, up
					res.Peer.Addr = upstream // with the port: what answered, and can be dialled
					return res, nil
				}
				// NOERROR but the first answer is not the zone's SOA — try the next sibling.
				res.Unusable = append(res.Unusable, ProbeFailure{Addr: upstream, Err: errors.New("the answer is not the zone's SOA")})
				continue
			default:
				// REFUSED / SERVFAIL / NXDOMAIN / etc. This primary will not give a
				// usable SOA, but a sibling may (e.g. differing per-primary ACLs).
				lg.Debug("DoTransfer: non-usable SOA rcode, trying next upstream", "zone", pr.Zone, "upstream", upstream, "rcode", dns.RcodeToString[r.MsgHdr.Rcode])
				res.Unusable = append(res.Unusable, ProbeFailure{Addr: upstream, Err: fmt.Errorf("answered %s", dns.RcodeToString[r.MsgHdr.Rcode])})
				continue
			}
		}

		// Only a pass that found no usable SOA gets here (one that did returned),
		// so this is the point to ask whether a lost probe is worth another try.
		if len(unanswered) == 0 || pass >= pr.Retries {
			break
		}
		var delay time.Duration
		if pr.Delay != nil {
			delay = pr.Delay()
		}
		lg.Info("DoTransfer: SOA probe got no answer, retrying", "zone", pr.Zone,
			"upstreams", len(unanswered), "attempt", pass+2, "delay", delay.Round(time.Millisecond))
		timer := time.NewTimer(delay)
		select {
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
			return res, ctx.Err()
		}
		pending = unanswered
	}
	return res, ctx.Err()
}

// ExchangeCancellable performs a DNS exchange that a cancelled context actually
// interrupts.
//
// client.ExchangeContext is not enough on its own, which is easy to miss: it
// passes the context to the dial and then uses only ctx.Deadline() to tighten
// the socket deadlines. It never watches ctx.Done(). A context that is
// cancellable but carries no deadline -- which is what a shutdown context is --
// therefore leaves a read in progress running to the client's own timeout,
// 2 seconds by default in this fork. Cancelling looked like it worked because
// the call did return; it returned on the timeout.
//
// Closing the connection is what actually stops it. The watcher goroutine exits
// on either branch, so nothing is left behind when the exchange completes
// normally, and the read error that a close produces is turned into the
// abandoned error by the ctx.Err() check at the call site.
func ExchangeCancellable(ctx context.Context, client *dns.Client, msg *dns.Msg, dst string) (*dns.Msg, time.Duration, error) {
	conn, err := client.DialContext(ctx, dst)
	if err != nil {
		return nil, 0, err
	}
	defer conn.Close()

	finished := make(chan struct{})
	defer close(finished)
	go func() {
		select {
		case <-ctx.Done():
			// Unblocks a read that has already begun; the exchange returns an
			// error on a closed connection, which the caller reads as abandoned.
			conn.Close()
		case <-finished:
		}
	}()

	return client.ExchangeWithConnContext(ctx, msg, conn)
}

// PickTransferSrc picks the source address to bind for an upstream, and the
// network ("tcp4"/"tcp6") to dial so the destination cannot end up in the other
// family. A family with no configured source returns nil, meaning "dial
// unbound" -- deliberately forgiving, because an operator who names only a v4
// source should not thereby break every v6 upstream.
//
// The upstream may be a LITERAL or a HOSTNAME. For a literal the family is read
// off the address. For a hostname it has to be resolved: the first version of
// this bound whichever family net.ParseIP happened to report for a name it
// could not parse -- always "not v4" -- so a hostname upstream that resolves to
// IPv4 got an IPv6 source bound and the dial failed. Resolution failure falls
// back to unbound rather than to a guess.
//
// When a hostname resolves to both families, the configured sources decide:
// whichever family we have a source for wins, in configured order. That keeps
// the ACL-visible address predictable, which is the entire point of the option.
// lookup is injected so the hostname path is testable without depending on what
// the test host's resolver happens to return -- a dual-stack "localhost" would
// make the v4-only case untestable, which is precisely the case that was broken.
// nil means the system resolver.
func PickTransferSrc(ctx context.Context, lookup func(context.Context, string) ([]net.IPAddr, error), upstream string, srcs []string) (net.IP, string) {
	host, _, err := net.SplitHostPort(upstream)
	if err != nil {
		host = upstream
	}

	// Parsed sources, in configured order. Unparseable entries cannot reach
	// here -- ValidateTransferSrc rejects them at config load -- but skip them
	// rather than binding something meaningless if one ever does.
	var parsed []net.IP
	for _, s := range srcs {
		if ip := net.ParseIP(strings.TrimSpace(s)); ip != nil {
			parsed = append(parsed, ip)
		}
	}
	if len(parsed) == 0 {
		return nil, ""
	}

	// Which families can the upstream actually be reached over?
	var have4, have6 bool
	if ip := net.ParseIP(host); ip != nil {
		have4, have6 = ip.To4() != nil, ip.To4() == nil
	} else {
		if lookup == nil {
			lookup = net.DefaultResolver.LookupIPAddr
		}
		addrs, rerr := lookup(ctx, host)
		if rerr != nil {
			// Cannot tell the family; binding a guess risks failing a transfer
			// that would otherwise work.
			return nil, ""
		}
		for _, a := range addrs {
			if a.IP.To4() != nil {
				have4 = true
			} else {
				have6 = true
			}
		}
	}

	for _, ip := range parsed {
		if ip.To4() != nil && have4 {
			return ip, "tcp4"
		}
		if ip.To4() == nil && have6 {
			return ip, "tcp6"
		}
	}
	return nil, ""
}

// BindClientSrc configures c to send from one of srcs when a source of the
// upstream's family is configured, and reports the address it bound (nil for
// "left alone"). It is the SOA probe's counterpart to DialTransferConn.
//
// WHY THE PROBE NEEDS THIS AT ALL. transfer-src exists so that the address the
// primary's ACL sees is the one the operator published. Binding it on the AXFR
// and not on the probe that precedes every AXFR gets that half right: against a
// primary that only permits the published address, the transfer would work and
// the probe does not, so the zone never transfers -- and the error names a
// source the operator never configured and cannot find in any config file.
//
// TWO THINGS DIFFER FROM THE TRANSFER PATH, and both are easy to get wrong.
//
// The probe defaults to UDP, so LocalAddr must be a *net.UDPAddr. A *net.TCPAddr
// there -- the type DialTransferConn correctly uses -- fails the dial with a
// mismatched address type, which reads as an unreachable primary.
//
// The family has to be pinned in c.Net for the same reason DialTransferConn
// pins the network: binding a v4 source and letting a dual-stack hostname
// upstream resolve to v6 cannot work. The pinned spelling has to match the
// transport already selected, hence the switch rather than a bare "udp4".
//
// A family with no configured source leaves c untouched and returns nil, so the
// probe dials unbound -- the same forgiving default PickTransferSrc applies, for
// the same reason: naming only a v4 source must not break every v6 upstream.
func BindClientSrc(ctx context.Context, c *dns.Client, upstream string, srcs []string) net.IP {
	if c == nil || len(srcs) == 0 {
		return nil
	}
	src, _ := PickTransferSrc(ctx, nil, upstream, srcs)
	if src == nil {
		return nil
	}

	fam := "6"
	if src.To4() != nil {
		fam = "4"
	}

	// Preserve the dial timeout the client would otherwise have got from
	// miekg's own default; setting Dialer replaces that machinery wholesale.
	timeout := c.Timeout
	if timeout == 0 {
		timeout = 2 * time.Second
	}
	d := &net.Dialer{Timeout: timeout}

	switch transport := c.Net; {
	case strings.HasSuffix(transport, "-tls"):
		c.Net = "tcp" + fam + "-tls" // XoT, however much of that c.Net already says
		d.LocalAddr = &net.TCPAddr{IP: src}
	case strings.HasPrefix(transport, "tcp"):
		c.Net = "tcp" + fam
		d.LocalAddr = &net.TCPAddr{IP: src}
	default: // "" and "udp" both mean UDP to miekg
		c.Net = "udp" + fam
		d.LocalAddr = &net.UDPAddr{IP: src}
	}
	c.Dialer = d
	return src
}

// DialTransferConn dials upstream under parent and returns a *dns.Conn ready to
// hand to dns.Transfer, whose own dial takes no context. It sends from the first
// of srcs that matches the upstream's family, and bound says whether one did.
// tlsCfg non-nil selects XoT.
//
// With a source, the network is pinned to the source's family. Dialling "tcp"
// with a v4 LocalAddr and letting the resolver hand back a v6 destination (or
// the reverse) is a guaranteed failure, and for a dual-stack hostname upstream
// that is not a hypothetical. The hostname is still what gets dialled, so SNI
// and certificate verification on the XoT path are unchanged.
func DialTransferConn(parent context.Context, upstream string, tlsCfg *tls.Config, srcs []string, timeout time.Duration) (conn *dns.Conn, bound bool, err error) {
	if timeout == 0 {
		timeout = 2 * time.Second
	}
	if parent == nil {
		parent = context.Background()
	}
	// Derive from the caller's context, so a shutdown landing in the dial
	// returns immediately instead of waiting out the full dial timeout.
	//
	// The ctx has to reach the CONNECT, not just the lookup: for an IP-literal
	// upstream -- the common case -- PickTransferSrc does no resolution at all,
	// so passing ctx only there would leave the 2s dial uncancellable while the
	// comment claimed otherwise. Hence DialContext, and tls.Dialer rather than
	// tls.DialWithDialer so the handshake runs under the same ctx too.
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()

	d := &net.Dialer{Timeout: timeout}
	src, network := PickTransferSrc(ctx, nil, upstream, srcs)
	if src == nil {
		network = "tcp" // no source, or none of the upstream's family
	} else {
		d.LocalAddr = &net.TCPAddr{IP: src}
	}

	var c net.Conn
	if tlsCfg != nil {
		td := &tls.Dialer{NetDialer: d, Config: tlsCfg}
		c, err = td.DialContext(ctx, network, upstream)
	} else {
		c, err = d.DialContext(ctx, network, upstream)
	}
	if err != nil {
		return nil, false, err
	}
	return &dns.Conn{Conn: c}, src != nil, nil
}

// withDefaultPort is addr, with port added when it names none. An IPv6 address
// without a port may be written in brackets.
func withDefaultPort(addr, port string) string {
	if _, _, err := net.SplitHostPort(addr); err == nil {
		return addr
	}
	return net.JoinHostPort(strings.Trim(addr, "[]"), port)
}
