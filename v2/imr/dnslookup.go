/*
 * Copyright (c) 2024 Johan Stenstam, johani@johani.org
 */

package imr

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"hash/fnv"
	"log"
	"maps"
	mrand "math/rand/v2"
	"net"
	"slices"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	edns0 "github.com/johanix/tdns/v2/edns0"
	// "github.com/johanix/tdns/v2/transport"
	cache "github.com/johanix/tdns/v2/cache"
	core "github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
)

// ErrPrivacyUnavailable is returned when the client asked for strict privacy
// (PRIVACY option, level 2) and no encrypted transport was available to carry
// the query. Responder turns it into SERVFAIL + EDE
// EDEPrivacyRequestedUnavailable.
//
// It is a sentinel, matched with errors.Is, precisely so the message text is
// not load-bearing: the responder used to strings.Contains() on "PR flag
// requires encrypted transport", which meant every error string on this path
// was part of the interface and could not be reworded without silently losing
// the EDE.
var ErrPrivacyUnavailable = errors.New("strict privacy requested but no encrypted transport available")

// PrivacyUnavailableError is a strict-privacy dead end together with the zone
// it happened in: the zone whose servers offered no encrypted transport, or
// none that answered. It matches ErrPrivacyUnavailable, so errors.Is still
// finds the sentinel, and errors.As finds the zone for the EDE.
//
// The zone has to travel with the error because the responder does not know
// it. It knows the zone it started from, and the walk follows referrals on its
// own: the EDE named the parent of the zone that had actually failed (#776).
type PrivacyUnavailableError struct {
	Zone   string
	Detail string
}

func (e *PrivacyUnavailableError) Error() string {
	return fmt.Sprintf("%s: %s", ErrPrivacyUnavailable, e.Detail)
}

func (e *PrivacyUnavailableError) Unwrap() error { return ErrPrivacyUnavailable }

// privacyUnavailable builds the strict-privacy error for zone.
func privacyUnavailable(zone, format string, args ...any) error {
	return &PrivacyUnavailableError{Zone: zone, Detail: fmt.Sprintf(format, args...)}
}

// 1. Is the RRset in a zone that we're auth for? If so we claim that the data is valid
// 2. Is the RRset in a child zone? If so, start by fetching and validating the child DNSKEYs.

// 1. Find the child NS RRset
// 2. Find the address of each NS
// 3. Query child NS for <qname, qtype>

// This is mostly used for debugging of the DNSSEC validation code
// func (zd *ZoneData) LookupAndValidateRRset(qname string, qtype uint16) (string, error) {
//	zd.Logger.Printf("LookupAndValidateRRset: Looking up %s %s in DNS", qname, dns.TypeToString[qtype])
//	rrset, err := zd.LookupRRset(qname, qtype, true)
//	if err != nil {
//		return fmt.Sprintf("error from LookupRRset(%s, %s): %v", qname, dns.TypeToString[qtype], err), err
//	}
//	if rrset == nil {
//		return fmt.Sprintf("LookupRRset(%s, %s) returned nil", qname, dns.TypeToString[qtype]), fmt.Errorf("LookupRRset(%s, %s) returned nil", qname, dns.TypeToString[qtype])
//	}
//	valid, err := zd.ValidateRRset(rrset, true)
//	if err != nil {
//		return fmt.Sprintf("error from ValidateRRset(%s, %s): %v", qname, dns.TypeToString[qtype], err), err
//	}

//	msg := fmt.Sprintf("LookupAndValidateRRset: Found %s %s RRset (validated: %v)", qname, dns.TypeToString[qtype], valid)
//	zd.Logger.Printf(msg)
//	return msg, nil
//}

// XXX: This should not be a method of ZoneData, but rather a function.

// authServerAddr is ns as AuthDNSQuery dials it: ns itself when it carries a
// port, with port 53 added when it does not. The port is told from the address
// by its form (net.SplitHostPort), not by how it ends: an address that ends in
// ":53" is not for that reason one with a port (an IPv6 address can end so),
// and one with another port has one.
func authServerAddr(ns string) string {
	if _, _, err := net.SplitHostPort(ns); err == nil {
		return ns
	}
	return net.JoinHostPort(ns, "53")
}

// authExchange asks the server at ns, a host and a port, for m over UDP, and
// over TCP when the UDP reply has TC set (RFC 1035 section 4.2.1, RFC 7766
// section 3). A truncated reply is not an answer: what it leaves out says
// nothing of what the server serves, and a large RRset, a post-quantum DNSKEY
// RRset above all, goes past the buffer m advertises. Nothing of it is used:
// not the records it may carry, and not the lack of them.
//
// The result is a whole reply or an error, never both. A reply that did not
// unpack comes back from the library as far as it did, and that part is no
// answer. An error means the server has not answered: nothing came back, what
// came did not read, there was no TCP to ask over, or the reply was truncated
// over TCP as well, where TC has no meaning.
func authExchange(m *dns.Msg, ns string) (*dns.Msg, error) {
	r, err := dns.Exchange(m, ns)
	if r != nil && r.Truncated {
		r, _, err = (&dns.Client{Net: "tcp"}).Exchange(m, ns)
		switch {
		case err != nil:
			return nil, fmt.Errorf("reply truncated, and over TCP: %w", err)
		case r == nil || r.Truncated:
			return nil, errors.New("reply truncated, over TCP as well")
		}
		return r, nil
	}
	if err != nil {
		return nil, err
	}
	return r, nil
}

// AuthDNSQuery asks nameservers, in turn, for <qname, rrtype> over Do53 and
// returns the first answer's RRset at the name, class and type asked, with the
// RRSIGs at that name and class that cover that type. It caches nothing. A
// NOERROR reply without an answer (NODATA, a referral) ends it with an empty
// RRset and no error. Any other reply without an answer, one whose answer
// holds no such RRset (only records of another name, class or type), or none
// at all, moves on to the next server; when none is left the error says so,
// and the rcode is the last reply's, 0 when no server replied. The answer is
// logged only when verbose. The auth side's child lookups (zone_lookup.go) use
// it; NS revalidation asks through authDNSQuery, which can require AA.
func AuthDNSQuery(qname string, lg *log.Logger, nameservers []string,
	rrtype uint16, verbose bool) (*core.RRset, int, error) {
	return authDNSQuery(qname, lg, nameservers, rrtype, verbose, false)
}

// authDNSQuery is AuthDNSQuery. With authoritative set, only an authoritative
// NOERROR reply (AA set) is taken, with an answer or without; any other reply
// moves on to the next server, whatever its answer section holds. NS
// revalidation (revalidateReferralNS) asks so: what it takes is cached as the
// zone's answer, an unsigned NS RRset with no signature to check it by, so it
// must come from a server that speaks for the zone, and say it has answered.
func authDNSQuery(qname string, lg *log.Logger, nameservers []string,
	rrtype uint16, verbose, authoritative bool) (*core.RRset, int, error) {
	var rrset core.RRset
	var rcode int

	m := authQueryMsg(qname, rrtype)
	for _, ns := range nameservers {
		ns = authServerAddr(ns)
		r, err := authExchange(m, ns)
		if err != nil {
			if verbose {
				lg.Printf("AuthDNSQuery: no reply from %s: %v", ns, err)
			}
			continue // go to next server
		}
		if qerr := replyMatchesQuery(r, m); qerr != nil {
			lg.Printf("AuthDNSQuery: discarding a reply from %s: %v", ns, qerr)
			continue
		}
		rcode = r.MsgHdr.Rcode
		if authoritative && (!r.Authoritative || rcode != dns.RcodeSuccess) {
			if verbose {
				lg.Printf("AuthDNSQuery: discarding a reply from %s: not an authoritative NOERROR (AA %t, rcode %s)",
					ns, r.Authoritative, dns.RcodeToString[rcode])
			}
			continue // go to next server
		}
		if len(r.Answer) == 0 {
			if rcode == dns.RcodeSuccess {
				return &rrset, rcode, nil // no point in continuing
			}
			continue // go to next server
		}
		if verbose {
			lg.Printf("*** AuthDNSQuery: there is stuff in Answer section:")
			lg.Printf("*** AuthDNSQuery:\n%s", PrintMsgSection("Answer", r.Answer, 130))
		}
		// Only the RRset asked for is taken, and only the signatures over it:
		// a record at another name, or in another class, is not part of it
		// even when its type is right, and the question checked above does
		// not make it so.
		q := m.Question[0]
		var found core.RRset
		for _, rr := range r.Answer {
			h := rr.Header()
			if !strings.EqualFold(h.Name, q.Name) || h.Class != q.Qclass {
				lg.Printf("Got a %s RR for %s when looking for %s %s",
					dns.TypeToString[h.Rrtype], h.Name, qname,
					dns.TypeToString[rrtype])
				continue
			}
			switch t := h.Rrtype; t {
			case rrtype:
				found.RRs = append(found.RRs, rr)
			case dns.TypeRRSIG:
				if sig, ok := rr.(*dns.RRSIG); ok && sig.TypeCovered == rrtype {
					found.RRSIGs = append(found.RRSIGs, rr)
				}
			default:
				lg.Printf("Got a %s RR when looking for %s %s",
					dns.TypeToString[t], qname,
					dns.TypeToString[rrtype])
			}
		}
		if len(found.RRs) == 0 {
			lg.Printf("AuthDNSQuery: discarding a reply from %s: its answer holds no %s %s RRset",
				ns, qname, dns.TypeToString[rrtype])
			continue
		}
		return &found, rcode, nil
	}
	return &rrset, rcode, fmt.Errorf("no Answers found from any auth server looking up '%s %s'", qname, dns.TypeToString[rrtype])
}

// ServerAddrXportTuple represents one prioritized query candidate: a server,
// one of its addresses, and the transport to use for the attempt.
// Rank is the index of Transport in candidateTransports for this
// (qname, server) — 0 is the OOTS share-weighted winner. Family is the
// address family selection decided on: that of the address the attempt
// would dial then (attemptKey), a redirect target's or the server's own.
// FamilyUnknown for a tuple made elsewhere. Probe is whether selection let
// the tuple through as that family's recovery probe (ShouldProbe), the
// family being suspect. backoffProbe is the claim of a tuple sent although
// its endpoint is in backoff, every endpoint of the zone being so
// (orBackoffProbe); nil for any other tuple.
type ServerAddrXportTuple struct {
	Server       *cache.AuthServer
	Addr         string
	NSName       string
	Transport    core.Transport
	Rank         int
	Family       cache.AddressFamily
	Probe        bool
	backoffProbe *backoffClaim
}

// hostLocalAddr reports whether addr, a bare IP literal, reaches this host: a
// loopback address (127.0.0.0/8, ::1), or an unspecified one (0.0.0.0, ::),
// which the kernel also delivers locally.
func hostLocalAddr(addr string) bool {
	if i := strings.IndexByte(addr, '%'); i >= 0 {
		addr = addr[:i] // an IPv6 zone
	}
	ip := net.ParseIP(addr)
	return ip != nil && (ip.IsLoopback() || ip.IsUnspecified())
}

// mayQueryAddr reports whether a query may go to server at addr. An address on
// this host is used only if the operator configured it for the server (a
// stub's, RRsetCacheT.AddStub), or with the allow-loopback-nameservers option:
// a referral, glue or an address lookup must not be able to point the resolver
// at services on its own host (#831). The test is the address, not the server:
// glue can add addresses to a stub's server too.
func mayQueryAddr(server *cache.AuthServer, addr string, allowHostLocal bool) bool {
	return allowHostLocal || !hostLocalAddr(addr) || server.IsConfiguredAddr(addr)
}

// allowHostLocalServers reports whether allow-loopback-nameservers is set.
func (imr *Imr) allowHostLocalServers() bool {
	return imr.Options[OptAllowLoopbackNameservers] == "true"
}

// prioritizeServers returns a flat, prioritized list of
// (server, addr, transport) tuples for the IMR to try in order.
//
// For each (server, addr):
//   - Skip an address on this host, unless mayQueryAddr allows it.
//   - Emit one tuple per available transport, filtered against the
//     per-(addr, transport) backoff on both the server and the
//     enclosing zone (lame-delegation tracking).
//   - Rank mirrors candidateTransports order (OOTS share winner = 0).
//   - Final order: ascending Rank, then ascending RTT within the same
//     Rank, so a faster fallback cannot leapfrog the share-picked winner.
//
// privacy is passed through to candidateTransports: PrivacyStrict excludes
// Do53 tuples, and a server with no encrypted transport then contributes no
// tuples at all.
//
// qtype picks the zone whose backoff applies: the zone holding the data, which
// for a DS is the parent's, the zone of the servers the DS query goes to.
func (imr *Imr) prioritizeServers(qname string, qtype uint16, serverMap map[string]*cache.AuthServer, privacy edns0.PrivacyLevel) (string, *cache.Zone, []ServerAddrXportTuple) {
	return imr.prioritizeServersFor(context.Background(), qname, qtype, serverMap, privacy)
}

// prioritizeServersFor is prioritizeServers for the query ctx belongs to. The
// server's backoff and the zone's lameness are those of the address and port
// an attempt would dial (attemptKey), which depends on ctx: a context marked
// withDefaultEndpoints dials the server's own address whatever its signal
// says.
func (imr *Imr) prioritizeServersFor(ctx context.Context, qname string, qtype uint16, serverMap map[string]*cache.AuthServer, privacy edns0.PrivacyLevel) (string, *cache.Zone, []ServerAddrXportTuple) {
	return imr.selectServerTuples(ctx, qname, qtype, serverMap, privacy, true, nil)
}

// tupleSkip, when given to selectServerTuples, leaves out a tuple whose
// attempt would dial addr at port over t at server, the instance dialed (the
// nameserver's own, or a redirect target's): an endpoint a pass has already
// tried (anotherPassAfter). It is asked after the backoff tests and
// before the family test, so that a suspect family's probe is not reserved
// for a tuple that is left out.
type tupleSkip func(server *cache.AuthServer, addr string, port uint16, t core.Transport) bool

// selectServerTuples is prioritizeServersFor, which it is with warn set and
// no skip. Without warn it says nothing when no tuple is left: the query loop
// asks first, and waits for its servers' transport signals before it gives up
// on them (awaitUsableTuples).
func (imr *Imr) selectServerTuples(ctx context.Context, qname string, qtype uint16, serverMap map[string]*cache.AuthServer, privacy edns0.PrivacyLevel, warn bool, skip tupleSkip) (string, *cache.Zone, []ServerAddrXportTuple) {
	zoneName, _, _ := imr.Cache.FindClosestKnownZoneFor(qname, qtype)
	var zone *cache.Zone
	if zoneName != "" {
		if z, ok := imr.Cache.ZoneMap.Get(zoneName); ok {
			zone = z
		}
	}

	allowHostLocal := imr.allowHostLocalServers()
	var tuples []ServerAddrXportTuple
	var suspectTuples []ServerAddrXportTuple
	for nsname, server := range serverMap {
		transports := candidateTransports(server, qname, privacy)
		if len(transports) == 0 {
			continue
		}
		if server == nil {
			// GetAddrs is nil-safe, so this does not crash -- but a nil entry
			// and a server with no addresses are different faults, and saying
			// "no addresses" about a nil entry sends the reader looking for a
			// nameserver that was never there.
			imr.noteServerProblem(zoneName, nsname, "nil server entry in the server map")
			continue
		}
		addrs := server.GetAddrs()
		if len(addrs) == 0 {
			// A server in the map with no addresses contributes nothing and,
			// until now, said nothing either -- indistinguishable in the logs
			// from a server that was tried and failed. It is never normal: it
			// is either a defect in how the map was populated, or a delegation
			// whose nameserver has no address records. Worth a line even when
			// other servers carry the query, because nothing else will ever
			// mention it.
			imr.noteServerProblem(zoneName, nsname, "no addresses")
			continue
		}
		for _, addr := range addrs {
			if !mayQueryAddr(server, addr, allowHostLocal) {
				imr.noteServerProblem(zoneName, nsname, "address "+addr+" is on this host (allow-loopback-nameservers is not set)")
				continue
			}
			for rank, t := range transports {
				// What the attempt would dial (attemptKey): the endpoint's
				// address and port, where both the backoff of the instance
				// dialed (the server's own, or a redirect target's) and the
				// zone's lameness are read. A target whose addresses are not
				// known is looked up from here, so that the default
				// endpoint's backoff does not keep it from being found.
				d, ok := imr.attemptKey(ctx, server, zone, addr, t, true)
				if !ok || !d.server.IsEndpointAddrAvailable(d.addr, d.keyPort, t) {
					if imr.Debug {
						imr.lgDns().Debug("prioritizeServers: skipping (addr,transport) due to server backoff",
							"addr", addr, "dial", cache.JoinDialAddr(d.addr, d.keyPort), "transport", core.TransportToString[t], "ns", nsname)
					}
					continue
				}
				if zone != nil && !zone.IsZoneEndpointAvailable(d.addr, d.keyPort, t) {
					if imr.Debug {
						imr.lgDns().Debug("prioritizeServers: skipping (addr,transport) due to zone backoff",
							"addr", addr, "dial", cache.JoinDialAddr(d.addr, d.keyPort), "transport", core.TransportToString[t], "ns", nsname, "zone", zoneName)
					}
					continue
				}
				if skip != nil && skip(d.server, d.addr, d.keyPort, t) {
					continue
				}
				// Address-family deprioritization (W8). If the local host's
				// v4 or v6 path is currently suspect, suppress those tuples
				// — but let one through per ProbeInterval as a recovery
				// probe, appended after the healthy bucket. The family is
				// that of the address dialed: a redirect target's may not be
				// the glue's.
				fam := cache.FamilyOf(d.addr)
				tup := ServerAddrXportTuple{
					Server: server, Addr: addr, NSName: nsname, Transport: t, Rank: rank, Family: fam,
				}
				if imr.FamilyTracker.IsSuspect(fam) {
					if imr.FamilyTracker.ShouldProbe(fam) {
						tup.Probe = true
						suspectTuples = append(suspectTuples, tup)
					} else if imr.Debug {
						imr.lgDns().Debug("prioritizeServers: skipping suspect-family (addr,transport)",
							"addr", addr, "transport", core.TransportToString[t], "family", int(fam))
					}
					continue
				}
				tuples = append(tuples, tup)
			}
		}
	}

	if warn && len(tuples) == 0 && len(suspectTuples) == 0 {
		imr.warnNoTuples(ctx, qname, zoneName, zone, serverMap, privacy)
	}

	sortTuplesByRankThenRTT(tuples, func(tup ServerAddrXportTuple) (time.Duration, bool) {
		return imr.tupleRTT(ctx, zone, tup)
	})
	// Suspect-family tuples (if any) follow the healthy ones — they're
	// reachable in principle, just deprioritized while the family is suspect.
	tuples = append(tuples, suspectTuples...)
	return zoneName, zone, tuples
}

// warnNoTuples says that no (server, addr, transport) tuple is left for
// qname, and why (explainNoTuples). A zero-tuple result is always a dead end:
// the query loop never runs, the caller sees attempts==0, and the only trace
// is a phrase inside an error string. It is never normal, so it is said at
// WARN, and not gated on debug, because this is exactly the state that is
// impossible to diagnose after the fact.
func (imr *Imr) warnNoTuples(ctx context.Context, qname, zoneName string, zone *cache.Zone, serverMap map[string]*cache.AuthServer, privacy edns0.PrivacyLevel) {
	imr.lgDns().Warn("prioritizeServers: no usable (server, addr, transport) tuples; the query cannot be sent",
		"qname", qname, "zone", zoneName, "servers", len(serverMap),
		"privacy", privacy.String(), "why", imr.explainNoTuplesFor(ctx, serverMap, zone, qname, privacy, imr.allowHostLocalServers()))
}

// backoffProbeHold is how long a probe of an endpoint in backoff
// (claimBackoffProbe) holds back the next probe of it, counted from the
// claim: an endpoint that stays down is asked at most once in that time.
// While the probe's exchange runs, the claim holds until it ends
// (backoffClaim.holdForExchange), so that two are never in flight at once.
// A variable so that a test can shorten it.
var backoffProbeHold = core.DefaultClientTimeout

// backoffProbeExchangeHold is how long the claim of a probe holds once its
// exchange has begun (backoffClaim.holdForExchange): longer than an exchange
// can take, which may be more than backoffProbeHold. A Do53 exchange is a
// UDP leg and, after a truncated answer or a transient error, a TCP leg,
// whose dial and read each take up to the client's timeout: three timeouts.
// A DoT exchange is a dial and a read. On top of those comes one timeout of
// margin: each leg's deadline is set only when that leg starts, and some
// time passes between holdForExchange and the start of the exchange, so
// three timeouts exactly could run out just before the exchange ended. The
// claim is given back its own hold when the exchange ends
// (backoffClaim.exchangeEnded), or for lameness on the zone when it is booked
// (backoffClaim.bookZoneLameness); this bound only matters should neither
// come.
const backoffProbeExchangeHold = 4 * core.DefaultClientTimeout

// selectOrProbe is the query loop's last selection (awaitUsableTuples):
// selectServerTuples, and the probe of an endpoint in backoff when it leaves
// no usable tuple (orBackoffProbe).
func (imr *Imr) selectOrProbe(ctx context.Context, qname string, qtype uint16, serverMap map[string]*cache.AuthServer, privacy edns0.PrivacyLevel) (string, *cache.Zone, []ServerAddrXportTuple) {
	zoneName, zone, tuples := imr.selectServerTuples(ctx, qname, qtype, serverMap, privacy, false, nil)
	return imr.orBackoffProbe(ctx, qname, qtype, serverMap, privacy, zoneName, zone, tuples)
}

// orBackoffProbe is the query loop's answer to a selection, tuples, that
// leaves nothing to dial: the query goes to the endpoint whose backoff ends
// first rather than to none (#1217). One refused or lost query to the only
// server of a zone (a private root, a stub zone with one server), or one
// SERVFAIL from it while it loaded the zone, used to take everything under it
// down for the whole backoff, and no query was sent that could learn that the
// server answers again.
//
// Nothing to dial is no tuple at all, or, for a DNSKEY query under the
// transport bypass (dnskeyTransportBypass), no tuple whose bypass attempt
// (resolveDNSKEYAttempt) dials a usable endpoint: the bypass dials its own
// transport whatever the tuple's, and a usable tuple over Do53 sent nothing
// while the stream transport it was bypassed onto was in backoff.
//
// The probe is claimed on each backoff that holds the endpoint
// (backoffClaim), so a burst of queries sends one, not one each: a query that
// finds the endpoint claimed probes the one whose backoff ends next, and with
// none left it is not sent, as before. A probe that fails is not recorded
// against the endpoint, nor against its address family: it leaves the
// backoff as it was, neither longer nor counted again (#913, #946). Nor does
// an answer with an rcode on the ordinary schedule lengthen the backoff it
// confirms (askServers): for a server with no zone, a REFUSED, NOTAUTH or
// SERVFAIL leaves the server backoff as it was (probeAnswerKeepsBackoff).
// With a zone, a SERVFAIL is not booked while the zone's backoff holds the
// endpoint; when only the server backoff held it, the SERVFAIL is booked on
// the zone, as any is, with the zone's next probe claimed. Either way the
// server backoff is then cleared, the server having answered. Lameness
// (cache.RcodeIsLame) is booked before the server backoff is cleared: on
// the zone, or with no zone in its place. Any other answer clears the
// backoff, as it always does. A minimisation step books
// none of these answers, and its probe, so answered, gives its claim back
// for the original question (backoffClaim.releaseAnswered). A query that
// stalled past its claim's hold sends nothing: the probe may be another
// query's by then (backoffClaim.mayDial). Once sent, the probe holds its
// claim until its exchange ends, however long that takes
// (backoffClaim.holdForExchange).
//
// An endpoint held back as lame or broken (cache.RcodeIsLame: REFUSED,
// NOTAUTH, NOTIMP) is not probed, nor one whose endpoint cannot be resolved.
// A transport sent to a target every address of which is held back is probed
// at the target's address whose backoff ends first (targetProbeEndpoints):
// strict privacy may leave nothing else.
// One on an address family held suspect is probed only as that family's
// probe as well (FamilyTracker.ShouldProbe): selection reserves the family's
// probe only for a tuple not in backoff, and while every endpoint left was,
// neither probe reached them until the suspect window ran out. With no probe
// to send and no tuple, it says why nothing can be sent, as prioritizeServers
// does.
func (imr *Imr) orBackoffProbe(ctx context.Context, qname string, qtype uint16, serverMap map[string]*cache.AuthServer, privacy edns0.PrivacyLevel, zoneName string, zone *cache.Zone, tuples []ServerAddrXportTuple) (string, *cache.Zone, []ServerAddrXportTuple) {
	bypass := imr.dnskeyTransportBypass(qname, qtype, privacy)
	if len(tuples) > 0 && (!bypass || imr.someDNSKEYAttemptUsable(ctx, zone, tuples)) {
		return zoneName, zone, tuples
	}
	if tup, ends, ok := imr.claimBackoffProbe(ctx, qname, serverMap, zone, privacy, bypass); ok {
		if testHookBackoffProbeClaimed != nil {
			testHookBackoffProbeClaimed(qname, tup)
		}
		imr.lgDns().Info("every usable (server, addr, transport) tuple is in backoff; sending to the one whose backoff ends first",
			"qname", qname, "zone", zoneName, "ns", tup.NSName, "addr", tup.Addr,
			"transport", core.TransportToString[tup.Transport], "backoff-ends", ends.Format(time.RFC3339),
			"family-probe", tup.Probe)
		return zoneName, zone, []ServerAddrXportTuple{tup}
	}
	if len(tuples) == 0 {
		imr.warnNoTuples(ctx, qname, zoneName, zone, serverMap, privacy)
	}
	return zoneName, zone, tuples
}

// testHookBackoffProbeClaimed, when set, is called with the query's qname and
// the tuple each time orBackoffProbe claims a backoff probe: the selection a
// test asserts on, which leaves no trace in the query's error when the probe
// sends nothing.
var testHookBackoffProbeClaimed func(qname string, tup ServerAddrXportTuple)

// testHookBackoffProbeScanned, when set, is called by claimBackoffProbe once
// it has found the endpoints to probe and before it claims one: where a test
// lets time pass between the two.
var testHookBackoffProbeScanned func()

// someDNSKEYAttemptUsable reports whether the DNSKEY bypass attempt of one of
// tuples (resolveDNSKEYAttempt) dials an endpoint that tryServer would dial:
// one usable for zone (endpointUsable), and, at a target's address, not of a
// family held suspect that selection reserved no probe for
// (suspectWithoutProbe), by the family and probe the tuple was selected with.
// An attempt tryServer refuses for its family sends nothing, as one to an
// endpoint in backoff does, and counted usable it kept the endpoint whose
// backoff ends first from being probed.
func (imr *Imr) someDNSKEYAttemptUsable(ctx context.Context, zone *cache.Zone, tuples []ServerAddrXportTuple) bool {
	for _, tup := range tuples {
		a := imr.resolveDNSKEYAttempt(ctx, tup.Server, zone, tup.Addr)
		if a.transport == 0 || a.err != nil || !endpointUsable(a.ep.server, zone, a.ep.addr, a.ep.keyPort, a.transport) {
			continue
		}
		if a.ep.redirect && imr.suspectWithoutProbe(attemptSelection{family: tup.Family, probe: tup.Probe}, a.ep.addr) {
			continue
		}
		return true
	}
	return false
}

// backoffClaim is the probe of an endpoint in backoff that a query claimed
// (claimBackoffProbe): on the server backoff of the instance dialed, on the
// zone's backoff, or on both, whichever held the endpoint back.
type backoffClaim struct {
	inst *cache.AuthServer // the instance the endpoint belongs to (endpointDial.server)
	key  cache.AddrXport   // the endpoint, at its key port, and the transport dialed
	// serverUntil and zoneUntil are when the claim on the server's and the
	// zone's backoff stops holding; zero where it holds none. serverHold
	// and zoneHold are when it stopped holding as claimed, before the
	// exchange held it longer (holdForExchange).
	serverUntil, serverHold time.Time
	zone                    *cache.Zone
	zoneUntil, zoneHold     time.Time
	// tracker, family and familyAt are the probe of a suspect address
	// family that the claim is too (FamilyTracker.ClaimProbe): familyAt is
	// when it was claimed, zero when the claim is no family's probe.
	tracker  *cache.FamilyTracker
	family   cache.AddressFamily
	familyAt time.Time
}

// claimEndpointProbe claims the probe of what an attempt over t would dial,
// d, on each backoff that holds it at now: srvHeld says the server's does,
// zoneHeld the zone's. It fails if either claim does, and then leaves
// neither. With neither held it claims nothing, and the claim it returns
// lets an attempt dial d only while d is usable (mayDial).
func claimEndpointProbe(d endpointDial, zone *cache.Zone, t core.Transport, srvHeld, zoneHeld bool, now time.Time) (*backoffClaim, bool) {
	c := &backoffClaim{inst: d.server, key: cache.AddrXport{Addr: d.addr, Port: d.keyPort, Transport: t}}
	if srvHeld {
		until, ok := d.server.ClaimEndpointBackoffProbe(d.addr, d.keyPort, t, now, backoffProbeHold)
		if !ok {
			return nil, false
		}
		c.serverUntil, c.serverHold = until, until
	}
	if zoneHeld {
		until, ok := zone.ClaimEndpointBackoffProbe(d.addr, d.keyPort, t, now, backoffProbeHold)
		if !ok {
			c.release()
			return nil, false
		}
		c.zone, c.zoneUntil, c.zoneHold = zone, until, until
	}
	return c, true
}

// holdForExchange is mayDial, asked as the last thing before the exchange,
// that also keeps the claim holding while the exchange runs
// (backoffProbeExchangeHold). The hold the claim was made with,
// backoffProbeHold, is one client timeout, and a Do53 exchange that falls
// back to TCP after its UDP leg, or a DoT one that is slow to connect, takes
// longer: the claim ran out while the probe was still in flight, and the
// next query sent a second probe beside it. Where mayDial reports false, so
// does it, and the probe is not sent: its claim is given back (release), as
// that of any probe that is not sent.
func (c *backoffClaim) holdForExchange(ep endpointDial, zone *cache.Zone, t core.Transport, now time.Time) bool {
	if !c.claims(ep, t) {
		return false
	}
	srv := ep.server.EndpointBackoffAt(ep.addr, ep.keyPort, t, now)
	zb := zone.EndpointBackoffAt(ep.addr, ep.keyPort, t, now)
	if srv.Lame || zb.Lame {
		return false
	}
	to := now.Add(backoffProbeExchangeHold)
	if srv.Held {
		if !ep.server.MoveEndpointBackoffProbe(ep.addr, ep.keyPort, t, c.serverUntil, now, to) {
			return false
		}
		c.serverUntil = to
	}
	if zb.Held {
		if c.zone != zone || !zone.MoveEndpointBackoffProbe(ep.addr, ep.keyPort, t, c.zoneUntil, now, to) {
			return false
		}
		c.zoneUntil = to
	}
	return true
}

// exchangeEnded gives the claim back the hold it was made with, now that
// the probe's exchange has ended and tryServer has booked its answer: the
// next probe of the endpoint waits until backoffProbeHold after this one was
// claimed, or goes at once when the exchange took longer than that. A claim
// that no longer holds is left as it is: one on a backoff the answer cleared
// is gone with it, one the booking of a SERVFAIL replaced with the zone's
// next probe (Zone.BookEndpointProbeAnswer) is that probe's, held for
// backoffProbeHold from the booking, and one on a zone's backoff the answer
// made lame was given its hold by the booking (bookZoneLameness), a lame
// entry holding no claim to move. Nil-safe.
func (c *backoffClaim) exchangeEnded(now time.Time) {
	if c == nil {
		return
	}
	if !c.serverUntil.IsZero() && c.inst.MoveEndpointBackoffProbe(c.key.Addr, c.key.Port, c.key.Transport, c.serverUntil, now, c.serverHold) {
		c.serverUntil = c.serverHold
	}
	if c.zone != nil && c.zone.MoveEndpointBackoffProbe(c.key.Addr, c.key.Port, c.key.Transport, c.zoneUntil, now, c.zoneHold) {
		c.zoneUntil = c.zoneHold
	}
}

// bookZoneLameness books rcode, lameness that answers the probe of ep over
// t, on zone's backoff, and gives c's claim on that backoff the hold it was
// made with in the same step (Zone.BookEndpointProbeLameness), as
// exchangeEnded gives it for any other answer once it is booked. Once the
// entry is lame exchangeEnded cannot: a lame entry holds no claim, and the
// exchange's hold (holdForExchange) was left on it. A SERVFAIL booked over
// the lameness, by a query already in flight, then had the zone's next
// probe wait for the exchange hold instead of the probe's own. A claim that
// holds nothing on zone's backoff, or none at all (nil-safe), moves nothing,
// and the lameness is booked all the same.
func (c *backoffClaim) bookZoneLameness(zone *cache.Zone, ep endpointDial, t core.Transport, rcode uint8, debug bool) {
	var until, hold time.Time
	if c.claims(ep, t) && c.zone == zone {
		until, hold = c.zoneUntil, c.zoneHold
	}
	if zone.BookEndpointProbeLameness(ep.addr, ep.keyPort, t, rcode, until, hold, debug) {
		c.zoneUntil = hold
	}
}

// mayDial reports whether an attempt holding claim c may dial ep over t for
// zone although ep is not usable: c is the claim of that endpoint, nothing
// holds it back as lame, and each backoff that holds it is one on which c
// itself holds the probe, of that zone for the zone's. A probe of the
// endpoint that another query claimed once c ran out, the query having
// stalled past its hold, allows nothing: two would be in flight. A nil claim
// allows nothing.
func (c *backoffClaim) mayDial(ep endpointDial, zone *cache.Zone, t core.Transport, now time.Time) bool {
	if !c.claims(ep, t) {
		return false
	}
	srv := ep.server.EndpointBackoffAt(ep.addr, ep.keyPort, t, now)
	zb := zone.EndpointBackoffAt(ep.addr, ep.keyPort, t, now)
	switch {
	case srv.Lame || zb.Lame:
		return false
	case srv.Held && !ep.server.HoldsEndpointBackoffProbeClaim(ep.addr, ep.keyPort, t, c.serverUntil, now):
		return false
	case zb.Held && (c.zone != zone || !zone.HoldsEndpointBackoffProbeClaim(ep.addr, ep.keyPort, t, c.zoneUntil, now)):
		return false
	}
	return true
}

// claims reports whether c is the claim of ep over t: of the instance ep
// belongs to, at its address and key port. A nil claim is of nothing.
func (c *backoffClaim) claims(ep endpointDial, t core.Transport) bool {
	return c != nil && ep.server == c.inst && c.key == (cache.AddrXport{Addr: ep.addr, Port: ep.keyPort, Transport: t})
}

// release ends the claim, for a query that sends no probe after all: the
// next query may probe the endpoint at once, rather than when the claim
// would have stopped holding. So may the next query on a suspect address
// family, when the claim was that family's probe too: held, it kept every
// endpoint of the family from being probed until the family's probe
// interval had passed. Nil-safe.
func (c *backoffClaim) release() {
	if c == nil {
		return
	}
	if !c.serverUntil.IsZero() {
		c.inst.ReleaseEndpointBackoffProbe(c.key.Addr, c.key.Port, c.key.Transport, c.serverUntil)
	}
	if c.zone != nil {
		c.zone.ReleaseEndpointBackoffProbe(c.key.Addr, c.key.Port, c.key.Transport, c.zoneUntil)
	}
	if !c.familyAt.IsZero() {
		c.tracker.ReleaseProbe(c.family, c.familyAt)
		c.familyAt = time.Time{}
	}
}

// releaseUnused ends the claim for a query whose exchange was not its probe:
// the attempt dialed an endpoint usable after all, of address family fam,
// that tryServer chose instead of the one claimed, as a signal update or an
// answer to another query may leave it. The claim on the backoffs is given
// back, as release gives it, and so is the probe of the claim's address
// family unless fam is that family: the exchange was then the family's probe,
// and tryServer recorded its result as one. Kept, a family's probe the
// exchange did not use held every endpoint of the family back from probing
// until the family's probe interval had passed. Nil-safe.
func (c *backoffClaim) releaseUnused(fam cache.AddressFamily) {
	if c == nil {
		return
	}
	if fam == c.family {
		c.familyAt = time.Time{}
	}
	c.release()
}

// releaseAnswered ends the claim of a probe that was sent and answered, for
// a query whose answer is not the one the probe is for and books nothing: a
// minimisation step's (tryServer). A backoff the answer cleared took its
// claim with it; the claim on one it left as it was is ended here. The
// question sent next, the original one, is then the probe of the endpoint.
// Held, the claim kept it from being sent at all. The probe of the claim's
// address family is not given back: the exchange was that probe, and
// tryServer recorded its result as one. Nil-safe.
func (c *backoffClaim) releaseAnswered() {
	if c == nil {
		return
	}
	c.familyAt = time.Time{}
	c.release()
}

// claimBackoffProbe finds the tuples of serverMap that selection leaves out
// only for a backoff of the endpoint an attempt would dial (attemptKey, or
// under the DNSKEY bypass resolveDNSKEYAttempt): the server backoff of the
// instance dialed, the zone's backoff on the ordinary schedule, or both, and
// neither as lame. An attempt sent to a target every address of which is
// held back would dial nothing, and one sent to a target's address of a
// suspect family is no probe of a backoff: their endpoints are then the
// target's addresses (probeEndpoints), and the probe dials the one it
// claimed (claimedTargetEndpoint). It claims the probe of the one whose
// backoff ends first, the later of the two, that no other query has claimed,
// and returns that tuple, holding the claim (backoffProbe), and when its
// backoff ends. A tuple on a suspect address family is returned only when
// the family's probe is due as well (FamilyTracker.ShouldProbe), and is then
// that probe too.
func (imr *Imr) claimBackoffProbe(ctx context.Context, qname string, serverMap map[string]*cache.AuthServer, zone *cache.Zone, privacy edns0.PrivacyLevel, bypass bool) (ServerAddrXportTuple, time.Time, bool) {
	type candidate struct {
		tup  ServerAddrXportTuple
		at   endpointDial
		ends time.Time
	}
	now := time.Now()
	allowHostLocal := imr.allowHostLocalServers()
	var candidates []candidate
	add := func(tup ServerAddrXportTuple, d endpointDial) {
		srv := d.server.EndpointBackoffAt(d.addr, d.keyPort, tup.Transport, now)
		zb := zone.EndpointBackoffAt(d.addr, d.keyPort, tup.Transport, now)
		if srv.Lame || zb.Lame || (!srv.Held && !zb.Held) {
			return
		}
		ends := srv.Ends
		if zb.Held && zb.Ends.After(ends) {
			ends = zb.Ends
		}
		tup.Family = cache.FamilyOf(d.addr)
		candidates = append(candidates, candidate{tup: tup, at: d, ends: ends})
	}
	for nsname, server := range serverMap {
		if server == nil {
			continue
		}
		transports := candidateTransports(server, qname, privacy)
		if len(transports) == 0 {
			continue
		}
		for _, addr := range server.GetAddrs() {
			if !mayQueryAddr(server, addr, allowHostLocal) {
				continue
			}
			if bypass {
				// The bypass dials one transport for every tuple of the
				// address: the probe is of that endpoint, and claimed by
				// what tryServer will dial.
				a := imr.resolveDNSKEYAttempt(ctx, server, zone, addr)
				if a.transport == 0 {
					continue
				}
				for _, d := range imr.probeEndpoints(server, a.transport, a.ep, a.err) {
					add(ServerAddrXportTuple{Server: server, Addr: addr, NSName: nsname, Transport: a.transport}, d)
				}
				continue
			}
			for rank, t := range transports {
				d, err := imr.attemptEndpoint(ctx, server, zone, addr, t, false)
				for _, d := range imr.probeEndpoints(server, t, d, err) {
					add(ServerAddrXportTuple{Server: server, Addr: addr, NSName: nsname, Transport: t, Rank: rank}, d)
				}
			}
		}
	}
	slices.SortFunc(candidates, func(a, b candidate) int {
		if c := a.ends.Compare(b.ends); c != 0 {
			return c
		}
		return cmp.Compare(a.tup.Rank, b.tup.Rank)
	})
	if testHookBackoffProbeScanned != nil {
		testHookBackoffProbeScanned()
	}
	for _, c := range candidates {
		// Each claim is judged when it is made, not when the scan began: a
		// probe another query claimed may have run out since, and taken as
		// still holding it kept the endpoint from being probed. So may a
		// backoff that held the endpoint, or one begin. An endpoint that no
		// backoff holds any longer is returned with nothing claimed, and
		// tryServer dials it as usable.
		at := time.Now()
		srv := c.at.server.EndpointBackoffAt(c.at.addr, c.at.keyPort, c.tup.Transport, at)
		zb := zone.EndpointBackoffAt(c.at.addr, c.at.keyPort, c.tup.Transport, at)
		if srv.Lame || zb.Lame {
			continue
		}
		claim, ok := claimEndpointProbe(c.at, zone, c.tup.Transport, srv.Held, zb.Held, at)
		if !ok {
			continue
		}
		if imr.FamilyTracker.IsSuspect(c.tup.Family) {
			// The family's probe is reserved only once the backoff's is
			// claimed: ClaimProbe uses it up. The claim holds it from
			// then on, and gives it back with the backoff's when the
			// probe is not sent (release).
			at, ok := imr.FamilyTracker.ClaimProbe(c.tup.Family)
			if !ok {
				claim.release()
				continue
			}
			claim.tracker, claim.family, claim.familyAt = imr.FamilyTracker, c.tup.Family, at
			c.tup.Probe = true
		}
		c.tup.backoffProbe = claim
		return c.tup, c.ends, true
	}
	return ServerAddrXportTuple{}, time.Time{}, false
}

// probeEndpoints is what the probe of an endpoint in backoff may dial for an
// attempt over t at server that resolved to d, or failed with err: d itself,
// or, when the attempt would dial nothing because every address of the
// target the signal sends t to is held back (errEndpointUnavailable), each of
// those addresses (targetProbeEndpoints). Nothing for any other failure.
// When d is an address of a target that is of an address family held
// suspect, the target's other addresses are taken as well: such an address
// is picked only when no other is usable (chooseEndpointAddr), selection
// lets it through only as its family's probe, and d itself, in no backoff,
// is no probe of one. Without them, a target with one address in backoff
// and one of a suspect family whose probe was not due sent nothing, under
// strict privacy, until the backoff ran out.
func (imr *Imr) probeEndpoints(server *cache.AuthServer, t core.Transport, d endpointDial, err error) []endpointDial {
	var unavailable errEndpointUnavailable
	switch {
	case err == nil && imr.suspectTargetAddr(d):
		return append([]endpointDial{d}, imr.targetProbeEndpoints(server, t)...)
	case err == nil:
		return []endpointDial{d}
	case errors.As(err, &unavailable):
		return imr.targetProbeEndpoints(server, t)
	}
	return nil
}

// suspectTargetAddr reports whether d is an address of a redirect target
// that is of an address family held suspect.
func (imr *Imr) suspectTargetAddr(d endpointDial) bool {
	return d.redirect && imr.FamilyTracker.IsSuspect(cache.FamilyOf(d.addr))
}

// claimedTargetEndpoint is the endpoint a probe dials, under sel, for an
// attempt over t at server that resolved to ep, or to nothing, failing with
// err: the target's address the probe claimed (sel.backoffProbe,
// targetProbeEndpoints), while the signal still sends t to that target and
// the address is still one of the target's. Only for an attempt that would
// send nothing otherwise: one that nothing but the backoff of the target's
// addresses holds back (errEndpointUnavailable), or one resolved to a
// target's address of a suspect family that selection reserved no probe for
// (suspectWithoutProbe), which tryServer refuses. Resolved afresh, the
// attempt is refused, and the probe selection claimed was never sent. ok is
// false otherwise: the attempt goes where it resolved, or fails as it would
// without the claim.
func (imr *Imr) claimedTargetEndpoint(server *cache.AuthServer, t core.Transport, ep endpointDial, err error, sel attemptSelection) (endpointDial, bool) {
	c := sel.backoffProbe
	var unavailable errEndpointUnavailable
	switch {
	case c == nil:
		return endpointDial{}, false
	case errors.As(err, &unavailable):
	case err == nil && ep.redirect && imr.suspectWithoutProbe(sel, ep.addr):
	default:
		return endpointDial{}, false
	}
	for _, d := range imr.targetProbeEndpoints(server, t) {
		if c.claims(d, t) {
			return d, true
		}
	}
	return endpointDial{}, false
}

// awaitUsableTuples is prioritizeServersFor for the query loop. When no
// (server, addr, transport) tuple is left, a server may only be waiting for
// its transport signal: its one transport so far, Do53, is in backoff, and
// the lookup that would give it others is running, or has not been made. The
// query then starts or joins those lookups and waits for them, as a strict
// query does (awaitTransportSignalsUntil), and selects again.
//
// Without it a query that a referral had just brought to a server with no
// Do53 failed while that server's signal was being validated: both had tried
// the server over Do53 first and been refused, and the referral was followed
// before the signal could be installed (#1065).
//
// Before it selects, it waits for the signal lookups of the servers that are
// still looking theirs up (awaitRunningSignalLookups), so that the query goes
// out over what the signal offers rather than over Do53 first.
//
// When the wait leaves no tuple either, or none a DNSKEY bypass attempt can
// dial, the query goes to the endpoint whose backoff ends first
// (orBackoffProbe).
func (imr *Imr) awaitUsableTuples(ctx context.Context, budget *signalWaitBudget, qname string, qtype uint16, serverMap map[string]*cache.AuthServer, privacy edns0.PrivacyLevel) (string, *cache.Zone, []ServerAddrXportTuple) {
	imr.awaitRunningSignalLookups(ctx, budget, qtype, serverMap)
	zoneName, zone, tuples := imr.selectServerTuples(ctx, qname, qtype, serverMap, privacy, false, nil)
	if len(tuples) > 0 {
		return imr.orBackoffProbe(ctx, qname, qtype, serverMap, privacy, zoneName, zone, tuples)
	}
	// Only a server with an address can be made usable by its signal. One
	// without is the address fallback's to resolve, after this pass, and
	// waiting for its signal first only held that up.
	withAddrs := make(map[string]*cache.AuthServer, len(serverMap))
	for key, server := range serverMap {
		if server != nil && len(server.GetAddrs()) > 0 {
			withAddrs[key] = server
		}
	}
	if len(withAddrs) == 0 {
		return imr.prioritizeServersFor(ctx, qname, qtype, serverMap, privacy)
	}
	// The selection that ends the wait is the one used: selecting again could
	// lose a suspect family's probe tuple, which is let through once per
	// probe interval.
	budget.run(ctx, imr.strictWait(), func(wctx context.Context) bool {
		return imr.awaitTransportSignalsUntil(wctx, withAddrs, transportQueryReasonNoUsableTransport, func() bool {
			zoneName, zone, tuples = imr.selectServerTuples(ctx, qname, qtype, serverMap, privacy, false, nil)
			return len(tuples) > 0
		})
	})
	if len(tuples) > 0 {
		return imr.orBackoffProbe(ctx, qname, qtype, serverMap, privacy, zoneName, zone, tuples)
	}
	return imr.selectOrProbe(ctx, qname, qtype, serverMap, privacy)
}

// awaitRunningSignalLookups waits, within the query's budget, for the
// transport-signal lookups of the servers in serverMap that have an address
// and no signal yet: until one of the servers has a signal, or every lookup
// has ended. A server with a signal already ends it at once, and whichever
// lookup ends first is looked at first, so a lookup that never ends does not
// hold up a server whose signal has come in. A lookup is waited for when it
// is running, typically the one the referral that brought the query here
// started (always-query-for-transport), and with always-query-for-transport
// it is started when it is not. A server whose signal is denied, or whose
// lookup failed and is cooling down, is not waited for.
//
// The query then goes out over what the signal offers. Without the wait it
// went to the server over Do53 first, before the signal was in. A server
// that refuses queries over Do53 answered REFUSED, and the refusal put Do53
// to it in the zone's backoff. A nameserver named inside its own zone has
// its signal in that zone, so the signal lookup was left with nothing to
// send if it had not sent its query yet, and every query to the zone failed
// until the backoff ran out, then failed the same way again (#1116).
//
// A transport-signal lookup, and what it asks on the way, never waits
// (awaitTransportSignalsUntil). Nor do DNSKEY and DS queries: they validate
// signals, and a lookup validates a denial with a context of its own, so its
// DNSKEY query would otherwise wait for the very lookup it serves until the
// budget ran out.
func (imr *Imr) awaitRunningSignalLookups(ctx context.Context, budget *signalWaitBudget, qtype uint16, serverMap map[string]*cache.AuthServer) {
	if qtype == dns.TypeDNSKEY || qtype == dns.TypeDS || inTransportSignalLookup(ctx) {
		return
	}
	withAddrs := make(map[string]*cache.AuthServer, len(serverMap))
	for key, server := range serverMap {
		if server != nil && len(server.GetAddrs()) > 0 {
			withAddrs[key] = server
		}
	}
	signalled := func() bool {
		for _, server := range withAddrs {
			if len(server.GetTransportWeights()) > 0 {
				return true
			}
		}
		return false
	}
	if len(withAddrs) == 0 || signalled() {
		return
	}
	budget.run(ctx, imr.strictWait(), func(wctx context.Context) bool {
		return imr.awaitTransportSignalsUntil(wctx, withAddrs, transportQueryReasonNewServer, signalled)
	})
}

// tupleSelection is one selection of a query's (server, addr, transport)
// tuples, with the zone whose backoff applied (selectServerTuples).
type tupleSelection struct {
	zoneName string
	zone     *cache.Zone
	tuples   []ServerAddrXportTuple
	// tried is the endpoints the pass before tried, which the selection
	// left out (anotherPassAfter): the next pass's attempts do not dial
	// them either (attemptSelection).
	tried map[passTuple]bool
}

// signalWaitBudget is what a query may spend waiting for transport signals:
// discovery.strict-wait in all, however many times it waits (the strict
// precheck, awaitUsableTuples, anotherPassAfter). Only the time spent
// waiting counts. Without it a query whose servers' lookups never ended
// waited strict-wait at the start of its pass and again after it.
//
// One query is the whole lookup, referrals and the lookups nested in it
// included: the budget travels on the context (signalWaitBudgetFor).
// Several of them may wait at once, hence the lock.
type signalWaitBudget struct {
	mu    sync.Mutex
	spent time.Duration
}

// signalWaitBudgetKey carries a query's signalWaitBudget on its context.
type signalWaitBudgetKey struct{}

// signalWaitBudgetFor returns the budget ctx carries, or a new one and a
// context carrying it.
func signalWaitBudgetFor(ctx context.Context) (context.Context, *signalWaitBudget) {
	if b, ok := ctx.Value(signalWaitBudgetKey{}).(*signalWaitBudget); ok && b != nil {
		return ctx, b
	}
	b := &signalWaitBudget{}
	return context.WithValue(ctx, signalWaitBudgetKey{}, b), b
}

// run calls wait with a context that ends when the budget is spent, or with
// ctx, and counts the time it took against the budget. Once the budget is
// spent, wait still runs, and starts its lookups, but does not wait.
func (b *signalWaitBudget) run(ctx context.Context, total time.Duration, wait func(context.Context) bool) bool {
	b.mu.Lock()
	left := total - b.spent
	b.mu.Unlock()
	if left < 0 {
		left = 0
	}
	wctx, cancel := context.WithTimeout(ctx, left)
	defer cancel()
	start := time.Now()
	ok := wait(wctx)
	b.mu.Lock()
	b.spent += time.Since(start)
	b.mu.Unlock()
	return ok
}

// strictWait is the tuning's discovery.strict-wait, or its default.
func (imr *Imr) strictWait() time.Duration {
	if imr.Tuning.Discovery.StrictWait > 0 {
		return imr.Tuning.Discovery.StrictWait
	}
	return defaultDiscoveryStrictWait
}

// passTuple is an endpoint a pass of the query loop has tried
// (anotherPassAfter): the instance the attempt went to, the nameserver or a
// redirect target, and the address and port it dialed (endpointDial) over the
// tuple's transport. A tuple whose attempt would now dial elsewhere, as a udp
// endpoint on 5353 that failed gives way to port 53 at the nameserver, is not
// one the pass tried.
type passTuple struct {
	server    *cache.AuthServer
	addr      string
	port      uint16
	transport core.Transport
}

// anotherPassSelectedHook, when set, runs in anotherPassAfter after the pass's
// first selection, before it waits: tests end or allow a lookup there.
var anotherPassSelectedHook func()

// anotherPassAfter decides whether a pass of the query loop that ran out of
// tuples without an answer is worth another, given the tuples it tried, and
// returns the selection the next pass is to use, or nil.
//
// It is when a tuple the pass did not try is available now. Typically a
// server's transport signal came in during the pass, while the query's own
// Do53 attempt to it was being refused: the server has transports the pass
// never had (#1065). Only tried tuples left: they failed without a backoff,
// and another pass would repeat them, unless a redirect target's lookup is
// running, whose addresses are tuples the pass never had. No tuple left at
// all: every one it tried went into backoff, and a server without a signal
// may have nothing else yet. It then waits, within the query's budget, until
// an untried tuple appears (awaitLookups): for the running lookups of the
// redirect targets the servers' signals send a transport the query may use
// to (targetLookupsRunning), and, unless tried tuples are left, for the
// signals of the servers that have an address and none, the two in one wait,
// so that neither spends the other's time. A query held to the default
// endpoints (withDefaultEndpoints), as a target's own address lookup is,
// never dials a target, and waits for none. A transport redirected to a
// target whose addresses are still being looked up goes to its default
// endpoint, the nameserver's own address, which may not serve it; once that
// attempt has failed, the target is the one thing left, and the first strict
// query to a cold target used to fail although its addresses came in a
// moment later.
//
// The wait selects again each time a lookup ends, and before it first
// waits: a target's retry mark may have run out since the first selection,
// and a selection starts the lookup of such a target itself, which the wait
// then takes on.
//
// The next pass uses the selection made here rather than selecting again:
// selecting reserves a suspect family's probe tuple (ShouldProbe), and a
// second selection within the probe interval would leave it out. The
// selection leaves out the endpoints the pass tried before it reserves a
// probe, so the next pass holds only the tuples it did not try, and a probe
// is not used up on a tuple that would be left out.
func (imr *Imr) anotherPassAfter(ctx context.Context, budget *signalWaitBudget, qname string, qtype uint16, serverMap map[string]*cache.AuthServer, privacy edns0.PrivacyLevel, tried map[passTuple]bool) *tupleSelection {
	sel := tupleSelection{tried: tried}
	triedLeft := false
	skip := func(server *cache.AuthServer, addr string, port uint16, t core.Transport) bool {
		if tried[passTuple{server, addr, port, t}] {
			triedLeft = true
			return true
		}
		return false
	}
	untried := func() bool {
		triedLeft = false
		sel.zoneName, sel.zone, sel.tuples = imr.selectServerTuples(ctx, qname, qtype, serverMap, privacy, false, skip)
		return len(sel.tuples) > 0
	}
	if untried() {
		return &sel
	}
	if anotherPassSelectedHook != nil {
		anotherPassSelectedHook()
	}
	unsignalled := map[string]*cache.AuthServer{}
	if !triedLeft {
		for key, server := range serverMap {
			if server != nil && len(server.GetAddrs()) > 0 && len(server.GetTransportWeights()) == 0 {
				unsignalled[key] = server
			}
		}
	}
	targets := !defaultEndpointsOnly(ctx)
	if budget.run(ctx, imr.strictWait(), func(wctx context.Context) bool {
		signals := imr.startSignalWaits(wctx, unsignalled, transportQueryReasonNoUsableTransport)
		return imr.awaitLookups(wctx, func() bool {
			busy := signals.running()
			return (targets && imr.targetLookupsRunning(serverMap, qname, privacy)) || busy
		}, untried)
	}) {
		return &sel
	}
	return nil
}

// attemptSelection is what selection decided for an attempt, which tryServer
// holds the attempt to: the address family it decided on and whether it
// reserved that family's probe (ServerAddrXportTuple.Family and Probe;
// FamilyUnknown for no decision), and the endpoints the pass before tried,
// which an extra pass's selection left out (tupleSelection.tried). Under the
// DNSKEY bypass it also carries the transport and endpoint the query loop
// resolved for the attempt and deduplicated it by (dnskeyAttempt), which
// tryServer dials rather than resolve them again. backoffProbe is
// ServerAddrXportTuple's: the claim under which the attempt may dial an
// endpoint in backoff (orBackoffProbe), which tryServer releases if it dials
// nothing, and gives back the part it did not use if it dials an endpoint
// usable after all instead (backoffClaim.releaseUnused). qminStep is a
// minimisation step's attempt (askServers with bookLameness false), whose
// SERVFAIL to such a probe tryServer books nothing for, and whose claim it
// gives back when the answer leaves the probe to the original question
// (backoffClaim.releaseAnswered). The zero value holds the attempt to
// nothing.
type attemptSelection struct {
	family       cache.AddressFamily
	probe        bool
	tried        map[passTuple]bool
	dnskey       *dnskeyAttempt
	backoffProbe *backoffClaim
	qminStep     bool
}

// suspectWithoutProbe reports whether addr, the address an attempt is about
// to dial, is of a family held suspect that selection reserved no probe for:
// it decided on another family, or on this one while it was healthy.
// FamilyUnknown is no decision, and holds nothing back.
func (imr *Imr) suspectWithoutProbe(sel attemptSelection, addr string) bool {
	fam := cache.FamilyOf(addr)
	if sel.family == cache.FamilyUnknown || !imr.FamilyTracker.IsSuspect(fam) {
		return false
	}
	return !sel.probe || fam != sel.family
}

// passTried is the endpoint a pass's attempt counts as tried, which
// anotherPassAfter leaves out of the next selection: the one tryServer
// dialed, or the server's own address when it did not get as far as choosing
// one, under the tuple's transport t. An attempt refused because the address
// it would dial is of a suspect family with no probe reserved
// (errEndpointSuspectFamily) counts as none: nothing was sent, and the next
// selection decides on that family afresh, letting the tuple through as its
// probe when one is due and leaving it out otherwise.
func passTried(server *cache.AuthServer, addr string, t core.Transport, ep endpointDial, err error) (passTuple, bool) {
	if ep.addr != "" {
		return passTuple{ep.server, ep.addr, ep.keyPort, t}, true
	}
	var suspect errEndpointSuspectFamily
	if errors.As(err, &suspect) {
		return passTuple{}, false
	}
	return passTuple{server, addr, 0, t}, true
}

// unprobedRTTSentinel is the RTT used for sort when no usable sample exists
// for a tuple. A midpoint value keeps unprobed tuples between known-fast and
// known-slow ones, so they get tried at a reasonable priority and acquire a
// real sample.
const unprobedRTTSentinel = 200 * time.Millisecond

// sortTuplesByRankThenRTT stable-sorts by OOTS candidate Rank ascending
// (share winner first), then by RTT ascending within the same Rank, the RTT
// of each tuple as rttOf reads it (tupleRTT: that of what the attempt would
// dial). unprobedRTTSentinel is used when no usable RTT sample exists.
func sortTuplesByRankThenRTT(tuples []ServerAddrXportTuple, rttOf func(ServerAddrXportTuple) (time.Duration, bool)) {
	if len(tuples) < 2 {
		return
	}
	rtts := make([]time.Duration, len(tuples))
	for i, tup := range tuples {
		if r, ok := rttOf(tup); ok {
			rtts[i] = r
		} else {
			rtts[i] = unprobedRTTSentinel
		}
	}
	indices := make([]int, len(tuples))
	for i := range indices {
		indices[i] = i
	}
	sort.SliceStable(indices, func(i, j int) bool {
		a, b := indices[i], indices[j]
		if tuples[a].Rank != tuples[b].Rank {
			return tuples[a].Rank < tuples[b].Rank
		}
		return rtts[a] < rtts[b]
	})
	sorted := make([]ServerAddrXportTuple, len(tuples))
	for newIdx, oldIdx := range indices {
		sorted[newIdx] = tuples[oldIdx]
	}
	copy(tuples, sorted)
}

// explainNoTuples says, per server, why it contributed no (addr, transport)
// tuple. Written for the case that produced #344: a server that is present in
// the map and named in the logs, but yields nothing -- which until now looked
// identical to having no server at all.
func explainNoTuples(serverMap map[string]*cache.AuthServer, zone *cache.Zone,
	ft *cache.FamilyTracker, qname string, privacy edns0.PrivacyLevel, allowHostLocal bool) string {
	serverAllows := func(server *cache.AuthServer, addr string, t core.Transport) bool {
		return server.IsEndpointAddrAvailable(addr, server.SelfPort(t), t)
	}
	zoneAllows := func(server *cache.AuthServer, addr string, t core.Transport) bool {
		return zone.IsZoneEndpointAvailable(addr, server.SelfPort(t), t)
	}
	return explainNoTuplesWith(serverMap, zone, ft, qname, privacy, allowHostLocal, serverAllows, zoneAllows)
}

// explainNoTuplesFor is explainNoTuples with the backoff tests
// prioritizeServersFor applies for ctx.
func (imr *Imr) explainNoTuplesFor(ctx context.Context, serverMap map[string]*cache.AuthServer, zone *cache.Zone,
	qname string, privacy edns0.PrivacyLevel, allowHostLocal bool) string {
	serverAllows := func(server *cache.AuthServer, addr string, t core.Transport) bool {
		d, ok := imr.attemptKey(ctx, server, zone, addr, t, false)
		return ok && d.server.IsEndpointAddrAvailable(d.addr, d.keyPort, t)
	}
	zoneAllows := func(server *cache.AuthServer, addr string, t core.Transport) bool {
		d, ok := imr.attemptKey(ctx, server, zone, addr, t, false)
		return ok && zone.IsZoneEndpointAvailable(d.addr, d.keyPort, t)
	}
	return explainNoTuplesWith(serverMap, zone, imr.FamilyTracker, qname, privacy, allowHostLocal, serverAllows, zoneAllows)
}

// explainNoTuplesWith is explainNoTuples with the server's backoff test and
// the zone's given.
func explainNoTuplesWith(serverMap map[string]*cache.AuthServer, zone *cache.Zone,
	ft *cache.FamilyTracker, qname string, privacy edns0.PrivacyLevel, allowHostLocal bool,
	serverAllows func(*cache.AuthServer, string, core.Transport) bool,
	zoneAllows func(*cache.AuthServer, string, core.Transport) bool) string {

	if len(serverMap) == 0 {
		return "no servers in the map for this zone"
	}
	reasons := make([]string, 0, len(serverMap))
	for nsname, server := range serverMap {
		switch {
		case server == nil:
			reasons = append(reasons, fmt.Sprintf("%s: nil server entry", nsname))
			continue
		case len(candidateTransports(server, qname, privacy)) == 0:
			reasons = append(reasons, fmt.Sprintf("%s: no usable transport (privacy=%s, no encrypted transport available)", nsname, privacy))
			continue
		}
		addrs := server.GetAddrs()
		if len(addrs) == 0 {
			// The silent case: present, named in every log line, and unusable.
			reasons = append(reasons, fmt.Sprintf("%s: no addresses", nsname))
			continue
		}
		// Each tuple is counted under the first reason prioritizeServers would
		// skip it for, so the counts add up. The family count used to be
		// missing: "2 addr(s), 1 in server backoff" read as a contradiction when
		// the other address was on a family the tracker held suspect (#703).
		var hostLocal, serverBackoff, zoneBackoff, familySuspect int
		for _, addr := range addrs {
			for _, t := range candidateTransports(server, qname, privacy) {
				if !mayQueryAddr(server, addr, allowHostLocal) {
					hostLocal++
					continue
				}
				if !serverAllows(server, addr, t) {
					serverBackoff++
					continue
				}
				if zone != nil && !zoneAllows(server, addr, t) {
					zoneBackoff++
					continue
				}
				if ft.IsSuspect(cache.FamilyOf(addr)) {
					familySuspect++
				}
			}
		}
		reasons = append(reasons, fmt.Sprintf("%s: %d addr(s), %d on this host, %d in server backoff, %d in zone backoff, %d on a suspect address family",
			nsname, len(addrs), hostLocal, serverBackoff, zoneBackoff, familySuspect))
	}
	sort.Strings(reasons)
	return strings.Join(reasons, "; ")
}

// Unusable-server reports are deduplicated: the condition is a standing state,
// not an event, so repeating it per query would bury the log without adding
// information. The state is bounded in both directions -- entries expire so a
// problem that persists is re-reported eventually, and the table is capped so a
// resolver meeting an unbounded number of broken delegations cannot grow it
// without limit.
const (
	unusableServerRepeat  = time.Hour
	unusableServerMaxKeys = 1024
)

// unusableServers is the table of reports a resolver has made: its own, so
// that one resolver's report does not silence another's.
type unusableServers struct {
	mu   sync.Mutex
	seen map[string]time.Time
}

// noteServerProblem reports, once per zone/server per repeat interval, that a
// server in the map cannot be queried and why.
func (imr *Imr) noteServerProblem(zoneName, nsname, reason string) {
	key := zoneName + "|" + nsname + "|" + reason

	u := &imr.unusableServers
	u.mu.Lock()
	if u.seen == nil {
		u.seen = map[string]time.Time{}
	}
	now := time.Now()
	if last, seen := u.seen[key]; seen && now.Sub(last) < unusableServerRepeat {
		u.mu.Unlock()
		return
	}
	u.seen[key] = now
	if len(u.seen) > unusableServerMaxKeys {
		// Drop what has aged out first; if that is not enough, drop arbitrary
		// entries until the table is back under the cap. Go randomises map
		// iteration, so this is effectively random eviction -- the worst it
		// costs is a repeated warning, which is much cheaper than unbounded
		// growth in an error path.
		for k, t := range u.seen {
			if now.Sub(t) >= unusableServerRepeat {
				delete(u.seen, k)
			}
		}
		for k := range u.seen {
			if len(u.seen) <= unusableServerMaxKeys {
				break
			}
			delete(u.seen, k)
		}
	}
	u.mu.Unlock()

	imr.lgDns().Warn("prioritizeServers: server cannot be queried",
		"ns", nsname, "zone", zoneName, "reason", reason,
		"note", "reported once per zone/server/reason per hour")
}

// refusalIndicatesLameness reports whether a refusal rcode is evidence that the
// answering server is lame for the zone, and should therefore be put into a
// backoff.
//
// A DS is PARENT-side data. A server authoritative for the child answers
// REFUSED or NOTAUTH to a DS query for that child -- correctly, and it says
// nothing about whether that server is lame for the zone it does serve. It
// should not be queried for a DS in the first place, but a stray query must not
// be able to disable the server either.
func refusalIndicatesLameness(qtype uint16, rcode int) bool {
	if qtype == dns.TypeDS && (rcode == dns.RcodeRefused || rcode == dns.RcodeNotAuth) {
		return false
	}
	return true
}

// candidateTransports returns the ordered list of transports to try for a
// query to this (qname, server), honoring OOTS query-load shares (-03 /
// svcb-oots-00): each encrypted transport with weight > 1 gets that share of
// the load; do53_share = max(0, 100−Σ encrypted). The deterministic
// fnv(qname|server) bucket picks the winner from that pool so Do53 usually
// wins when its share dominates. With privacy == PrivacyNone and do53_share
// 0, Do53 is still appended last as a reliability fallback.
//
// The client's PRIVACY level changes the pool rather than the selection:
//
//   - PrivacyNone: the OOTS shares as described above.
//   - PrivacyOpportunistic: only encrypted transports enter the weighted
//     draw, and Do53 is appended last as the fallback the client said it
//     would accept. That is "prefer encrypted", not "encrypted only".
//   - PrivacyStrict: encrypted transports only, no Do53 at any position. A
//     server advertising none contributes no transports at all.
func candidateTransports(server *cache.AuthServer, qname string, privacy edns0.PrivacyLevel) []core.Transport {
	if server == nil {
		if privacy == edns0.PrivacyStrict {
			return nil
		}
		return []core.Transport{core.TransportDo53}
	}

	// One snapshot: the transport-signal lookups replace the signal in the
	// background while queries read it.
	sig := server.Signal()
	pool := transportPool(sig.Transports, sig.Weights, privacy)

	if len(pool) == 0 {
		if privacy == edns0.PrivacyStrict {
			return nil
		}
		return []core.Transport{core.TransportDo53}
	}

	total := 0
	for _, c := range pool {
		total += c.w
	}

	h := fnv.New32a()
	_, _ = h.Write([]byte(qname))
	_, _ = h.Write([]byte("|"))
	_, _ = h.Write([]byte(server.Name))
	bucket := int(h.Sum32() % uint32(maxInt(total, 1)))

	winnerIdx := len(pool) - 1
	acc := 0
	for i, c := range pool {
		acc += c.w
		if bucket < acc {
			winnerIdx = i
			break
		}
	}

	rest := make([]poolEntry, 0, len(pool)-1)
	for i, c := range pool {
		if i == winnerIdx {
			continue
		}
		rest = append(rest, c)
	}
	sort.SliceStable(rest, func(i, j int) bool {
		if rest[i].w != rest[j].w {
			return rest[i].w > rest[j].w
		}
		return rest[i].t < rest[j].t
	})

	out := make([]core.Transport, 0, len(pool)+1)
	out = append(out, pool[winnerIdx].t)
	for _, c := range rest {
		out = append(out, c.t)
	}

	if privacy != edns0.PrivacyStrict {
		hasDo53 := false
		for _, t := range out {
			if t == core.TransportDo53 {
				hasDo53 = true
				break
			}
		}
		if !hasDo53 {
			out = append(out, core.TransportDo53)
		}
	}
	return out
}

// poolScale is the factor transportPool scales its weights by without
// privacy, so that a Do53 weight cut to the udp cap keeps its precision.
const poolScale = 100

// poolEntry is a transport and its weight in the draw candidateTransports
// makes.
type poolEntry struct {
	t core.Transport
	w int
}

// transportPool is the weighted pool candidateTransports draws a server's
// first transport from, given the server's signal (transports and weights,
// absence defaults included) and the client's privacy level. It is shared with
// the transport stats, which show the shares it implies, so that the two
// cannot drift apart.
//
// Each encrypted transport with a weight above 1 is in the pool with its
// weight. Without privacy, Do53 is in it with what the encrypted weights leave
// of 100, cut so that its share of the draw is no more than the signal's udp
// weight: a udp weight caps the share of queries the resolver sends over UDP
// by its own choice (design 2026-11-14, sections 2 and 3). The cap is on the
// share, not the weight: udp:20,dot:60 gives UDP 20% of first picks and DoT
// 80%, not 20 parts in 80. udp:0 sends none that way. A signal that names no
// udp weight has 100 by the absence default (core.ApplyTransportDefaults),
// which caps nothing. Do53 stays the last resort all the same
// (candidateTransports). With privacy (opportunistic or strict) only the
// encrypted transports are.
//
// Without privacy the weights are scaled by poolScale, so that a Do53 weight
// cut to a share rounds down, never above the cap.
func transportPool(transports []core.Transport, weights map[core.Transport]uint8, privacy edns0.PrivacyLevel) []poolEntry {
	seen := map[core.Transport]bool{}
	var encrypted []poolEntry
	encSum := 0
	consider := func(t core.Transport) {
		if seen[t] || !core.IsEncryptedTransport(t) {
			return
		}
		seen[t] = true
		w := weights[t]
		// -03: MAY attempt connections over any transport with weight > 1.
		if w <= 1 {
			return
		}
		encrypted = append(encrypted, poolEntry{t: t, w: int(w)})
		encSum += int(w)
	}
	for _, t := range transports {
		consider(t)
	}
	for t := range weights {
		consider(t)
	}
	sort.SliceStable(encrypted, func(i, j int) bool {
		return encrypted[i].t < encrypted[j].t
	})

	if privacy != edns0.PrivacyNone {
		// Opportunistic and strict both draw only from the encrypted
		// transports; they part company over whether Do53 may be appended
		// after them (candidateTransports).
		return encrypted
	}
	var pool []poolEntry
	do53Share := (100 - encSum) * poolScale
	if c, ok := weights[core.TransportDo53]; ok && c < 100 {
		// Do53's share of the draw is do53/(do53+encSum); at most c/100
		// means do53 <= c*encSum/(100-c).
		if capped := int(c) * encSum * poolScale / (100 - int(c)); capped < do53Share {
			do53Share = capped
		}
	}
	for i := range encrypted {
		encrypted[i].w *= poolScale
	}
	if do53Share < 0 {
		do53Share = 0
	}
	if do53Share > 0 {
		pool = append(pool, poolEntry{t: core.TransportDo53, w: do53Share})
	}
	return append(pool, encrypted...)
}

// ExpectedShares is the share of first picks, in percent, that
// candidateTransports gives each transport of a server with this signal under
// privacy: the pool's weights, normalised. With an empty pool the pick is Do53
// (100) unless privacy is strict, where the server is not used at all (nil).
func ExpectedShares(transports []core.Transport, weights map[core.Transport]uint8, privacy edns0.PrivacyLevel) map[core.Transport]uint8 {
	pool := transportPool(transports, weights, privacy)
	if len(pool) == 0 {
		if privacy == edns0.PrivacyStrict {
			return nil
		}
		return map[core.Transport]uint8{core.TransportDo53: 100}
	}
	total := 0
	for _, e := range pool {
		total += e.w
	}
	out := make(map[core.Transport]uint8, len(pool))
	for _, e := range pool {
		out[e.t] = uint8((e.w*100 + total/2) / total)
	}
	return out
}

// hasStrictCandidate reports whether any server in serverMap can carry a
// strict-privacy query for qname: whether it has an encrypted transport that
// candidateTransports would pick.
func hasStrictCandidate(serverMap map[string]*cache.AuthServer, qname string) bool {
	for _, server := range serverMap {
		if len(candidateTransports(server, qname, edns0.PrivacyStrict)) > 0 {
			return true
		}
	}
	return false
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

// expandServerMapWithMissingNS resolves A/AAAA records for any NS names in
// the qname's closest known zone that are missing from serverMap (or
// present but with no addresses). Returns the number of servers that now
// have addresses in serverMap and had none there before.
//
// Servers are counted, not addresses. AuthServer instances are shared across
// zones, so a nameserver can already carry addresses when it is put into this
// map. Counting new addresses reported 0 for exactly that server, the caller
// gave up without retrying, and the query ended with no auth-server attempts
// although the map now held a usable server (#675).
//
// This is the fallback path for the case where the parent zone provided
// glue only for in-bailiwick NS names but every in-bailiwick server is
// unreachable: we then have to do explicit A/AAAA lookups for the
// out-of-bailiwick names that the parent could not legally glue. Without
// this fallback, the IMR returns "no Answers found" even though there are
// other authoritative servers that would have answered, simply because
// the parent's referral didn't include their addresses.
//
// Synchronous on purpose: only called after the optimistic try-all-known-
// addresses pass has failed. It waits, bounded by ctx, for the address
// lookups of every missing name, which run at once (nsLookup). A name whose
// lookup is already running, typically started by the referral that brought
// the query here, is joined rather than looked up a second time. A name whose
// shared server already has addresses needs no lookup at all.
//
// qtype picks the zone whose NS set is expanded, the same zone the query was
// sent to: for a DS, the parent's. Expanding the child's instead would add the
// servers that do not hold the DS to a map of servers that do.
//
// The servers that get addresses are also stored in that zone's cached server
// map (storeZoneServers).
//
// This form has no first pass to compare with: a server already in serverMap
// with addresses counts 0. IterativeDNSQuery uses
// expandServerMapWithMissingNSSince.
func (imr *Imr) expandServerMapWithMissingNS(ctx context.Context, qname string, qtype uint16, serverMap map[string]*cache.AuthServer) int {
	return imr.expandServerMapWithMissingNSSince(ctx, qname, qtype, serverMap, nil)
}

// expandServerMapWithMissingNSSince is expandServerMapWithMissingNS for a
// query whose first pass has already run: addresslessAtStart holds the keys
// of the servers that had no address when it did.
//
// Such a server can be in serverMap with addresses by now. The map holds
// shared AuthServer instances, and another lookup may have filled this one in
// while the first pass ran. It was never tried, so it counts like a server
// the fallback resolved itself; skipped as "already have addresses", it left
// the count at 0 and the query gave up beside a usable server. A server that
// had its addresses at the start was tried, and counts 0.
func (imr *Imr) expandServerMapWithMissingNSSince(ctx context.Context, qname string, qtype uint16, serverMap map[string]*cache.AuthServer, addresslessAtStart map[string]bool) int {
	if imr == nil || imr.Cache == nil || serverMap == nil {
		return 0
	}
	zonename, _, _ := imr.Cache.FindClosestKnownZoneFor(qname, qtype)
	if zonename == "" {
		return 0
	}
	crrset := imr.Cache.Get(zonename, dns.TypeNS)
	if crrset == nil || crrset.RRset == nil || len(crrset.RRset.RRs) == 0 {
		return 0
	}
	type pending struct {
		nsname string
		srv    *cache.AuthServer
		done   <-chan struct{}
	}
	var lookups []pending
	added := 0
	usable := map[string]*cache.AuthServer{}
	for _, rr := range crrset.RRset.RRs {
		ns, ok := rr.(*dns.NS)
		if !ok {
			continue
		}
		nsname := dns.Fqdn(ns.Ns)
		srv, present := serverMap[cache.ServerKey(nsname)]
		if present && len(srv.GetAddrs()) > 0 && !addresslessAtStart[cache.ServerKey(nsname)] {
			continue // had its addresses at the start, and was tried
		}
		if srv == nil {
			srv = imr.Cache.GetOrCreateAuthServer(nsname)
			serverMap[cache.ServerKey(nsname)] = srv
		}
		if len(srv.GetAddrs()) > 0 {
			// The shared server has addresses by now -- from another zone's
			// glue, an earlier lookup, or one that finished while the first
			// pass ran: usable, not tried, and no query needed.
			added++
			usable[cache.ServerKey(nsname)] = srv
			continue
		}
		lookups = append(lookups, pending{nsname, srv, imr.nsLookup(ctx, nsname, zonename)})
	}
	for _, l := range lookups {
		select {
		case <-l.done:
		case <-ctx.Done():
			// The lookups go on, and store what they find in the zone's map.
			imr.storeZoneServers(zonename, usable)
			return added
		}
		// Read again: the lookup stored its addresses on the zone's
		// server, which l.srv may no longer be.
		if srv := imr.serverAfterLookup(zonename, l.nsname, l.srv); srv != l.srv {
			l.srv = srv
			serverMap[cache.ServerKey(l.nsname)] = srv
		}
		if addrs := l.srv.GetAddrs(); len(addrs) > 0 {
			added++
			usable[cache.ServerKey(l.nsname)] = l.srv
			if imr.Debug {
				imr.lgDns().Debug("expandServerMapWithMissingNS: resolved addresses for previously-unresolved NS",
					"ns", l.nsname, "zone", zonename, "addresses", addrs)
			}
		}
	}
	// The caller's map is a copy; the zone's cached map gets them too, or the
	// next query into the zone would repeat these lookups (#682).
	imr.storeZoneServers(zonename, usable)
	return added
}

// force is true if we should force a lookup even if the answer is in the cache
// visitedZones tracks which zones we've been referred to for this qname to prevent referral loops
// privacy is the client's PRIVACY EDNS(0) level: none, opportunistic (prefer
// an encrypted transport, cleartext accepted) or strict (encrypted or fail).
// Returns: rrset, rcode, context, transport, error
func (imr *Imr) IterativeDNSQuery(ctx context.Context, qname string, qtype uint16, serverMap map[string]*cache.AuthServer, force bool, privacy edns0.PrivacyLevel) (*core.RRset, int, cache.CacheContext, core.Transport, error) {
	return imr.IterativeDNSQueryInZone(ctx, qname, qtype, serverMap, "", force, privacy)
}

// IterativeDNSQueryInZone is IterativeDNSQuery for a caller that knows the zone
// serverMap serves (serversZone). A referral in a reply is judged against that
// zone (referralLeavesZone). With serversZone "", as from IterativeDNSQuery,
// it is found from the servers when the lookup starts (zoneOfServers).
//
// A denial of the question that its own records disprove is not taken, and
// the next server is asked (handleNegative). When the walk ends with neither
// data nor a denial, the last such denial is cached Bogus and is the answer
// (refusedDenial).
func (imr *Imr) IterativeDNSQueryInZone(ctx context.Context, qname string, qtype uint16, serverMap map[string]*cache.AuthServer, serversZone string, force bool, privacy edns0.PrivacyLevel) (*core.RRset, int, cache.CacheContext, core.Transport, error) {
	ctx = context.WithValue(ctx, walkCallerKey{}, ctx) // walkLeg
	ctx, refused := withRefusedDenial(ctx, qname, qtype)
	rrset, rcode, cctx, transport, err := imr.IterativeDNSQueryWithLoopDetection(ctx, qname, qtype, serverMap, serversZone, force, make(map[string]bool), privacy)
	if walkFoundNothing(rrset, cctx, err) {
		if c := refused.take(); c != nil && imr.cacheRefusedDenial(c) {
			imr.lgDns().Debug("IterativeDNSQuery: no server sent better than a denial its own records disprove; caching it bogus",
				"qname", qname, "qtype", dns.TypeToString[qtype], "ede", c.EDECode, "err", err)
			noteKeptDenial(ctx, c)
			return nil, int(c.Rcode), c.Context, c.Transport, nil
		}
	}
	return rrset, rcode, cctx, transport, err
}

// walkFoundNothing reports whether a walk that returned rrset, cctx and err
// ended with neither data nor a denial.
func walkFoundNothing(rrset *core.RRset, cctx cache.CacheContext, err error) bool {
	if err != nil {
		return true
	}
	return (rrset == nil || len(rrset.RRs) == 0) && cctx != cache.ContextNXDOMAIN && cctx != cache.ContextNoErrNoAns
}

// zoneOfServers returns the zone serverMap serves, for a caller that did not
// say: the closest zone at or above the closest known zone for the question
// whose cached server map holds every server in serverMap. The closest known
// zone alone is not enough. Fetch hands the walk the root's servers for a zone
// cut whose map is empty, and judged against that cut the root's referral
// towards it would look lame. With no such zone the result is "", and
// referralLeavesZone then follows every referral, as before #829.
func (imr *Imr) zoneOfServers(qname string, qtype uint16, serverMap map[string]*cache.AuthServer) string {
	zone, _, _ := imr.Cache.FindClosestKnownZoneFor(qname, qtype)
	if zone == "" || len(serverMap) == 0 {
		return zone
	}
	for {
		if held, ok := imr.Cache.ServerMap.Get(zone); ok && holdsServers(held, serverMap) {
			return zone
		}
		labels := dns.Split(zone)
		if len(labels) <= 1 {
			if zone == "." {
				return ""
			}
			zone = "."
			continue
		}
		zone = zone[labels[1]:]
	}
}

// holdsServers reports whether held has every server that servers has.
func holdsServers(held, servers map[string]*cache.AuthServer) bool {
	for key := range servers {
		if _, ok := held[key]; !ok {
			return false
		}
	}
	return true
}

// IterativeDNSQueryWithLoopDetection is the internal implementation with loop detection
// serversZone is the zone serverMap serves, or "" (see IterativeDNSQueryInZone)
// visitedZones tracks which zones we've been referred to for this qname (format: "qname:zone")
// privacy is the client's PRIVACY EDNS(0) level (see IterativeDNSQuery)
// Returns: rrset, rcode, context, transport, error
func (imr *Imr) IterativeDNSQueryWithLoopDetection(ctx context.Context, qname string, qtype uint16, serverMap map[string]*cache.AuthServer, serversZone string, force bool, visitedZones map[string]bool, privacy edns0.PrivacyLevel) (*core.RRset, int, cache.CacheContext, core.Transport, error) {
	lg := imr.Cache.Logger

	// Apply per-query wall-time budget. context.WithTimeout takes
	// min(parent.Deadline, now+budget), so recursive calls inherit
	// the outermost deadline rather than each getting a fresh budget.
	if budget := imr.Tuning.QueryBudget; budget > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, budget)
		defer cancel()
	}

	if imr.Debug {
		lg.Printf("IterativeDNSQuery: looking up <%s, %s> using %d servers", qname, dns.TypeToString[qtype], len(serverMap))
	}

	// resolver.arpa is a locally served zone (RFC 9462 sections 6.1 and 6.4):
	// no question in it is forwarded or iterated, whatever forward or stub
	// zone would take it. Here, where every internal consumer comes in, it is
	// NODATA, the DDR answer included: that one is for clients
	// (imr_ddr.go). Nothing is cached.
	if InResolverArpa(qname) {
		imr.lgDns().Debug("IterativeDNSQuery: resolver.arpa is answered locally; not asking", "qname", qname, "qtype", dns.TypeToString[qtype])
		return nil, dns.RcodeSuccess, cache.ContextNoErrNoAns, core.TransportDo53, nil
	}

	// The resolver's own DS or DNSKEY question at the owner of a CNAME link
	// that is being validated (cnameValidationKey): the name is a CNAME, and
	// holds neither. Answered without asking, and nothing is cached. Asking
	// returned the link, which was then validated again, without end (#717).
	if cnameDeniesType(ctx, qtype) && validatingCNAME(ctx, qname) {
		imr.lgDns().Debug("IterativeDNSQuery: the name is a CNAME being validated; not asking for its "+dns.TypeToString[qtype], "qname", qname)
		return nil, dns.RcodeSuccess, cache.ContextNoErrNoAns, core.TransportDo53, nil
	}
	var servernames []string
	for k := range serverMap {
		servernames = append(servernames, k)
	}
	if imr.Debug {
		lg.Printf("IterativeDNSQuery: servers for %q: %+v", qname, servernames)
	}

	// The cache, unless forced past it (classifyHit). A denial returns no
	// RRset: its RRset is the SOA that proves it, and every caller tests the
	// RRset first, so a cached NODATA once came back with the zone's SOA in
	// the answer section (#518). The caller reads the proof from the cache.
	if !force {
		crrset := imr.Cache.Get(qname, qtype)
		kind := imr.classifyHit(crrset, qtype, privacy)
		if imr.Debug && crrset != nil {
			lg.Printf("IterativeDNSQuery: <%s, %s> in cache: context=%s transport=%s: %s", qname, dns.TypeToString[qtype],
				cache.CacheContextToString[crrset.Context], core.TransportToString[crrset.Transport], hitKindToString[kind])
		}
		switch kind {
		case hitDenial:
			return nil, int(crrset.Rcode), crrset.Context, crrset.Transport, nil
		case hitAnswer, hitIndirect:
			return crrset.RRset, int(crrset.Rcode), crrset.Context, crrset.Transport, nil
		}
	} else if imr.Debug {
		lg.Printf("IterativeDNSQuery: forcing re-query of <%s, %s>, bypassing cache", qname, dns.TypeToString[qtype])
	}

	// qname is a CNAME we hold: follow it from the cache rather than asking
	// qname's servers for it again. A chain is cached link by link, never as
	// one entry under <qname, qtype> (serveChain). For the resolver's own DS
	// or DNSKEY question the link is the answer: there is none at qname
	// (cnameDeniesType).
	if !force {
		if link, target, ok := imr.cachedLink(qname, privacy); ok {
			switch {
			case followsCNAME(ctx, qtype):
				recordChainLink(ctx, qname, target, link.Expiration)
				return imr.chaseCNAME(ctx, qname, target, qtype, link.Transport, force, privacy)
			case cnameDeniesType(ctx, qtype):
				return nil, dns.RcodeSuccess, cache.ContextNoErrNoAns, link.Transport, nil
			}
		}
	}

	// A question about a zone this server is authoritative for is answered
	// from that zone, in process: it is neither forwarded nor iterated
	// (imr_own_zone.go, #842). Ahead of the forward hook below, and here for
	// the same reason it is: every internal consumer comes through this entry
	// point.
	if rrset, rcode, cacheCtx, transport, err, ok := imr.answerFromOwnZone(ctx, qname, qtype, force, privacy); ok {
		return rrset, rcode, cacheCtx, transport, err
	}

	// Forwarding: when qname falls under a configured forward zone, hand the
	// query to that zone's upstream resolver(s) instead of iterating. Placed
	// after the cache check so cached answers still short-circuit, and inside
	// this entry point so every internal consumer (responder, Query, CNAME
	// chase, NS-address resolution, the validator's fetcher) forwards
	// consistently. The serverMap argument is deliberately ignored here: a
	// forward zone outranks whatever zone cut the caller had found. The callers
	// that pick servers decide the same way before they look for a cut, and
	// send a forwarded question with none (forwardZoneForQuestion).
	if fz := imr.forwardZoneForQuestion(qname, qtype); fz != nil {
		return imr.forwardQuery(ctx, qname, qtype, fz, force, privacy)
	}
	// No servers: the question starts from the closest cached zone cut that
	// holds it, with that zone's servers, which may have no address yet
	// (walkGluelessZone). imrQuery and Responder send every question so, and a
	// referral to a zone whose servers have no address yet arrives so. A
	// question a caller found forwarded comes with none too, and a reload
	// that has removed the forward since leaves it to be iterated after all,
	// as it would be if asked now.
	if len(serverMap) == 0 {
		serversZone, serverMap, _ = imr.Cache.FindClosestKnownZoneFor(qname, qtype)
	}
	// The zone of serverMap, for the referral checks below. The zoneName that
	// prioritizeServers returns is looked up again on each pass: a zone below
	// the servers' own, learned meanwhile by another lookup, would make a
	// referral into it from these servers look like a lame answer.
	if serversZone == "" {
		serversZone = imr.zoneOfServers(qname, qtype, serverMap)
	}

	// One signal-wait budget for the whole query (signalWaitBudget): the
	// probes, the original question and the referrals they follow each walk
	// a set of servers (askServers), and all of them wait within it.
	ctx, _ = signalWaitBudgetFor(ctx)
	if len(serverMap) == 0 {
		return imr.walkGluelessZone(ctx, qname, qtype, serversZone, force, visitedZones, privacy)
	}
	return imr.resolveMinimised(ctx, qname, qtype, serverMap, serversZone, force, visitedZones, privacy)
}

// errNoServerAddress is a walk that met a zone none of whose nameservers got
// an address (walkGluelessZone).
var errNoServerAddress = errors.New("no nameserver address")

// walkGluelessZone walks zone, which has no server with an address yet: a
// zone met through a glueless delegation, or the closest cached cut of a
// question. It looks the nameservers up at once, one lookup per name
// (nsLookup): a name whose lookup is already running, typically started by the
// referral that brought the walk here, is joined rather than looked up a
// second time, and a name whose shared server already has addresses needs no
// lookup at all. A lookup goes on when the walk stops waiting, and stores what
// it finds in the zone's map.
//
// Each time a nameserver gets an address, the zone is walked with every server
// that has one so far, until a walk ends in data or a denial. Each such walk
// is one the walk's caller would start then (walkLeg): it has a query budget
// of its own and its own record of the referrals it follows. The wait for the
// addresses counts against no query budget, only against the caller's
// deadline. imrQuery and Responder did this in loops of their own, for the
// first glueless cut only, when the walk returned its referral to them.
func (imr *Imr) walkGluelessZone(ctx context.Context, qname string, qtype uint16, zone string, force bool, visitedZones map[string]bool, privacy edns0.PrivacyLevel) (*core.RRset, int, cache.CacheContext, core.Transport, error) {
	nsrrset := imr.Cache.Get(zone, dns.TypeNS)
	if nsrrset == nil || nsrrset.RRset == nil {
		return nil, dns.RcodeServerFailure, cache.ContextFailure, core.TransportDo53, fmt.Errorf("no nameservers for zone %q", zone)
	}
	wait := walkCaller(ctx)
	// Each nameserver's shared server is sent here once its lookup has ended
	// (or at once, if it needs none). Buffered for all of them, so a sender
	// never blocks on a walk that has stopped waiting.
	resolved := make(chan *cache.AuthServer, len(nsrrset.RRset.RRs))
	want := 0
	for _, rr := range nsrrset.RRset.RRs {
		ns, ok := rr.(*dns.NS)
		if !ok {
			continue
		}
		want++
		nsname := ns.Ns
		srv := imr.Cache.GetOrCreateAuthServer(nsname)
		if len(srv.GetAddrs()) > 0 {
			resolved <- srv
			continue
		}
		go func(done <-chan struct{}) {
			select {
			case <-done:
				// Read again: the lookup stored its addresses on the
				// zone's server, which srv may no longer be.
				resolved <- imr.serverAfterLookup(zone, nsname, srv)
			case <-wait.Done():
			}
		}(imr.nsLookup(ctx, nsname, zone))
	}

	servers := map[string]*cache.AuthServer{}
	var firstErr, privacyErr error
	for ; want > 0; want-- {
		var srv *cache.AuthServer
		select {
		case srv = <-resolved:
		case <-wait.Done():
			return nil, dns.RcodeServerFailure, cache.ContextFailure, core.TransportDo53, wait.Err()
		}
		if len(srv.GetAddrs()) == 0 {
			continue
		}
		servers[cache.ServerKey(srv.Name)] = srv
		// The zone's cached map gets it too: the walk's is a copy (#682).
		imr.storeZoneServers(zone, servers)
		leg, cancel := imr.walkLeg(ctx)
		rrset, rcode, cctx, transport, err := imr.resolveMinimised(leg, qname, qtype, maps.Clone(servers), zone, force, maps.Clone(visitedZones), privacy)
		cancel()
		if err == nil && (rrset != nil || rcode == dns.RcodeNameError || cctx == cache.ContextNXDOMAIN || cctx == cache.ContextNoErrNoAns) {
			return rrset, rcode, cctx, transport, nil
		}
		if firstErr == nil {
			firstErr = err
		}
		// A strict-privacy dead end is the reason the walk failed if no
		// later server answers: Responder answers it with its EDE.
		if errors.Is(err, ErrPrivacyUnavailable) {
			privacyErr = err
		}
	}
	switch {
	case privacyErr != nil:
		firstErr = privacyErr
	case firstErr == nil:
		firstErr = fmt.Errorf("zone %q: %w that answers %s %s", zone, errNoServerAddress, qname, dns.TypeToString[qtype])
	}
	return nil, dns.RcodeServerFailure, cache.ContextFailure, core.TransportDo53, firstErr
}

// walkCallerKey carries, on a walk's context, the context the walk was started
// with (IterativeDNSQueryInZone).
type walkCallerKey struct{}

// callerBound has the values of one context and the deadline and cancellation
// of another.
type callerBound struct {
	context.Context
	values context.Context
}

func (c callerBound) Value(key any) any { return c.values.Value(key) }

// walkCaller is ctx with the deadline and cancellation of the context its walk
// was started with, rather than the walk's query budget.
func walkCaller(ctx context.Context) context.Context {
	if caller, ok := ctx.Value(walkCallerKey{}).(context.Context); ok {
		return callerBound{caller, ctx}
	}
	return ctx
}

// walkLeg is the context of one walk of a glueless zone (walkGluelessZone):
// ctx's values, with the query budget and the signal-wait budget a walk the
// caller started now would get. A Responder walk's caller has no deadline, so
// the leg's budget is its own, as each step of Responder's loop had; imrQuery's
// legs stay within the budget of the request.
func (imr *Imr) walkLeg(ctx context.Context) (context.Context, context.CancelFunc) {
	caller, ok := ctx.Value(walkCallerKey{}).(context.Context)
	if !ok {
		return context.WithCancel(ctx)
	}
	b, _ := caller.Value(signalWaitBudgetKey{}).(*signalWaitBudget)
	leg, _ := signalWaitBudgetFor(context.WithValue(callerBound{caller, ctx}, signalWaitBudgetKey{}, b))
	if budget := imr.Tuning.QueryBudget; budget > 0 {
		return context.WithTimeout(leg, budget)
	}
	return context.WithCancel(leg)
}

// walkErr wraps the underlying error with the diagnostic state of the
// IterativeDNSQuery walk at the point of failure. Use the operator's
// last-attempted (server, addr, transport) and the most recent per-tuple
// error so a CLI showing the returned error tells the operator WHERE
// the chain walk got stuck.
//
// Format kept compact since this string ends up in user-facing CLI
// output ("Error: ...") rather than only in logs.
func walkErr(zoneName, lastNS, lastAddr string, lastTransport core.Transport, attempts int, lastErr, base error) error {
	if attempts == 0 {
		// Never tried anything — no point listing a last-attempt that
		// doesn't exist. Keep the base error.
		return fmt.Errorf("%w (zone=%s, no auth-server attempts made)", base, zoneName)
	}
	parts := []string{
		fmt.Sprintf("zone=%s", zoneName),
		fmt.Sprintf("attempts=%d", attempts),
		fmt.Sprintf("last=%s@%s/%s", lastNS, lastAddr, core.TransportToString[lastTransport]),
	}
	if lastErr != nil {
		parts = append(parts, fmt.Sprintf("lastErr=%s", lastErr))
	}
	return fmt.Errorf("%w (%s)", base, strings.Join(parts, " "))
}

// parseOwnerName extracts the base server name from an owner name, handling both
// direct nameserver names and OOTS transport signal owners (_dns.{nsname}).
// OOBTransportPrefix is the owner-name prefix an out-of-bailiwick transport
// signal lives under (draft-ietf-dnsop-oots). Named so the test and the strip
// cannot drift apart -- they did.
const OOBTransportPrefix = "_dns."

// Returns: baseName, isOOTSOwner, originalOwner
func parseOwnerName(owner string) (baseName string, isOOTSOwner bool, originalOwner string) {
	originalOwner = owner
	// Fold to TEST the prefix, then slice the ORIGINAL by the prefix's length.
	// strings.TrimPrefix would compare bytes again and strip nothing from
	// _DNS.ns1.example. -- the name would clear the test and then keep its
	// prefix, so baseName stayed the whole owner and every lookup on it missed.
	// Slicing preserves the leftover case, which is the point: the base name is
	// a nameserver name, and we serve back what arrived.
	if strings.HasPrefix(core.CanonicalizeName(owner), OOBTransportPrefix) {
		isOOTSOwner = true
		baseName = owner[len(OOBTransportPrefix):]
	} else {
		baseName = owner
	}
	return baseName, isOOTSOwner, originalOwner
}

// ootsRecord is one SVCB the resolver acts on: the weights its oots SvcParam
// names (for an ALPN-only record, 100 for each ALPN it lists, kept in order),
// the port key on the same RR (0 when the key is absent), and what the
// tie-break compares, its SvcPriority and its RDATA in wire form.
type ootsRecord struct {
	raw      map[string]uint8
	alpn     []string
	port     uint16
	target   string // the TargetName, "" for "." (the nameserver itself; through an alias, see svcbSignalSet.forServer)
	priority uint16
	rdata    []byte
}

// svcbSignalSet collects the SVCB transport signals for one nameserver, from
// one message's Additional section or from one answer RRset. Its oots records
// are combined into one signal. Its ALPN-only records are combined the same
// way and used only when no record carried oots. alias records that the set
// held an AliasMode record, and then the whole set is ignored: RFC 9460
// section 2.4.1 has a client ignore the ServiceMode records of an RRset that
// holds an AliasMode one.
//
// owner and rrs are the RRset as received, which an in-place validation
// needs. via and path are where the set arrived and the validation state of
// each RRset on its path (oots_signal_state.go). They are stored with the
// signal and change nothing that is installed.
type svcbSignalSet struct {
	recs  []ootsRecord
	alpn  []ootsRecord
	alias bool
	owner string
	rrs   []dns.RR
	via   string
	path  []cache.SignalHop
	// awaitsLookup records that the set's alias path ran into a target the
	// Additional section did not hold (decideAdditionalPath): the verifying
	// lookup follows the alias. installSVCBSignal reports it, with the
	// redirects it ignored on an undecided path (signalInstall.needsVerify).
	awaitsLookup bool
	// final is the set an AliasMode record leads to, at the end of path,
	// when it was read (decideAdditionalPath, followLookupAlias). It is what
	// the alias delegates the signal to.
	final *svcbSignalSet
	// hop is the hop followLookupAlias stopped at, the cache not holding
	// it, when its lookup is in flight.
	hop string
}

// add collects one SVCB of the set's RRset. All three paths a signal arrives
// by (two Additional parsers and the answer path) collect through here.
func (set *svcbSignalSet) add(rr *dns.SVCB) {
	if set == nil || rr == nil {
		return
	}
	if set.owner == "" {
		set.owner = dns.Fqdn(rr.Hdr.Name)
	}
	set.rrs = append(set.rrs, rr)
	if rr.Priority == 0 {
		set.alias = true
		return
	}
	if !svcbMandatorySupported(rr) {
		return
	}
	if rec, ok := ootsRecordFromSVCB(rr); ok {
		set.recs = append(set.recs, rec)
		return
	}
	if rec, ok := alpnRecordFromSVCB(rr); ok {
		set.alpn = append(set.alpn, rec)
	}
}

// svcbUsable reports whether rr is about the nameserver itself: rr is in
// ServiceMode (SvcPriority above 0) and its TargetName is ".". SvcParams in
// AliasMode are to be ignored (RFC 9460 section 2.4.2). The TLSA SvcParam is
// read only from such a record, and not from one whose mandatory SvcParam
// names a key tdns does not support (svcbMandatorySupported).
func svcbUsable(rr *dns.SVCB) bool {
	return svcbServiceMode(rr) && rr.Target == "." && svcbMandatorySupported(rr)
}

// svcbMandatorySupported reports whether tdns supports every key rr's
// mandatory SvcParam lists. RFC 9460 section 8 has a client ignore a
// ServiceMode record whose mandatory names a key it does not support: the
// record does not work for a client that ignores that key. The other records
// of the RRset stay.
func svcbMandatorySupported(rr *dns.SVCB) bool {
	if rr == nil {
		return false
	}
	for _, kv := range rr.Value {
		m, ok := kv.(*dns.SVCBMandatory)
		if !ok {
			continue
		}
		for _, k := range m.Code {
			if !svcbKeySupported(k) {
				return false
			}
		}
	}
	return true
}

// svcbKeySupported reports whether tdns acts on SvcParamKey k in a transport
// signal: mandatory, alpn, port, oots and the TLSA key, and no-default-alpn,
// which changes nothing for a transport that has no default ALPN. A key it
// does not act on, such as dohpath or the address hints, is not supported.
func svcbKeySupported(k dns.SVCBKey) bool {
	switch k {
	case dns.SVCB_MANDATORY, dns.SVCB_ALPN, dns.SVCB_NO_DEFAULT_ALPN, dns.SVCB_PORT, dns.SVCB_OOTS:
		return true
	}
	return uint16(k) == SvcbTLSAKey
}

// svcbServiceMode reports whether rr is a ServiceMode record, whose SvcParams
// a signal is read from. One with a TargetName other than "." names another
// endpoint: it is collected with its target and honoured only when its path
// validated Secure (honouredRecords). Its port is never joined onto the
// nameserver's own address.
func svcbServiceMode(rr *dns.SVCB) bool {
	return rr != nil && rr.Priority != 0
}

// svcbTarget is rr's TargetName, "" for ".".
func svcbTarget(rr *dns.SVCB) string {
	if rr == nil || rr.Target == "." || rr.Target == "" {
		return ""
	}
	return dns.Fqdn(rr.Target)
}

func svcbPortValue(rr *dns.SVCB) uint16 {
	if rr == nil {
		return 0
	}
	for _, kv := range rr.Value {
		if p, ok := kv.(*dns.SVCBPort); ok {
			return p.Port
		}
	}
	return 0
}

// svcbAlpnList is rr's ALPN list, each identifier as decoded from the wire,
// one of which may hold a comma. nil when rr has none, is not in ServiceMode,
// or carries an oots SvcParam: a record with oots is read by its oots alone,
// and one whose oots names no signal token is ignored, its alpn not read in
// its place (hasOotsParam).
func svcbAlpnList(rr *dns.SVCB) []string {
	if !svcbServiceMode(rr) || hasOotsParam(rr) {
		return nil
	}
	for _, kv := range rr.Value {
		if a, ok := kv.(*dns.SVCBAlpn); ok && len(a.Alpn) > 0 {
			return a.Alpn
		}
	}
	return nil
}

// ootsRecordFromSVCB is rr's oots SvcParam as a record, when rr carries one
// and is in ServiceMode. A record with a target keeps it (ootsRecord.target).
func ootsRecordFromSVCB(rr *dns.SVCB) (ootsRecord, bool) {
	if !svcbServiceMode(rr) {
		return ootsRecord{}, false
	}
	m, ok, err := GetTransportParamRaw(rr)
	if !ok || err != nil {
		return ootsRecord{}, false
	}
	if !dropDo53WithEndpoint(m, svcbPortValue(rr), svcbTarget(rr)) {
		return ootsRecord{}, false
	}
	return newOOTSRecord(rr, m, nil), true
}

// dropDo53WithEndpoint deletes do53 from the tokens of a record with a port
// key or a target, and reports whether any token is left; a record left with
// none is ignored whole. do53 is the receive-only shorthand for udp and tcp on
// the nameserver's own port 53: it carries no port and no target, and is
// ignored in a record that has one (the alternative-endpoint design, section
// 2). udp and tcp, which do take them, are kept. tdns-auth never published
// do53 beside a port.
func dropDo53WithEndpoint(raw map[string]uint8, port uint16, target string) bool {
	if port != 0 || target != "" {
		delete(raw, "do53")
	}
	return len(raw) > 0
}

// alpnRecordFromSVCB is an ALPN-only SVCB as a record. Its port applies to
// the transports it lists: RFC 9461 section 4.2 makes the port key
// automatically mandatory for SVCB-DNS, so a client may not use the record
// and drop the port.
func alpnRecordFromSVCB(rr *dns.SVCB) (ootsRecord, bool) {
	ids := svcbAlpnList(rr)
	if len(ids) == 0 {
		return ootsRecord{}, false
	}
	raw := map[string]uint8{}
	var order []string
	// do53 in a record with a port or a target is skipped, as in oots
	// (dropDo53WithEndpoint).
	withEndpoint := svcbPortValue(rr) != 0 || svcbTarget(rr) != ""
	for _, tok := range ids {
		tok = strings.ToLower(strings.TrimSpace(tok))
		if _, dup := raw[tok]; tok == "" || dup || (withEndpoint && tok == "do53") {
			continue
		}
		raw[tok] = 100
		order = append(order, tok)
	}
	if len(order) == 0 {
		return ootsRecord{}, false
	}
	return newOOTSRecord(rr, raw, order), true
}

func newOOTSRecord(rr *dns.SVCB, raw map[string]uint8, alpn []string) ootsRecord {
	return ootsRecord{raw: raw, alpn: alpn, port: svcbPortValue(rr), target: svcbTarget(rr), priority: rr.Priority, rdata: svcbRdata(rr)}
}

// svcbRdata is rr's RDATA in wire form, which is also its canonical form:
// RFC 4034 section 6.2 lowercases no SVCB field, and the SvcParams are packed
// in key order. nil when rr does not pack.
func svcbRdata(rr *dns.SVCB) []byte {
	bare := &dns.SVCB{
		Hdr:      dns.RR_Header{Name: ".", Rrtype: dns.TypeSVCB, Class: dns.ClassINET},
		Priority: rr.Priority,
		Target:   rr.Target,
		Value:    rr.Value,
	}
	buf := make([]byte, dns.Len(bare))
	off, err := dns.PackRR(bare, buf, 0, nil, false)
	if err != nil {
		return nil
	}
	// The root owner is one octet; type, class, TTL and RDLENGTH are ten.
	return buf[11:off]
}

// compareOOTSRecords orders records for the tie-break: the lower SvcPriority
// first, then the lower RDATA in DNSSEC canonical order (RFC 4034 section
// 6.3). The priority octets lead the RDATA and the root name sorts before any
// label, so on equal priority a record with TargetName "." comes before one
// that names another host. A record whose RDATA did not pack comes last.
func compareOOTSRecords(a, b ootsRecord) int {
	if a.priority != b.priority {
		return cmp.Compare(a.priority, b.priority)
	}
	if (a.rdata == nil) != (b.rdata == nil) {
		if a.rdata == nil {
			return 1
		}
		return -1
	}
	return bytes.Compare(a.rdata, b.rdata)
}

// rankOOTSRecords returns a copy of recs, the tie-break's winner first.
func rankOOTSRecords(recs []ootsRecord) []ootsRecord {
	ranked := slices.Clone(recs)
	slices.SortStableFunc(ranked, compareOOTSRecords)
	return ranked
}

// portsFromOOTSRecord applies the port key of one record. The port applies to
// every transport the record names, as RFC 9461 has it for SVCB-DNS, udp and
// tcp included: cleartext is not special (the alternative-endpoint design,
// section 2). The do53 shorthand never carries a port; a record with a port
// has it dropped (dropDo53WithEndpoint). A port of 0 means the key is absent.
func portsFromOOTSRecord(raw map[string]uint8, port uint16) map[core.Transport]uint16 {
	if port == 0 {
		return nil
	}
	var out map[core.Transport]uint16
	for k := range raw {
		t, err := core.StringToTransport(k)
		if err != nil || k == "do53" {
			continue
		}
		if out == nil {
			out = map[core.Transport]uint16{}
		}
		out[t] = port
	}
	return out
}

// combineOOTSEndpoints merges one server's records into one signal: the raw
// weights they name, and the ports and targets of the endpoints their port
// keys and TargetNames assign. A transport named in several records takes its
// weight and endpoint from the one that wins the tie-break
// (compareOOTSRecords), on equal priority "." before a target. A record that
// loses a transport still supplies the others it names. The result does not
// depend on the order the records arrived in. Absence defaults are not
// applied here; the caller applies them once to the combined set.
//
// A record with a target names only the tokens it may carry there
// (targetMayCarry): udp and tcp go to a target like the encrypted
// transports, the do53 shorthand never does. recs holds a record with a
// target only once its path has validated (honouredRecords).
func combineOOTSEndpoints(recs []ootsRecord) (map[string]uint8, map[core.Transport]uint16, map[core.Transport]string) {
	raw := map[string]uint8{}
	var ports map[core.Transport]uint16
	var targets map[core.Transport]string
	for _, rec := range rankOOTSRecords(recs) {
		assigned := portsFromOOTSRecord(rec.raw, rec.port)
		for k, w := range rec.raw {
			if _, taken := raw[k]; taken {
				continue
			}
			if rec.target != "" && !targetMayCarry(k) {
				continue
			}
			t, err := core.StringToTransport(k)
			raw[k] = w
			if err != nil {
				continue
			}
			if p := assigned[t]; p != 0 {
				if ports == nil {
					ports = map[core.Transport]uint16{}
				}
				ports[t] = p
			}
			if rec.target != "" {
				if targets == nil {
					targets = map[core.Transport]string{}
				}
				targets[t] = rec.target
			}
		}
	}
	return raw, ports, targets
}

// targetMayCarry reports whether a record with a target may name transport
// token k there: a signal token other than the do53 shorthand, which carries
// no target (dropDo53WithEndpoint). udp and tcp go to a target like any
// transport (the design, section 2).
func targetMayCarry(k string) bool {
	k = strings.ToLower(strings.TrimSpace(k))
	return k != "do53" && core.IsSignalToken(k)
}

// alpnOrder lists the ALPN tokens of recs once each: the tie-break's winner
// first, each record's tokens as written. A record with a target gives only
// the tokens it may carry (targetMayCarry), as in combineOOTSEndpoints; do53
// comes only from a record with TargetName ".".
func alpnOrder(recs []ootsRecord) []string {
	seen := map[string]bool{}
	var order []string
	for _, rec := range rankOOTSRecords(recs) {
		for _, tok := range rec.alpn {
			if rec.target != "" && !targetMayCarry(tok) {
				continue
			}
			if !seen[tok] {
				seen[tok] = true
				order = append(order, tok)
			}
		}
	}
	return order
}

func (imr *Imr) collectSVCBSignal(pending map[string]*svcbSignalSet, serverName string, rr *dns.SVCB) {
	if pending == nil || rr == nil {
		return
	}
	key := cache.ServerKey(serverName)
	set := pending[key]
	if set == nil {
		set = &svcbSignalSet{}
		pending[key] = set
	}
	set.add(rr)
}

// signalInstall is what installing one server's SVCB signal came to.
type signalInstall struct {
	installed bool // a signal was installed
	oots      bool // the set had oots records
	// needsVerify says the set waits for the verifying lookup: its alias
	// path ran into a hop the Additional section did not hold
	// (decideAdditionalPath), or a record with a target was ignored while its
	// path was undecided (honouredRecords). The lookup may give either.
	needsVerify bool
}

// installSVCBSignal installs one server's collected SVCB signal, which
// replaces the whole previous signal, ports included: the combined oots
// records, or the combined ALPN-only records when no record carried oots. A
// set that held an AliasMode record installs the signal the alias leads to,
// or nothing. guard says, under the server's lock, whether the signal may
// replace the one the server holds (cache.AuthServer.InstallSignal).
// Promotion and the follow-up lookups are the caller's.
func (imr *Imr) installSVCBSignal(server *cache.AuthServer, set *svcbSignalSet, guard signalGuard) signalInstall {
	if server == nil || set == nil {
		return signalInstall{}
	}
	pathState := cache.SignalStateString(cache.SignalPathState(set.path))
	pathText := cache.FormatSignalPath(set.path)
	if set.alias {
		// RFC 9460 section 2.4.1: the ServiceMode records beside an AliasMode
		// one are ignored. The signal is the one the alias leads to, read with
		// the whole path, its "." the alias target's host (forServer).
		if set.final != nil && !set.final.alias {
			imr.lgDns().Debug("SVCB signal through an AliasMode record", "servername", server.Name,
				"via", set.via, "state", pathState, "path", pathText)
			res := imr.installSVCBSignal(server, set.final.forServer(server.Name), guard)
			res.needsVerify = res.needsVerify || set.awaitsLookup
			return res
		}
		imr.lgDns().Debug("SVCB signal ignored: the RRset holds an AliasMode record that leads to no signal", "servername", server.Name,
			"via", set.via, "state", pathState, "path", pathText)
		return signalInstall{needsVerify: set.awaitsLookup}
	}
	recs, undecided := imr.honouredRecords(server, set, set.recs)
	alpnRecs, alpnUndecided := imr.honouredRecords(server, set, set.alpn)
	res := signalInstall{needsVerify: set.awaitsLookup || undecided || alpnUndecided}
	var spec cache.SignalSpec
	var ok bool
	switch {
	case len(recs) > 0:
		raw, ports, targets := combineOOTSEndpoints(recs)
		imr.lgDns().Debug("SVCB oots for", "servername", server.Name, "value", MarshalTransport(raw), "ports", ports,
			"targets", targets, "via", set.via, "state", pathState, "path", pathText)
		spec, ok = ootsSignal(raw)
		spec.Ports, spec.Targets = ports, targets
		res.oots = true
	case len(alpnRecs) > 0:
		_, ports, targets := combineOOTSEndpoints(alpnRecs)
		order := alpnOrder(alpnRecs)
		imr.lgDns().Debug("SVCB ALPN for", "servername", server.Name, "alpn", strings.Join(order, ","), "ports", ports,
			"targets", targets, "via", set.via, "state", pathState, "path", pathText)
		spec, ok = alpnSignal(order)
		spec.Ports, spec.Targets = ports, targets
	default:
		return res
	}
	spec.Via, spec.Path = set.via, set.path
	res.installed = ok && server.InstallSignal(guard, cache.BuildSignal(spec))
	return res
}

// forServer is set, the final set of an alias path, as it applies to the
// nameserver ns the alias started from. RFC 9460 section 2.5.2 makes a
// TargetName of "." the owner of the ServiceMode record, and that owner is the
// alias target, not ns: "." names the target's host, its owner without the
// _dns. label. Unless that host is ns itself, a record with "." is a record
// with a target like any other: honoured only on a Secure path
// (honouredRecords), its port never joined onto ns's own address, and do53
// dropped from it (dropDo53WithEndpoint). set is left as it is: it is shared
// by every server the signal is installed on.
func (set *svcbSignalSet) forServer(ns string) *svcbSignalSet {
	host, _, _ := parseOwnerName(set.owner)
	if host == "" || cache.ServerKey(host) == cache.ServerKey(ns) {
		return set
	}
	out := *set
	out.recs = withDotTarget(set.recs, host)
	out.alpn = withDotTarget(set.alpn, host)
	return &out
}

// withDotTarget is recs with each record whose TargetName is "." sent to
// host. A record left with no token once do53 is dropped is dropped whole, as
// one with a target is when it is read (dropDo53WithEndpoint).
func withDotTarget(recs []ootsRecord, host string) []ootsRecord {
	out := make([]ootsRecord, 0, len(recs))
	for _, rec := range recs {
		if rec.target == "" {
			rec.raw = maps.Clone(rec.raw)
			if !dropDo53WithEndpoint(rec.raw, rec.port, host) {
				continue
			}
			rec.target = host
		}
		out = append(out, rec)
	}
	return out
}

// applySVCBSignalSet installs one server's SVCB signal from an Additional
// section. After an oots signal it promotes the server to opportunistic and
// repeats the observation lookups.
func (imr *Imr) applySVCBSignalSet(ctx context.Context, server *cache.AuthServer, set *svcbSignalSet) {
	res := imr.installSVCBSignal(server, set, notConfigured)
	if res.needsVerify {
		if owner := transportOwnerForNS(server.Name); owner != "" {
			imr.maybeQueryTransportSignal(ctx, owner, transportQueryReasonVerify)
		}
	}
	if !res.oots {
		return
	}
	if res.installed {
		server.PromoteConnMode(cache.ConnModeOpportunistic)
	}
	if owner := transportOwnerForNS(server.Name); owner != "" {
		imr.maybeQueryTransportSignal(ctx, owner, transportQueryReasonObservation)
	}
	imr.maybeQueryTLSA(ctx, server.Name)
}

// parseTSYNCTransportSignal extracts and applies transport signals from a TSYNC record.
// Returns true if a transport signal was successfully applied.
func (imr *Imr) parseTSYNCTransportSignal(rr *dns.PrivateRR, serverName string, serverMap map[string]*cache.AuthServer, ctx context.Context) bool {
	if rr == nil {
		return false
	}
	ts, ok := rr.Data.(*core.TSYNC)
	if !ok || ts == nil || ts.Transports == "" {
		return false
	}
	server, ok := serverMap[cache.ServerKey(serverName)]
	if !ok {
		return false
	}

	val := strings.TrimPrefix(ts.Transports, "transport=")
	imr.lgDns().Debug("TSYNC transport value for", "servername", serverName, "value", val)
	if imr.installTransportString(server, val, notConfigured) {
		server.PromoteConnMode(cache.ConnModeOpportunistic)
	}
	if owner := transportOwnerForNS(serverName); owner != "" {
		imr.maybeQueryTransportSignal(ctx, owner, transportQueryReasonObservation)
	}
	imr.maybeQueryTLSA(ctx, serverName)
	return true
}

// ParseAdditionalForNSAddrs reads the additional section of r, a referral to
// zonename whose NS RRset is nsrrset (the nameserver names in nsMap), for the
// nameservers' addresses (glue) and transport signals, and stores what it uses
// in zonename's cached server map, which it returns. referringZone is the zone
// of the servers that sent r, or "" when it is not known: a record is used only
// when its owner lies within that zone (imr_referral_glue.go).
func (imr *Imr) ParseAdditionalForNSAddrs(ctx context.Context, src string, nsrrset *core.RRset, zonename, referringZone string,
	nsMap map[string]bool, r *dns.Msg) (map[string]*cache.AuthServer, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if r == nil {
		return nil, fmt.Errorf("message is nil")
	}
	// If we don't know the zone name (no NS owner found), don't mutate ServerMap with an empty key
	if zonename == "" {
		if imr.Cache.Debug {
			imr.lgDns().Debug("ParseAdditionalForNSAddrs: empty zonename; skipping glue collection")
		}
		return map[string]*cache.AuthServer{}, nil
	}
	// A stub's servers are configuration: the glue and transport signals in a
	// response do not change them, and the lookup goes on to the configured
	// servers. The map's entries are the stub's own AuthServer instances, so
	// the processing below would add to them in place.
	if imr.Cache.IsStubZone(zonename) {
		serverMap, _ := imr.Cache.ServerMapCopy(zonename)
		return serverMap, nil
	}

	if imr.Debug {
		imr.lgDns().Debug("*** ParseAdditionalForNSAddrs: zonename: \nnsMap", "zonename", zonename, "nnsmap", nsMap)
	}

	// Collect any glue from Additional
	glue4Map := map[string]core.RRset{}
	glue6Map := map[string]core.RRset{}
	// ServerMapCopy, not ServerMap.Get: this map is edited below and handed on.
	serverMap, exist := imr.Cache.ServerMapCopy(zonename)
	if !exist {
		serverMap = map[string]*cache.AuthServer{}
	}

	// Prune expired auth servers for this zone before updating. The servers are
	// the shared instances, which other queries and the background address
	// lookups read and write concurrently: every access goes through the
	// accessors, which hold the server's lock.
	now := cache.Now()
	for name, srv := range serverMap {
		if expire := srv.GetExpire(); !expire.IsZero() && expire.Before(now) {
			delete(serverMap, name)
			if imr.Debug {
				imr.lgDns().Debug("ParseAdditionalForNSAddrs: pruned expired server for zone", "server", name, "zone", zonename)
			}
		}
	}

	// Single pass through Additional section: handle glue records and transport signals.
	// oots SVCB records for one nameserver are collected and applied once after
	// the pass. Applying each as it arrives would let the second replace the first.
	glueZone := referralGlueZone(referringZone, zonename)
	pendingSVCB := map[string]*svcbSignalSet{}
	for _, rr := range r.Extra {
		owner := rr.Header().Name
		baseName, isOOTSOwner, _ := parseOwnerName(owner)

		// Determine which server name to use and whether to process this record
		var serverName string
		var isGlueRecord bool
		var shouldProcessTransportSignal bool

		switch rr.(type) {
		case *dns.A, *dns.AAAA:
			// Glue records must match an NS name directly (not _dns.*)
			if !isOOTSOwner {
				if _, exist := nsMap[baseName]; exist {
					serverName = baseName
					isGlueRecord = true
				} else {
					imr.lgDns().Debug("*** IterativeDNSQuery: non-glue record in Additional", "additional", rr.String())
					continue
				}
			} else {
				// A/AAAA with _dns. prefix is not glue, skip
				continue
			}
		case *dns.SVCB, *dns.PrivateRR:
			// -03: ignore Additional OOTS unless we set the OOTS option (use-transport-signals).
			if imr.Options[OptUseTransportSignals] == "false" {
				continue
			}
			// Transport signals: process if:
			// 1. First pass equivalent: isOOTSOwner AND baseName in nsMap (will create server entry)
			// 2. Second pass equivalent: isOOTSOwner AND baseName in serverMap (server already exists)
			if isOOTSOwner {
				_, inNsMap := nsMap[baseName]
				_, inServerMap := serverMap[cache.ServerKey(baseName)]
				if inNsMap || inServerMap {
					serverName = baseName
					shouldProcessTransportSignal = true
				} else {
					// OOTS owner but server not in nsMap or serverMap, skip
					continue
				}
			} else {
				// Not OOTS owner, skip transport signals (they should be _dns.*)
				imr.lgDns().Debug("*** IterativeDNSQuery: non-glue record in Additional", "additional", rr.String())
				continue
			}
		default:
			// Unknown record type, skip
			continue
		}

		// Only for a name within the referring zone (imr_referral_glue.go).
		// For a nameserver outside it the record is not used, and its
		// addresses are looked up as for a referral without glue.
		if !withinGlueZone(owner, glueZone) {
			imr.lgDns().Debug("ParseAdditionalForNSAddrs: record outside the referring zone not used",
				"rr", rr.String(), "zone", zonename, "referring_zone", referringZone)
			continue
		}

		// Create server entry if it doesn't exist (for glue records or transport signals with nsMap match)
		_, exist := serverMap[cache.ServerKey(serverName)]
		justCreated := false
		if !exist && (isGlueRecord || shouldProcessTransportSignal) {
			serversrc := ""
			switch src {
			case "answer":
				serversrc = "answer"
			case "authority":
				serversrc = "referral"
			}
			// Use shared AuthServer instance across all zones
			serverMap[cache.ServerKey(serverName)] = imr.Cache.GetOrCreateAuthServer(serverName)
			// Update fields for this specific context
			serverMap[cache.ServerKey(serverName)].SetSrc(serversrc)
			if imr.Debug {
				serverMap[cache.ServerKey(serverName)].PromoteDebug()
			}
			justCreated = true
		}

		if justCreated {
			if owner := transportOwnerForNS(serverName); owner != "" {
				imr.maybeQueryTransportSignal(ctx, owner, transportQueryReasonNewServer)
			}
			imr.maybeQueryTLSA(ctx, serverName)
		}

		// Process the record based on type
		switch rr := rr.(type) {
		case *dns.A:
			srv := serverMap[cache.ServerKey(serverName)]
			srv.AddAddr(rr.A.String())
			// set expiry for this server mapping from glue TTL
			srv.SetExpire(cache.Now().Add(time.Duration(rr.Header().Ttl) * time.Second))
			tmp := glue4Map[serverName]
			tmp.RRs = append(tmp.RRs, rr)
			glue4Map[serverName] = tmp

		case *dns.AAAA:
			srv := serverMap[cache.ServerKey(serverName)]
			srv.AddAddr(rr.AAAA.String())
			// set expiry for this server mapping from glue TTL
			srv.SetExpire(cache.Now().Add(time.Duration(rr.Header().Ttl) * time.Second))
			tmp := glue6Map[serverName]
			tmp.RRs = append(tmp.RRs, rr)
			glue6Map[serverName] = tmp

		case *dns.SVCB:
			if shouldProcessTransportSignal {
				imr.lgDns().Debug("Additional contains an SVCB; rr", "rr", rr.String())
				imr.collectSVCBSignal(pendingSVCB, serverName, rr)
			}

		case *dns.PrivateRR:
			if shouldProcessTransportSignal {
				imr.lgDns().Debug("Additional contains TSYNC; rr", "rr", rr.String())
				imr.parseTSYNCTransportSignal(rr, serverName, serverMap, ctx)
			}
		}
	}

	for key, set := range pendingSVCB {
		imr.decideAdditionalPath(set, r.Extra, cache.SignalViaReferral)
		imr.applySVCBSignalSet(ctx, serverMap[key], set)
	}

	for nsname, rrset := range glue4Map {
		if len(rrset.RRs) == 0 {
			continue
		}
		rr := rrset.RRs[0]
		if imr.Debug {
			imr.lgDns().Debug("ParseAdditionalForNSAddrs: calling rrcache.Set (adding glue unless a live answer is cached)", "name", nsname, "type", "A")
		}
		imr.Cache.SetUnless(nsname, dns.TypeA, &cache.CachedRRset{
			Name:       nsname,
			RRtype:     dns.TypeA,
			RRset:      &rrset,
			Context:    cache.ContextGlue,
			State:      cache.ValidationStateIndeterminate,
			Expiration: cache.Now().Add(time.Duration(rr.Header().Ttl) * time.Second),
			Transport:  core.TransportDo53, // Glue records from Additional - default to Do53
		}, glueKeeps) // not over a live answer (glueMayReplace)
	}

	for nsname, rrset := range glue6Map {
		if len(rrset.RRs) == 0 {
			continue
		}
		rr := rrset.RRs[0]
		if imr.Debug {
			imr.lgDns().Debug("ParseAdditionalForNSAddrs: calling rrcache.Set (adding glue unless a live answer is cached)", "name", nsname, "type", "AAAA")
		}
		imr.Cache.SetUnless(nsname, dns.TypeAAAA, &cache.CachedRRset{
			Name:       nsname,
			RRtype:     dns.TypeAAAA,
			RRset:      &rrset,
			Context:    cache.ContextGlue,
			State:      cache.ValidationStateIndeterminate,
			Expiration: cache.Now().Add(time.Duration(rr.Header().Ttl) * time.Second),
			Transport:  core.TransportDo53, // Glue records from Additional - default to Do53
		}, glueKeeps) // not over a live answer (glueMayReplace)
	}

	if imr.Debug {
		imr.lgDns().Debug("*** ParseAdditionalForNSAddrs: adding servers for zone to cache",
			"adding", len(serverMap),
			"zone", zonename)
	}
	imr.Cache.AddServers(zonename, serverMap)

	if imr.Debug {
		imr.lgDns().Debug("ParseAdditionalForNSAddrs: serverMap:")
		for n, as := range serverMap {
			imr.lgDns().Debug("server: : (addrs: )", "server", n, "s", as.Name, "addrs", as.GetAddrs())
		}
	}

	return serverMap, nil
}

// parseTransportString removed; use transport.ParseTransportString
// pickTransport removed in W6 cleanup; its logic was absorbed into
// candidateTransports + the prioritizeServers tuple-expansion loop.

// Helpers

// authQueryMsg is a query for an authoritative server: the resolver's own
// iterative traffic, including priming, trust-anchor and DNSKEY fetches, and
// nameserver address lookups. RD is cleared. miekg's SetQuestion sets it, and
// a server that also recurses answers an RD=1 query from its recursive side,
// handing back something other than its own data and referrals (#817). The
// forwarding paths ask a server to recurse; they build their own messages and
// keep RD set.
func authQueryMsg(qname string, qtype uint16) *dns.Msg {
	m := new(dns.Msg)
	m.SetQuestion(qname, qtype)
	m.RecursionDesired = false
	m.SetEdns0(4096, true)
	return m
}

// referralLeavesZone reports whether an NS RRset owned by refZone, returned by
// a server of zone, is a referral: whether refZone lies strictly below zone.
// With either name unknown it says yes, which is how every NS RRset was read
// before the zone was compared.
func referralLeavesZone(refZone, zone string) bool {
	if refZone == "" || zone == "" {
		return true
	}
	ref, cur := dns.CanonicalName(refZone), dns.CanonicalName(zone)
	return ref != cur && dns.IsSubDomain(cur, ref)
}

// replyMatchesQuery reports why r is not an answer to query's question, or nil
// when it is: r must carry exactly one question, with the query's name
// (compared case-insensitively), type and class (RFC 1035 section 7.3, RFC 5452
// section 3). A reply that fails this says nothing about the name that was
// asked, and is not used: taking its records for the queried name is how a
// server answering some other question -- or none -- would reach the cache.
func replyMatchesQuery(r, query *dns.Msg) error {
	if len(r.Question) != 1 {
		return fmt.Errorf("reply carries %d questions, want 1", len(r.Question))
	}
	if len(query.Question) != 1 {
		return nil
	}
	rq, q := r.Question[0], query.Question[0]
	if !strings.EqualFold(rq.Name, q.Name) || rq.Qtype != q.Qtype || rq.Qclass != q.Qclass {
		return fmt.Errorf("reply is for %s %s %s, the query was for %s %s %s",
			rq.Name, dns.ClassToString[rq.Qclass], dns.TypeToString[rq.Qtype],
			q.Name, dns.ClassToString[q.Qclass], dns.TypeToString[q.Qtype])
	}
	return nil
}

// dnskeyAttempt is a DNSKEY bypass attempt as the query loop resolves it,
// once, for both its deduplication and its dial: the preferred transport
// (preferredDNSKEYTransport), and the endpoint at it (endpointFor). Resolving
// them twice, once to check the attempt and once to dial it, let a signal
// installed in between send the attempt to an endpoint other than the one it
// was checked by.
type dnskeyAttempt struct {
	transport core.Transport // 0 when force_encrypted leaves the server no transport
	ep        endpointDial   // the zero endpointDial when none was chosen
	err       error          // why no endpoint was chosen
}

// resolveDNSKEYAttempt is the DNSKEY bypass attempt at the server's own
// address addr for a query to zone.
func (imr *Imr) resolveDNSKEYAttempt(ctx context.Context, server *cache.AuthServer, zone *cache.Zone, addr string) dnskeyAttempt {
	pref := imr.preferredDNSKEYTransport(server)
	if pref == 0 {
		return dnskeyAttempt{err: fmt.Errorf("dnssec.dnskey-query-transport=force_encrypted but server %s advertises no encrypted transport", server.Name)}
	}
	ep, err := imr.endpointFor(ctx, server, zone, addr, pref)
	return dnskeyAttempt{transport: pref, ep: ep, err: err}
}

// key is what the attempt is deduplicated by: the address and port it dials
// and its transport. Two servers that share an address but signal different
// ports or targets for the transport are two endpoints, and a failure on one
// must not skip the other. ok is false when the attempt dials no endpoint:
// there is nothing to deduplicate it by.
func (a dnskeyAttempt) key() (cache.AddrXport, bool) {
	if a.err != nil || a.ep.addr == "" {
		return cache.AddrXport{}, false
	}
	return cache.AddrXport{Addr: a.ep.addr, Port: a.ep.keyPort, Transport: a.transport}, true
}

// dnskeyTried is the key a DNSKEY bypass attempt is recorded under once it
// has been made: the endpoint tryServer dialed, at its address and key port
// over the transport eff. ok is false for an attempt that dialed no endpoint
// (ep is the zero endpointDial), whatever stopped it, a suspect family
// (errEndpointSuspectFamily) included: nothing was sent, and recording the
// endpoint it was checked by, for a target with no usable address the
// nameserver's own address on the default port, would skip the attempt of
// another nameserver at that address, never dialed.
func dnskeyTried(ep endpointDial, eff core.Transport, err error) (cache.AddrXport, bool) {
	var suspect errEndpointSuspectFamily
	if errors.As(err, &suspect) || ep.addr == "" {
		return cache.AddrXport{}, false
	}
	return cache.AddrXport{Addr: ep.addr, Port: ep.keyPort, Transport: eff}, true
}

func buildQuery(qname string, qtype uint16, withOOTS bool) (*dns.Msg, error) {
	m := authQueryMsg(qname, qtype)
	if withOOTS {
		if err := edns0.AddOOTSToMessage(m); err != nil {
			return nil, err
		}
	}
	return m, nil
}

// tryServer executes one query attempt for an explicit (server, addr,
// transport) tuple selected upstream by prioritizeServers. It records the
// outcome against the per-(addr, port, transport) backoff map of the instance
// it dialed: the server's own, or a redirect target's (endpointDial.server).
//
// It returns the transport it attempted and the endpoint it tried, whose
// address and port its backoff and RTT went under (the zero endpointDial
// when it never got as far as choosing one). The caller books the rcode
// outcome by the same endpoint, not a fresh reading: a signal update during
// the exchange may have moved the port, and the answer came from the
// endpoint tried. zone is the zone the query is for (nil when none is
// known): an endpoint lame for it is not chosen (endpointFor). The answer to
// a probe of an endpoint in backoff is booked here, before tryServer
// returns, and the caller books none of it: lameness the question books, on
// the zone, or with no zone in place of the server backoff
// (AuthServer.ReplaceEndpointAddrBackoffForRcode); a SERVFAIL for a zone
// (probeAnswerKeepsBackoff); and an answer that clears the zone's backoff.
// A minimisation step's probe answered with a
// refusal, SERVFAIL or NOTIMP gives its claim back here as well
// (backoffClaim.releaseAnswered).
//
// class is whose query it is, for the per-class answer counters. sel is
// what selection decided for the attempt (attemptSelection).
func (imr *Imr) tryServer(ctx context.Context, server *cache.AuthServer, zone *cache.Zone, addr string, t core.Transport, m *dns.Msg, qname string, qtype uint16, dnskeyBypass bool, class cache.TrafficClass, sel attemptSelection) (*dns.Msg, time.Duration, core.Transport, endpointDial, error) {
	// A probe of an endpoint in backoff that is not sent after all, whatever
	// stops it before the exchange, gives its claim back: held for its full
	// time, it kept the next query from probing the endpoint (orBackoffProbe).
	// So does one whose attempt went to an endpoint usable after all, which
	// it dialed in place of the probe, except for the probe of the address
	// family that exchange was of (backoffClaim.releaseUnused). A probe that
	// was sent gets back the hold it was claimed with once its answer is
	// booked: as tryServer returns (backoffClaim.exchangeEnded), or, for
	// lameness booked on the zone, in that booking
	// (backoffClaim.bookZoneLameness). A minimisation step's probe whose
	// answer leaves the probe to the original question gives its claim
	// back instead (stepAnswered, backoffClaim.releaseAnswered).
	var ep endpointDial
	exchanged, probing, stepAnswered := false, false, false
	if sel.backoffProbe != nil {
		defer func() {
			switch {
			case !exchanged:
				sel.backoffProbe.release()
			case !probing:
				sel.backoffProbe.releaseUnused(cache.FamilyOf(ep.addr))
			case stepAnswered:
				sel.backoffProbe.releaseAnswered()
			default:
				sel.backoffProbe.exchangeEnded(time.Now())
			}
		}()
	}
	eff := t
	dnskey := sel.dnskey
	if dnskeyBypass {
		// DNSKEY transport policy bypasses this server's probabilistic
		// transport weights and picks the best advertised transport instead,
		// with its endpoint, as the query loop resolved them
		// (resolveDNSKEYAttempt). None only under force_encrypted when the
		// server has no encrypted transport; in that case we must fail
		// rather than fall back to cleartext.
		if dnskey == nil {
			a := imr.resolveDNSKEYAttempt(ctx, server, zone, addr)
			dnskey = &a
		}
		if dnskey.transport == 0 {
			return nil, 0, t, endpointDial{}, dnskey.err
		}
		eff = dnskey.transport
	}

	select {
	case <-ctx.Done():
		return nil, 0, eff, endpointDial{}, ctx.Err()
	default:
	}

	c, exist := imr.Cache.DNSClient[eff]
	if !exist {
		return nil, 0, eff, endpointDial{}, fmt.Errorf("no DNS client for transport %d exists", eff)
	}
	// Where the attempt goes: the server's own address, at a port the signal
	// gave it, or an address of the target the signal sent the transport to
	// (oots_endpoints.go). At the server's own address backoff, RTT and the
	// family tracker stay on the bare IP, as they always were; at a target
	// they are kept under the target's address and the endpoint's port, on
	// the target's own instance (ep.server), as are the attempt's counters.
	// The server keeps the count of answers its targets carried for it.
	// Under the DNSKEY bypass the endpoint is the one the attempt was
	// resolved with. The probe of a target's address in backoff dials the
	// address it claimed, when every address of the target is held back
	// still, or the one the attempt resolved to is of a suspect family with
	// no probe reserved (claimedTargetEndpoint).
	var eerr error
	if dnskeyBypass {
		ep, eerr = dnskey.ep, dnskey.err
	} else {
		ep, eerr = imr.endpointFor(ctx, server, zone, addr, eff)
	}
	if d, ok := imr.claimedTargetEndpoint(server, eff, ep, eerr, sel); ok {
		ep, eerr = d, nil
	}
	// The endpoint chosen now is checked again: selection checked the one
	// an attempt would have dialed then, and an attempt earlier in the pass
	// may since have made it, or the fallback it gives way to, lame or
	// backed off, as a target that refused does for the next tuple sent to
	// it. So is its address family: one held suspect is dialed only as the
	// probe selection reserved for it, whether the family turned suspect
	// since, or the endpoint moved to another family, as a udp or tcp
	// endpoint at a target whose address has gone out of use gives way to
	// the server's own address. And an extra pass does not dial an endpoint
	// the pass before tried: a signal that changed since the selection may
	// send the tuple there. The DNSKEY bypass dials the preferred transport
	// whatever selection said, so neither the family selection decided on
	// nor what the pass before tried holds it, except that it dials a
	// target's address of a suspect family only for a probe selection
	// reserved: such an address is picked only when no other is left
	// (chooseEndpointAddr). Its endpoint is checked all the same: nothing
	// else has, and it is not dialed while backed off or lame for the zone,
	// a udp or tcp fallback to port 53 included. Except as the probe of an
	// endpoint in backoff that selection claimed (orBackoffProbe), for the
	// endpoint and transport it was claimed for: then probing is set, and a
	// failure is not recorded against the endpoint.
	if eerr == nil {
		target := cache.JoinDialAddr(ep.addr, ep.port)
		usable := endpointUsable(ep.server, zone, ep.addr, ep.keyPort, eff)
		if !usable && sel.backoffProbe.mayDial(ep, zone, eff, time.Now()) {
			usable, probing = true, true
		}
		switch {
		case (!dnskeyBypass || ep.redirect) && imr.suspectWithoutProbe(sel, ep.addr):
			eerr = errEndpointSuspectFamily{server: server.Name, target: target, transport: eff}
		case !usable:
			eerr = errEndpointUnavailable{server: server.Name, target: target, transport: eff}
		case !dnskeyBypass && sel.tried[passTuple{ep.server, ep.addr, ep.keyPort, eff}]:
			eerr = errEndpointTried{server: server.Name, target: target, transport: eff}
		}
	}
	if eerr != nil {
		if imr.Debug {
			imr.lgDns().Debug("tryServer: no attempt", "server", server.Name, "addr", addr, "transport", core.TransportToString[eff], "error", eerr)
		}
		return nil, 0, eff, endpointDial{}, eerr
	}
	ep.server.IncrementTransportCounter(eff)
	dial := ep.dialAddr()
	if imr.Debug {
		imr.lgDns().Debug("*** tryServer: calling c.Exchange",
			"transport", core.TransportToString[eff],
			"server", server.Name,
			"addrs", server.GetAddrs(),
			"addr", addr,
			"dial", dial,
			"redirect", ep.redirect,
			"target", redirectTargetName(ep),
			"qname", qname,
			"qtype", dns.TypeToString[qtype])
	}
	weights := server.GetTransportWeights()
	imr.lgDns().Debug("IMR: query",
		"query", qname,
		"rrtype", dns.TypeToString[qtype],
		"name", server.Name,
		"transport", core.TransportToString[eff],
		"doq", weights[core.TransportDoQ],
		"dot", weights[core.TransportDoT],
		"doh", weights[core.TransportDoH],
		"do53", weights[core.TransportDo53])
	for _, hook := range getImrOutboundQueryHooks() {
		if err := hook(ctx, qname, qtype, server.Name, ep.addr, eff); err != nil {
			return nil, 0, eff, ep, err
		}
	}
	// A probe of an endpoint in backoff is sent only while its claim holds,
	// checked again as the last thing before the exchange: a hook may take
	// long enough for the claim to run out and another query to claim the
	// probe since, and the two would then be in flight at once
	// (backoffClaim.mayDial). From then on the claim holds until the
	// exchange ends, however long it takes (backoffClaim.holdForExchange).
	if probing && !sel.backoffProbe.holdForExchange(ep, zone, eff, time.Now()) {
		eerr := errEndpointUnavailable{server: server.Name, target: cache.JoinDialAddr(ep.addr, ep.port), transport: eff}
		if imr.Debug {
			imr.lgDns().Debug("tryServer: no attempt", "server", server.Name, "addr", addr, "transport", core.TransportToString[eff], "error", eerr)
		}
		return nil, 0, eff, endpointDial{}, eerr
	}

	// Single Exchange call: ExchangeCtxWithResult handles TC=1 and
	// UDP-transient-error TCP fallback internally for Do53 (DoT/DoH/DoQ have no
	// fallback path) and additionally reports the actual wire transport used and
	// whether a TC=1 truncation drove a UDP->TCP upgrade — used below for the
	// per-server transport-usage / truncation stats. The Exchange timeout bounds
	// wall time per call; the overall query budget (W2) bounds the iterative loop.
	//
	// Through ExchangeCtxWithResult rather than ExchangeWithResult so ctx
	// interrupts the exchange itself (#435): the ctx.Done() check above only
	// stops us BETWEEN servers, which left a hung server costing the full
	// client timeout even after the budget had expired or the daemon had
	// begun shutting down.
	//
	// We measure wall-clock RTT ourselves instead of trusting the rtt returned
	// by Exchange, because Exchange's TCP fallback path returns only the TCP
	// rtt and hides any preceding UDP-timeout cost. The wall-clock value is
	// what we actually care about for prioritization.
	ep.backoffProbe = probing
	exchanged = true
	start := time.Now()
	r, _, xres, err := core.ExchangeCtxWithResult(ctx, c, m, dial, imr.Debug)
	rtt := time.Since(start)
	// A TC=1 truncation upgrade is a size-driven fact about this exchange (not a
	// failure); record it regardless of the subsequent TCP outcome.
	if xres.Truncated {
		ep.server.IncrementTruncated()
	}
	// An abandoned exchange is not evidence about this server (#435). Since a
	// cancel now interrupts a query already on the wire, recording one would
	// let a shutdown — or an expired query budget — book a backoff against
	// every server that happened to be mid-exchange, and the address-family
	// tracker would read the same event as a network-level failure. The
	// deadline is read from the clock too (ctxEnded): an exchange can end at
	// it before the context's timer has fired. A failure the server gave
	// before ctx ended is still booked: the client's own timeout ending the
	// whole exchange, or a UDP leg that failed before the deadline cut short
	// the TCP fallback after it (FailedBeforeCtxEnded).
	if err != nil && ctxEnded(ctx, time.Now()) && !xres.FailedBeforeCtxEnded {
		return nil, rtt, eff, ep, err
	}
	// A refused connection is an answer from the host: the path to it works,
	// whatever the server does. Counted as a family failure, a few servers
	// restarting at once (in different zones, on a family with little other
	// traffic) marked the whole family suspect, and every zone whose servers
	// were left with only addresses in it answered SERVFAIL until the suspect
	// window ran out (#703).
	//
	// A probe of an endpoint in backoff that fails is recorded neither here
	// nor against the endpoint: it only confirms what the backoff says, and
	// probing must not lengthen it (orBackoffProbe). Unless it is the suspect
	// family's probe as well (attemptSelection.probe): that one is recorded
	// as the family's probes are.
	if reached := (err == nil && r != nil) || isConnRefused(err); reached || !probing || sel.probe {
		imr.FamilyTracker.RecordResult(ep.addr, reached)
	}
	if err != nil {
		imr.lgDns().Error("*** tryServer: query returned error",
			"qname", qname,
			"qtype", dns.TypeToString[qtype],
			"addr", addr,
			"dial", dial,
			"transport", core.TransportToString[eff],
			"probe-in-backoff", probing,
			"error", err)
		if !probing {
			ep.server.RecordEndpointAddrFailure(ep.addr, ep.keyPort, eff, err)
		}
		// Stats: key failed on the ACTUAL wire transport (symmetric with used on
		// success). A TC=1-then-TCP failure is thus attributed to Do53TCP, and
		// failed[Do53] stays 0 — preserving "failed[Do53]=0 => size upgrade".
		// (The backoff and RTT stay on eff: they are keyed by the attempted
		// address, port and transport, a separate concern from usage stats.)
		ep.server.IncrementFailedCounter(xres.WireTransport)
		// Penalty RTT: record the full elapsed time so a slow-failing path
		// naturally sorts to the bottom of prioritizeServers even after the
		// backoff lifts.
		ep.server.RecordEndpointAddrRTT(ep.addr, ep.keyPort, eff, rtt)
		return nil, rtt, eff, ep, err
	}
	if r != nil {
		// A reply to some other question, or to none, is a failed attempt at
		// this server: nothing below may read it as an answer to ours.
		if qerr := replyMatchesQuery(r, m); qerr != nil {
			imr.lgDns().Warn("tryServer: discarding a reply that does not answer the query",
				"qname", qname,
				"qtype", dns.TypeToString[qtype],
				"addr", addr,
				"transport", core.TransportToString[eff],
				"error", qerr)
			if !probing {
				ep.server.RecordEndpointAddrFailure(ep.addr, ep.keyPort, eff, qerr)
			}
			ep.server.IncrementFailedCounter(xres.WireTransport)
			return nil, rtt, eff, ep, qerr
		}
		// lame: the answer to a probe is lameness (rcodeIsLame) that the
		// question books, as askServers books it for any other query: not a
		// minimisation step's question, nor a refusal of a DS query
		// (refusalIndicatesLameness).
		lame := probing && !sel.qminStep && rcodeIsLame(r.MsgHdr.Rcode, zone != nil) && refusalIndicatesLameness(qtype, r.MsgHdr.Rcode)
		switch rcode := r.MsgHdr.Rcode; {
		case lame:
			// Lameness that answers a probe: REFUSED or NOTAUTH for a
			// zone, NOTIMP with or without one. It is booked here, before
			// the server backoff is cleared and before the response hooks
			// run, for the reason a zone's SERVFAIL is (below): booked by
			// askServers after the hooks, the endpoint was held back by
			// neither backoff while they ran, and a query in between sent
			// it ordinary traffic. On a zone the lameness is booked even
			// when the zone's backoff holds the endpoint already: it takes
			// the endpoint out of probing. The probe's claim on the zone's
			// backoff is given its hold in the same step
			// (backoffClaim.bookZoneLameness). With no zone the lameness
			// takes the place of the server backoff, in one step.
			if zone != nil {
				sel.backoffProbe.bookZoneLameness(zone, ep, eff, uint8(rcode), imr.Debug)
				ep.server.RecordEndpointAddrSuccess(ep.addr, ep.keyPort, eff)
			} else {
				ep.server.ReplaceEndpointAddrBackoffForRcode(ep.addr, ep.keyPort, eff, uint8(rcode))
			}
			if imr.Debug {
				imr.lgDns().Debug("tryServer: lame answer to a probe in backoff", "rcode", dns.RcodeToString[rcode],
					"server", server.Name, "addr", addr, "zone", zone != nil)
			}
		case !probing || !probeAnswerKeepsBackoff(rcode, zone):
			ep.server.RecordEndpointAddrSuccess(ep.addr, ep.keyPort, eff)
		case zone != nil:
			// A SERVFAIL that answers a probe for a zone. The server
			// answered, so its backoff, which is for not answering, is
			// cleared, but only once the SERVFAIL is booked on the zone,
			// when the zone's backoff did not hold the endpoint: cleared
			// first, a query in between found the endpoint held back by
			// neither backoff and sent it ordinary traffic. The booking
			// claims the zone's next probe of the endpoint with it
			// (Zone.BookEndpointProbeAnswer), so the zone's next query
			// waits as after any probe. Over a zone backoff that holds the
			// endpoint the SERVFAIL is not booked: like a probe that
			// fails, it confirms that backoff and must not lengthen it. A
			// minimisation step books nothing, as it books no refusal: the
			// original question does (askServers).
			//
			// Both are done here, before the claim is given back its hold
			// (exchangeEnded, deferred) and before askServers runs the
			// response hooks. Done after them, the server backoff held,
			// with its probe claimed, while the hooks ran, and a query for
			// another zone the server answers for sent nothing; and an
			// exchange that took longer than backoffProbeHold got its
			// claim back already run out, and a query in between sent a
			// second probe.
			booked := !sel.qminStep && zone.BookEndpointProbeAnswer(ep.addr, ep.keyPort, eff, uint8(rcode), time.Now(), backoffProbeHold, imr.Debug)
			ep.server.RecordEndpointAddrSuccess(ep.addr, ep.keyPort, eff)
			if imr.Debug {
				imr.lgDns().Debug("tryServer: answer to a probe in backoff", "rcode", dns.RcodeToString[rcode],
					"server", server.Name, "addr", addr, "zone", zone.ZoneName, "booked", booked)
			}
		}
		// The rest of a probe's answer is handled here too, before the
		// claim is given back its hold and before askServers runs the
		// response hooks. Handled after them, the claim held while they
		// ran, and a query for the same zone sent nothing, though the
		// server had answered; or, after an exchange longer than
		// backoffProbeHold, the claim was given back already run out, and
		// such a query sent a second probe beside the original question.
		if probing {
			switch r.MsgHdr.Rcode {
			case dns.RcodeRefused, dns.RcodeNotAuth, dns.RcodeServerFailure, dns.RcodeNotImplemented:
				// A minimisation step books none of these, and leaves
				// the probe to the original question, sent next
				// (askServers): its claim is given back, deferred.
				stepAnswered = sel.qminStep
			default:
				// Any other answer clears the zone's backoff, as
				// askServers clears it for any answer to anything else.
				zone.RecordZoneEndpointSuccess(ep.addr, ep.keyPort, eff)
			}
		}
		ep.server.IncrementUsedCounter(xres.WireTransport, class)
		if ep.redirect {
			server.IncrementRedirectedCounter(xres.WireTransport)
		}
		ep.server.RecordEndpointAddrRTT(ep.addr, ep.keyPort, eff, rtt)
	} else if imr.Debug {
		imr.lgDns().Debug("*** tryServer: query returned no response",
			"qname", qname,
			"qtype", dns.TypeToString[qtype],
			"addr", addr,
			"transport", core.TransportToString[eff])
	}
	return r, rtt, eff, ep, nil
}

// rcodeIsLame is cache.RcodeIsLame for a reply's full rcode, the header's
// four bits with the OPT's extended ones above them. An extended rcode is no
// lameness, whatever its low bits, as askServers, which matches whole
// rcodes, treats it: truncated to eight bits, 260 read as NOTIMP.
func rcodeIsLame(rcode int, zoneScoped bool) bool {
	return rcode >= 0 && rcode <= 0xF && cache.RcodeIsLame(uint8(rcode), zoneScoped)
}

// probeAnswerKeepsBackoff reports whether tryServer leaves the server backoff
// of an endpoint in backoff as it is when rcode answers a probe of it
// (orBackoffProbe), rather than clear it as any other answer does. It is not
// asked about lameness that the question books: tryServer books that first,
// on the zone before it clears the server backoff, or with no zone in place
// of the server backoff (AuthServer.ReplaceEndpointAddrBackoffForRcode). A
// lame rcode reaches it only when it is not booked, for a minimisation
// step's question or a refusal of a DS query, and the server backoff is then
// cleared. It is true for an rcode
// askServers books on the ordinary schedule (SERVFAIL, and with no zone
// REFUSED and NOTAUTH too; not lame, cache.RcodeIsLame). With no zone that
// schedule is the server backoff's. askServers does not book such an answer
// for a probe, which must not lengthen the backoff, and cleared here it sent
// the endpoint back to ordinary traffic as though the probe had been
// answered, so that the next such answer booked the first step of the
// schedule again. With a zone the schedule is the zone's, and the server
// backoff, the endpoint's for not answering, is cleared, since the server
// answered, but only once tryServer has booked the SERVFAIL on the zone
// where it must be (Zone.BookEndpointProbeAnswer): cleared first, as any
// other answer clears it, a query in between found the endpoint held back
// by neither and sent it ordinary traffic.
func probeAnswerKeepsBackoff(rcode int, zone *cache.Zone) bool {
	switch rcode {
	case dns.RcodeRefused, dns.RcodeNotAuth, dns.RcodeServerFailure:
		return !cache.RcodeIsLame(uint8(rcode), zone != nil)
	}
	return false
}

// installTransportString installs a received transport string, the
// transport= value of a TSYNC, on server under guard, as an oots signal
// (ootsSignal). A string that does not parse, or names no signal token, is
// not installed. It reports whether the signal was installed.
func (imr *Imr) installTransportString(server *cache.AuthServer, s string, guard signalGuard) bool {
	if server == nil || s == "" {
		return false
	}
	kvMap, err := core.ParseReceivedTransportString(s)
	if err != nil {
		imr.lgDns().Debug("installTransportString: invalid transport string for :", "name", server.Name, "s", s, "q", err)
		return false
	}
	spec, ok := ootsSignal(kvMap)
	return ok && server.InstallSignal(guard, cache.BuildSignal(spec))
}

// ootsSignal decodes received oots weights, token to weight, as the signal
// cache.BuildSignal builds: the weights it names, which selection reads with
// the absence defaults (do53 100, the others 0), and the signal as received
// beside them, so that the stats show what the server said rather than what
// the defaults made of it.
//
// Every oots and TSYNC path decodes through here, so the signal-token filter
// is applied here too, whatever the caller did: a key that is not a signal
// token (core.IsSignalToken) is dropped before it can be mapped by
// core.StringToTransport, whose operator aliases (do53-tcp, DoT, ...) are not
// tokens a server sends. ok is false when no signal token is left: that is no
// signal, not one that gets the absence defaults.
//
// The do53 shorthand is expanded into udp and tcp (core.ExpandDo53Shorthand),
// so the stats show what it means. udp maps to TransportDo53 and tcp to
// TransportDo53TCP. The tcp weight is kept, but TransportDo53TCP is not
// entered among the transports selection draws from
// (core.SelectableTransport): the weight caps optional TCP, and tdns chooses
// none.
func ootsSignal(raw map[string]uint8) (spec cache.SignalSpec, ok bool) {
	named := core.FilterSignalTokens(raw)
	core.ExpandDo53Shorthand(named)
	spec = cache.SignalSpec{Source: "oots", Weights: map[core.Transport]uint8{}}
	for k, v := range named {
		if t, err := core.StringToTransport(k); err == nil {
			spec.Weights[t] = v
		}
	}
	return spec, len(spec.Weights) > 0
}

// alpnSignal decodes a received ALPN list, the tokens in the order the
// server gave them, as the signal cache.BuildSignal builds. A received ALPN
// list is a received signal too, so only signal tokens count
// (core.IsSignalToken, after lower-casing): an `alpn=do53-tcp` or `alpn=h2`
// gives nothing through core.StringToTransport's operator aliases. Each token
// listed weighs 100, and do53 is the shorthand for udp and tcp, as in oots.
// ok is false when no token is left.
func alpnSignal(tokens []string) (spec cache.SignalSpec, ok bool) {
	spec = cache.SignalSpec{Source: "alpn"}
	for _, tok := range tokens {
		k := strings.ToLower(strings.TrimSpace(tok))
		switch {
		case !core.IsSignalToken(k):
		case k == "do53":
			spec.List = append(spec.List, core.TransportDo53, core.TransportDo53TCP)
		default:
			t, _ := core.StringToTransport(k)
			spec.List = append(spec.List, t)
		}
	}
	return spec, len(spec.List) > 0
}

func transportOwnerForNS(nsname string) string {
	base := strings.TrimSpace(nsname)
	if base == "" {
		return ""
	}
	base = strings.TrimSuffix(base, ".")
	return dns.Fqdn("_dns." + base)
}

// parseTransportForServerFromAdditional looks for a transport signal for the specific server in the Additional section.
// -03: ignore Additional OOTS unless we set the OOTS option on the query (coupled to use-transport-signals).
func (imr *Imr) parseTransportForServerFromAdditional(ctx context.Context, server *cache.AuthServer, r *dns.Msg) {
	if imr.Options[OptUseTransportSignals] == "false" {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if server == nil || r == nil {
		imr.lgDns().Debug("*** parseTransportForServerFromAdditional: server or r is nil")
		return
	}
	imr.lgDns().Debug("parseTransportForServerFromAdditional: inspecting server", "server", server.Name, "addrs", server.GetAddrs())
	if len(r.Question) > 0 {
		imr.lgDns().Debug("pTFSA: looking for transport signal in response", "qname", r.Question[0].Name, "qtype", dns.TypeToString[r.Question[0].Qtype], "additionalRRs", len(r.Extra))
	}
	if len(r.Extra) == 0 {
		imr.lgDns().Debug("*** parseTransportForServerFromAdditional: no Additional section in response")
		return
	}
	// Canonicalize target owner to FQDN and lower-case for case-insensitive compare
	base := strings.TrimSuffix(server.Name, ".")
	targetOwner := dns.Fqdn("_dns." + base)
	// SVCBs are combined and applied after the section, so a second oots
	// record adds to the first instead of replacing it. A TSYNC in the same
	// section is applied where it stands and then replaced if any oots SVCB
	// is present: one message carries one signal, and oots is that signal.
	set := &svcbSignalSet{}
	for _, rr := range r.Extra {
		owner := dns.Fqdn(rr.Header().Name)
		if !core.EqualNames(owner, targetOwner) {
			imr.lgDns().Debug("parseTransportForServerFromAdditional: owner != target", "owner", owner, "target", targetOwner)
			continue
		}
		imr.lgDns().Debug("parseTransportForServerFromAdditional: owner matches target", "owner", owner, "target", targetOwner)
		switch x := rr.(type) {
		case *dns.SVCB:
			imr.lgDns().Debug("**** parseTransportForServerFromAdditional: x", "x", x)
			set.add(x)
		case *dns.PrivateRR:
			imr.lgDns().Debug("parseTransportForServerFromAdditional: TSYNC RR", "rr", x)
			if ts, ok := x.Data.(*core.TSYNC); ok && ts != nil {
				imr.lgDns().Debug("parseTransportForServerFromAdditional: TSYNC data", "tsync", ts)
				imr.lgDns().Debug("parseTransportForServerFromAdditional: TSYNC transports", "transports", ts.Transports)
				if ts.Transports != "" {
					val := strings.TrimPrefix(ts.Transports, "transport=")
					imr.lgDns().Debug("parseTransportForServerFromAdditional: parsing TSYNC transport value", "value", val)
					if imr.installTransportString(server, val, notConfigured) {
						server.PromoteConnMode(cache.ConnModeOpportunistic)
					}
					if owner := transportOwnerForNS(server.Name); owner != "" {
						imr.maybeQueryTransportSignal(ctx, owner, transportQueryReasonObservation)
					}
					imr.maybeQueryTLSA(ctx, server.Name)
				}
			}
		}
	}
	imr.decideAdditionalPath(set, r.Extra, cache.SignalViaResponse)
	imr.applySVCBSignalSet(ctx, server, set)
}

// rrsetInstall is what installTransportRRset found the signal RRset to lead
// to.
type rrsetInstall struct {
	// signal reports that the RRset gives a signal: its own records, or the
	// RRset its alias path ends at. Each server took it, or kept what it held
	// where the guard said so.
	signal bool
	// hop is the alias hop the RRset's path stopped at, when its lookup is
	// in flight: once it ends, the alias may lead to a signal.
	hop string
}

// installTransportRRset installs the transport signal rrset, an answer for
// qname (_dns.<nameserver>), on that nameserver's servers in the cache's zone
// server maps and on those of also: a server a query holds that is in none of
// them yet (applyCachedTransportSignal). It installs under guard
// (installSVCBSignal): a fresh answer under notConfigured, which replaces
// whatever each server holds except a stub's configured transports. walk is
// how an AliasMode record in rrset is followed (followLookupAlias). With
// transport signals turned off it installs nothing: the RRset is an answer
// like any other, cached and returned, but no signal.
func (imr *Imr) installTransportRRset(walk aliasWalk, qname string, rrset *core.RRset, vstate cache.ValidationState, guard signalGuard, also ...*cache.AuthServer) rrsetInstall {
	if imr.Cache == nil || rrset == nil || len(rrset.RRs) == 0 || imr.Options[OptUseTransportSignals] == "false" {
		return rrsetInstall{}
	}
	owner := dns.Fqdn(qname)
	if !strings.HasPrefix(core.CanonicalizeName(owner), OOBTransportPrefix) {
		return rrsetInstall{}
	}
	// Sliced, not TrimPrefix'd: see parseOwnerName.
	base := owner[len(OOBTransportPrefix):]
	if base == "" {
		return rrsetInstall{}
	}
	targetMode := cache.ConnModeOpportunistic
	if vstate == cache.ValidationStateSecure {
		targetMode = cache.ConnModeValidated
	}
	var found rrsetInstall
	set := &svcbSignalSet{}
	switch rrset.RRtype {
	case dns.TypeSVCB:
		for _, rr := range rrset.RRs {
			if svcb, ok := rr.(*dns.SVCB); ok {
				set.add(svcb)
			}
		}
		set.decideLookupPath(vstate)
		imr.followLookupAlias(set, walk)
		found.signal = !set.alias || (set.final != nil && !set.final.alias)
		found.hop = set.hop
	case core.TypeTSYNC:
		found.signal = true
	default:
		return rrsetInstall{}
	}
	// The shared instance of a nameserver is listed under every zone it
	// serves: it takes the signal once, and its ignored redirects count once.
	var servers []*cache.AuthServer
	for _, sm := range imr.Cache.ServerMap.Items() {
		if server, ok := sm[cache.ServerKey(base)]; ok {
			servers = append(servers, server)
		}
	}
	for _, server := range also {
		if server != nil && cache.ServerKey(server.Name) == cache.ServerKey(base) {
			servers = append(servers, server)
		}
	}
	done := map[*cache.AuthServer]bool{}
	for _, server := range servers {
		if done[server] {
			continue
		}
		done[server] = true
		applied := false
		switch rrset.RRtype {
		case dns.TypeSVCB:
			// The TLSA SvcParam follows the same rule as the signal: only
			// from a record the resolver acts on, and from none in an RRset
			// that holds an AliasMode record.
			if owners := tlsaOwnersForServer(base, server); len(owners) > 0 && !set.alias {
				for _, rr := range rrset.RRs {
					if svcb, ok := rr.(*dns.SVCB); ok && svcbUsable(svcb) {
						imr.storeTLSAFromSVCB(base, owners, svcb, vstate)
					}
				}
			}
			applied = imr.installSVCBSignal(server, set, guard).installed
		case core.TypeTSYNC:
			for _, rr := range rrset.RRs {
				if priv, ok := rr.(*dns.PrivateRR); ok {
					if ts, ok := priv.Data.(*core.TSYNC); ok && ts != nil && ts.Transports != "" {
						val := strings.TrimPrefix(ts.Transports, "transport=")
						if imr.installTransportString(server, val, guard) {
							applied = true
						}
					}
				}
			}
		}
		if applied {
			// server is the shared instance, updated in place. Storing sm
			// again changed nothing, and could put back a map another writer
			// had just replaced.
			server.PromoteConnMode(targetMode)
		}
	}
	return found
}

// signalGuard says, under a server's lock, whether a signal may replace the
// one the server holds (cache.AuthServer.InstallSignal).
type signalGuard func(held *cache.ServerSignal) bool

// notConfigured is the rule every received signal is installed under: it
// never replaces a stub's configured transports. A stub's private instance
// of a nameserver is listed in the zone server maps like any other, and a
// signal for that name reaches every instance listed.
func notConfigured(held *cache.ServerSignal) bool {
	return !held.Configured()
}

// stillNeedsSignal is the rule a cached signal is replayed under
// (applyCachedTransportSignal): only onto a server that, when the install
// takes its lock, has signalled nothing, whatever weights it holds (a stub
// configured with no transports holds default ones), or holds a signal whose
// path was not decided, one an Additional section could not validate and
// that waits for the verifying lookup, whose answer is what the cache holds.
// A signal installed after the replay read the cache stays, and so does a
// stub's configured one.
func stillNeedsSignal(held *cache.ServerSignal) bool {
	switch {
	case held.Configured():
		return false
	case held.Received == nil || len(held.Weights) == 0:
		return true
	default:
		return len(held.Received.Path) > 0 &&
			cache.SignalPathState(held.Received.Path) == cache.SignalStateUnknown
	}
}

// storeTLSAFromSVCB stores the TLSA SvcParam of one SVCB, if it has one, for
// each of the server's TLSA owners.
func (imr *Imr) storeTLSAFromSVCB(base string, owners []string, svcb *dns.SVCB, vstate cache.ValidationState) {
	for _, kv := range svcb.Value {
		local, ok := kv.(*dns.SVCBLocal)
		if !ok || uint16(local.Key()) != SvcbTLSAKey {
			continue
		}
		tlsaRR, err := ParseTLSAString(string(local.Data))
		if err != nil {
			imr.lgDns().Error("storeTLSAFromSVCB: failed to parse TLSA from SVCB", "svcb", err)
			continue
		}
		for _, ownerName := range owners {
			tlsa := &dns.TLSA{
				Hdr: dns.RR_Header{
					Name:   ownerName,
					Rrtype: dns.TypeTLSA,
					Class:  dns.ClassINET,
					Ttl:    svcb.Hdr.Ttl,
				},
				Usage:        tlsaRR.Usage,
				Selector:     tlsaRR.Selector,
				MatchingType: tlsaRR.MatchingType,
				Certificate:  tlsaRR.Certificate,
			}
			imr.Cache.StoreTLSAForServer(base, ownerName, &core.RRset{
				Name:   ownerName,
				Class:  dns.ClassINET,
				RRtype: dns.TypeTLSA,
				RRs:    []dns.RR{tlsa},
			}, vstate)
		}
	}
}

func (imr *Imr) handleAnswer(ctx context.Context, qname string, qtype uint16, r *dns.Msg, force bool, transport core.Transport, privacy edns0.PrivacyLevel) (*core.RRset, int, cache.CacheContext, core.Transport, error, bool) {
	if r == nil {
		if imr.Debug {
			imr.Cache.Logger.Printf("*** handleAnswer: nil response for qname=%s, qtype=%s", qname, dns.TypeToString[qtype])
		}
		return nil, dns.RcodeServerFailure, cache.ContextFailure, transport, fmt.Errorf("nil response in handleAnswer"), false
	}

	if imr.Debug {
		imr.Cache.Logger.Printf("*** handleAnswer: qname=%s, qtype=%s, rcode=%s, r: %s", qname, dns.TypeToString[qtype], dns.RcodeToString[r.MsgHdr.Rcode], PrintMsgFull(r, imr.LineWidth))
	}
	// qname is a CNAME: cache the link and follow the chain. Decided before
	// anything is collected, so that the link's RRSIG -- which follows it in
	// the section -- and a DNAME that synthesized it are both still there
	// (answerViaCNAME). The resolver's own DS or DNSKEY question is answered
	// by the CNAME itself: there is none at qname (cnameAsNoData).
	if cn := cnameAt(r, qname); cn != nil {
		switch {
		case followsCNAME(ctx, qtype):
			return imr.answerViaCNAME(ctx, qname, qtype, r, cn, force, transport, privacy)
		case cnameDeniesType(ctx, qtype):
			return imr.cnameAsNoData(ctx, qname, qtype, r, cn, transport)
		}
	}
	// The answer is built only from the records owned by qname, the name asked
	// for: its records of qtype, and its RRSIGs that cover qtype. Records of
	// qtype owned by another name are not part of it, nor are signatures over
	// another RRset. The RRset is validated, cached and served as qname's.
	var rrset core.RRset
	owner := dns.Fqdn(qname)
	for _, rr := range r.Answer {
		t := rr.Header().Rrtype
		owned := core.EqualNames(rr.Header().Name, owner)
		switch {
		case t == qtype && owned:
			rrset.RRs = append(rrset.RRs, rr)
		case t == qtype:
			imr.Cache.Logger.Printf("handleAnswer: a %s RR owned by %s is not part of the answer for %s %s",
				dns.TypeToString[t], rr.Header().Name, qname, dns.TypeToString[qtype])
		case t == dns.TypeRRSIG:
			if sig, ok := rr.(*dns.RRSIG); ok && owned && sig.TypeCovered == qtype {
				rrset.RRSIGs = append(rrset.RRSIGs, rr)
			}
		default:
			imr.Cache.Logger.Printf("Got a %s RR when looking for %s %s", dns.TypeToString[t], qname, dns.TypeToString[qtype])
		}
	}
	if len(rrset.RRs) > 0 {
		// Fill RRset metadata
		rrset.Name = qname
		rrset.Class = dns.ClassINET
		rrset.RRtype = qtype
		// Validate the RRset (if possible) using DnskeyCache
		// Always call ValidateRRset - it will check zone state even when there are no RRSIGs
		var vstate cache.ValidationState
		if imr.Debug {
			imr.Cache.Logger.Printf("*** handleAnswer: validating RRset for %s %s:\n%s", qname, dns.TypeToString[qtype], rrset.String(imr.LineWidth))
		}
		// With the authority section: an answer synthesized from a wildcard
		// is validated with the proof that came with it, which is kept.
		verdict, err := imr.Cache.ValidateAnswer(ctx, &rrset, AuthorityRRsets(r.Ns))
		vstate = verdict.State
		if err != nil {
			imr.lgDns().Error("handleAnswer: failed to validate RRset", "rrset", err)
			return nil, r.MsgHdr.Rcode, cache.ContextFailure, transport, err, false
		}
		if imr.Debug {
			imr.Cache.Logger.Printf("*** handleAnswer: validated RRset for %s %s:\n%s", qname, dns.TypeToString[qtype], rrset.String(imr.LineWidth))
		}
		cr := &cache.CachedRRset{
			Name:            qname,
			RRtype:          qtype,
			Rcode:           uint8(r.MsgHdr.Rcode),
			RRset:           &rrset,
			Context:         cache.ContextAnswer,
			State:           vstate,
			EDECode:         verdict.EDECode,
			EDEText:         verdict.EDEText,
			SignerKeysBogus: verdict.SignerKeysBogus,
			WildcardProof:   verdict.Proof,
			Expiration:      cache.Now().Add(cache.GetMinTTL(rrset.RRs)),
			Transport:       transport,
		}
		imr.Cache.Set(qname, qtype, cr)
		if qtype == dns.TypeSVCB || qtype == core.TypeTSYNC {
			imr.installTransportRRset(aliasWalkFor(ctx), qname, &rrset, vstate, notConfigured)
		} else if qtype == dns.TypeTLSA {
			base := baseFromTLSAOwner(qname)
			if base != "" {
				imr.Cache.StoreTLSAForServer(base, qname, &rrset, vstate)
			}
		}
		// Note: DNSKEYs are added to DnskeyCache by ValidateDNSKEYs() upon successful validation,
		// so we don't need to add them here. This ensures keys are available immediately for
		// validating subsequent RRsets (e.g., A records signed by ZSKs).
		return &rrset, r.MsgHdr.Rcode, cache.ContextAnswer, transport, nil, true
	}
	return nil, r.MsgHdr.Rcode, cache.ContextFailure, transport, nil, false
}

// extractReferral builds an RRset of NS records (and any RRSIGs that cover NS) from a DNS message
// and returns that RRset, the zone name for the NS records, and a map of NS hostnames found.
// When qtype is NS the function inspects the Answer section; otherwise it inspects the Authority section.
// The returned RRset contains the collected NS RRs and any RRSIGs whose TypeCovered is NS.
// extractReferral extracts the NS RRset and any RRSIGs that cover NS from a DNS message for the given query.
// It returns a pointer to a core.RRset containing the collected NS records and their RRSIGs, the owner name of the NS RRset (empty if none found), and a map whose keys are the NS hostnames.
func extractReferral(r *dns.Msg, qname string, qtype uint16) (*core.RRset, string, map[string]bool) {
	nsMap := map[string]bool{}
	zonename := ""
	// A referral always carries its NS RRset in the AUTHORITY section, regardless
	// of the query type — including a QTYPE=NS query whose parent delegation puts
	// the child NS in Authority with an empty Answer. (The apex-NS *answer* case,
	// NS in the ANSWER section with aa=1, is handled earlier by handleAnswer;
	// extractReferral is only ever reached to extract a referral/delegation.)
	// Previously this read r.Answer for QTYPE=NS, so a QTYPE=NS query would find
	// no NS in the parent's referral and loop until "max iterations reached".
	nsrrs := r.Ns
	var rrset core.RRset
	for _, rr := range nsrrs {
		switch rr.Header().Rrtype {
		case dns.TypeNS:
			if ns, ok := rr.(*dns.NS); ok {
				rrset.RRs = append(rrset.RRs, rr)
				nsMap[ns.Ns] = true
				zonename = rr.Header().Name
			}
		case dns.TypeRRSIG:
			if sig, ok := rr.(*dns.RRSIG); ok && sig.TypeCovered == dns.TypeNS {
				rrset.RRSIGs = append(rrset.RRSIGs, rr)
			}
		}
	}
	return &rrset, zonename, nsMap
}

// collectDSFromAuthority picks the DS RRset for zonename, and its signatures,
// out of a referral's authority section.
//
// The owner names come from another server's response, so their spelling is
// that server's choice -- and under 0x20 query-name randomisation it is
// whatever we happened to send. Compared byte-wise, the DS records were
// dropped and the child looked unsigned; worse, the two comparisons could
// disagree, keeping the DS RRset while discarding the RRSIGs that prove it.
//
// Pulled out of handleReferral so it can be tested without a network.
func collectDSFromAuthority(authority []dns.RR, zonename string) (dsRRs, dsSigs []dns.RR) {
	for _, rr := range authority {
		switch rr.Header().Rrtype {
		case dns.TypeDS:
			if core.EqualNames(rr.Header().Name, zonename) {
				dsRRs = append(dsRRs, rr)
			}
		case dns.TypeRRSIG:
			sig, ok := rr.(*dns.RRSIG)
			if ok && sig.TypeCovered == dns.TypeDS && core.EqualNames(rr.Header().Name, zonename) {
				dsSigs = append(dsSigs, rr)
			}
		}
	}
	return dsRRs, dsSigs
}

// zoneHasVerdict reports whether a ZoneMap entry holds a validation verdict. An
// entry made before its zone was judged holds none, an Indeterminate state
// reads as none once it has stood for cache.ZoneStateRecheck, and a Bogus one
// once its hold has run out: cache.BogusTTL at most, and no longer than the
// Bogus DS entry it was held for when that was read from the cache.
func zoneHasVerdict(z *cache.Zone) bool {
	switch z.GetState() {
	case cache.ValidationStateSecure, cache.ValidationStateInsecure,
		cache.ValidationStateIndeterminate, cache.ValidationStateBogus:
		return true
	}
	return false
}

// handleReferral follows r, a referral for qname from servers of serversZone
// ("" when that is not known), and caches what it carries: the delegated zone's
// NS RRset, its DS, and the glue and transport signals that may be used
// (ParseAdditionalForNSAddrs).
func (imr *Imr) handleReferral(ctx context.Context, qname string, qtype uint16, r *dns.Msg, force bool, visitedZones map[string]bool, serversZone string, transport core.Transport, privacy edns0.PrivacyLevel, adopt *referralAdopt) (*core.RRset, int, cache.CacheContext, core.Transport, error) {
	if imr.Debug {
		imr.Cache.Logger.Printf("*** handleReferral: rcode=NOERROR, this is a referral or neg resp")
	}
	nsRRset, zonename, nsMap := extractReferral(r, qname, qtype)

	// Check for referral loop: have we already been referred to this zone for this qname?
	if zonename != "" {
		referralKey := fmt.Sprintf("%s:%s", qname, zonename)
		if visitedZones[referralKey] {
			if imr.Debug {
				imr.Cache.Logger.Printf("handleReferral: detected referral loop - already referred to zone %q for qname %q, aborting", zonename, qname)
			}
			return nil, r.MsgHdr.Rcode, cache.ContextFailure, transport, fmt.Errorf("referral loop detected: already referred to zone %q for qname %q", zonename, qname)
		}
		visitedZones[referralKey] = true
		if imr.Debug {
			imr.Cache.Logger.Printf("handleReferral: tracking referral to zone %q for qname %q", zonename, qname)
		}
	}

	if imr.Debug {
		imr.Cache.Logger.Printf("*** handleReferral: zone name is %q, nsRRset: %+v", zonename, nsRRset)
	}
	if len(nsRRset.RRs) != 0 {
		nsRRset.Name = zonename
		nsRRset.Class = dns.ClassINET
		nsRRset.RRtype = dns.TypeNS
		if imr.Debug {
			imr.lgDns().Debug("handleReferral: calling rrcache.Set", "name", zonename, "type", "NS")
		}
		// Validate NS RRset if signatures are present
		vstate := cache.ValidationStateNone
		var err error
		if len(nsRRset.RRSIGs) > 0 {
			vstate, err = imr.Cache.ValidateRRset(ctx, nsRRset)
			if err != nil {
				imr.lgDns().Error("handleReferral: failed to validate NS RRset", "rrset", err)
				return nil, r.MsgHdr.Rcode, cache.ContextFailure, transport, err
			}
		}
		// If validation state is None (not validated), set to Indeterminate for referral data
		if vstate == cache.ValidationStateNone {
			vstate = cache.ValidationStateIndeterminate
		}
		imr.Cache.Set(zonename, dns.TypeNS, &cache.CachedRRset{
			Name:       zonename,
			RRtype:     dns.TypeNS,
			Rcode:      uint8(r.MsgHdr.Rcode),
			RRset:      nsRRset,
			Context:    cache.ContextReferral,
			State:      vstate,
			Expiration: cache.Now().Add(cache.GetMinTTL(nsRRset.RRs)),
			Transport:  transport,
		})
	}
	// Also collect and cache DS RRset (signed) when present in referral
	dsRRs, dsSigs := collectDSFromAuthority(r.Ns, zonename)
	if len(dsRRs) > 0 {
		dsRRset := &core.RRset{
			Name:   zonename,
			Class:  dns.ClassINET,
			RRtype: dns.TypeDS,
			RRs:    dsRRs,
			RRSIGs: dsSigs,
		}
		verdict := cache.AnswerVerdict{State: cache.ValidationStateNone}
		if len(dsSigs) > 0 {
			var err error
			verdict, err = imr.Cache.ValidateRRsetVerdict(ctx, dsRRset)
			if err != nil {
				imr.lgDns().Error("handleReferral: failed to validate DS RRset", "rrset", err)
				return nil, r.MsgHdr.Rcode, cache.ContextFailure, transport, err
			}
		}
		vstate := verdict.State
		// A signed DS validates Secure or Indeterminate, or Insecure when the
		// parent is insecure: a DS is the parent's data. An unsigned one stays
		// None. A Bogus one is stored with the EDE that says why, which the
		// zone below takes (validateDNSKEYs), as for a DS fetched on its own.
		imr.noteDSEncountered(dsRRs)
		imr.Cache.Set(zonename, dns.TypeDS, &cache.CachedRRset{
			Name:            zonename,
			RRtype:          dns.TypeDS,
			Rcode:           uint8(r.MsgHdr.Rcode),
			RRset:           dsRRset,
			Context:         cache.ContextReferral,
			State:           vstate,
			EDECode:         verdict.EDECode,
			EDEText:         verdict.EDEText,
			SignerKeysBogus: verdict.SignerKeysBogus,
			Expiration:      cache.Now().Add(cache.GetMinTTL(dsRRs)),
			Transport:       transport,
		})
		// A DS that validated makes the child Secure. Any other verdict proves
		// nothing about the child by itself, and ReferralChildState below
		// decides, knowing whether the parent's DS had to validate. This used to
		// enter the child as Indeterminate, so a DS altered on the path, or
		// stripped of its RRSIG, left a signed child whose unsigned answers were
		// served.
		if vstate == cache.ValidationStateSecure {
			imr.Cache.SetZoneState(zonename, vstate)
		}
	}
	// A child the referral has not made Secure is entered as its parent proves
	// it (ReferralChildState), and so is one whose entry holds no verdict: an
	// Indeterminate state reads as none once it has stood for ZoneStateRecheck,
	// and a Bogus one once its hold has run out (zoneHasVerdict).
	// This used to be Insecure whenever the resolver held any trust anchor, so a
	// referral with its DS stripped turned DNSSEC off for the child. A DS that
	// validated Insecure is decided the same way, by the parent's own state:
	// that verdict alone comes as easily from an RRSIG that merely names a zone
	// held Insecure as its signer.
	if nsRRset != nil && zonename != "" && len(nsRRset.RRs) > 0 {
		if z, exists := imr.Cache.ZoneMap.Get(zonename); !exists || !zoneHasVerdict(z) {
			if state, ok := imr.Cache.ReferralChildState(ctx, zonename, r.Ns); ok {
				if exists {
					z.SetState(state)
				} else {
					imr.Cache.ZoneMap.SetIfAbsent(zonename, &cache.Zone{ZoneName: zonename, State: state})
				}
			}
		}
	}
	serverMap, err := imr.ParseAdditionalForNSAddrs(ctx, "authority", nsRRset, zonename, serversZone, nsMap, r)
	if err != nil {
		imr.lgDns().Error("*** handleReferral: Error from CollectNSAddressesFromAdditional",
			"collectnsaddressesfromadditional", err)
		return nil, r.MsgHdr.Rcode, cache.ContextFailure, transport, err
	}

	// For out-of-bailiwick nameservers, we still need their addresses if they
	// are not already present in cache. In-bailiwick NS should primarily use
	// glue (and, when OptRevalidateNS is enabled, will later be
	// revalidated by scheduleReferralNSRevalidation / revalidateInBailiwickGlue).
	// Not for a stub: its servers are the configured ones, whatever the
	// referral names.
	if nsRRset != nil && zonename != "" && len(nsRRset.RRs) > 0 && !imr.Cache.IsStubZone(zonename) {
		inBailiwick := func(host, zone string) bool {
			return dns.IsSubDomain(dns.Fqdn(zone), dns.Fqdn(host))
		}

		var oobRRset core.RRset
		// Initialize oobRRset with proper fields from nsRRset
		oobRRset.Name = zonename
		oobRRset.Class = dns.ClassINET
		oobRRset.RRtype = dns.TypeNS
		oobKnown := map[string]*cache.AuthServer{}
		for _, rr := range nsRRset.RRs {
			ns, ok := rr.(*dns.NS)
			if !ok {
				continue
			}
			// Ensure RR header matches the RRset
			if rr.Header().Rrtype != dns.TypeNS {
				continue
			}
			if inBailiwick(ns.Ns, zonename) {
				// in-bailiwick: prefer glue; any needed revalidation is handled
				// by scheduleReferralNSRevalidation below.
				continue
			}
			// Out-of-bailiwick, outside the delegated zone. The referral's
			// glue for such a name is used only when the name lies within the
			// referring zone (sibling glue, RFC 9471); ParseAdditionalForNSAddrs
			// cached it, and it is found below. For a name outside the
			// referring zone the glue is not used (imr_referral_glue.go), and
			// the addresses come from the cache or a lookup. We have two cases:
			//
			//   1. Addresses already cached (from glue or a prior query) -
			//      seed serverMap so prioritizeServers can try this NS.
			//      Previously this was a `continue` that silently dropped
			//      the known-good address on the floor, leading to "no
			//      Answers found" when the in-bailiwick NS happened to be
			//      down even though we knew of a working alternate.
			//
			//   2. No cached addresses - resolve them in the background
			//      (resolveZoneServersInBackground, further down), which adds
			//      each server to the zone's cached server map once it has an
			//      address. The current foreground query may not see the
			//      result, but the next one will, and
			//      expandServerMapWithMissingNS handles the "we need this
			//      address right now" case as a fallback (walkGluelessZone
			//      when no server has an address).
			//
			// Case 1 servers are stored in the zone's cached map too:
			// ParseAdditionalForNSAddrs stored it before they were added here,
			// and serverMap is this query's copy (#682).
			cachedA := imr.Cache.Get(ns.Ns, dns.TypeA)
			cachedAAAA := imr.Cache.Get(ns.Ns, dns.TypeAAAA)
			haveA := cachedA != nil && cachedA.RRset != nil && len(cachedA.RRset.RRs) > 0
			haveAAAA := cachedAAAA != nil && cachedAAAA.RRset != nil && len(cachedAAAA.RRset.RRs) > 0
			if haveA || haveAAAA {
				srv, present := serverMap[cache.ServerKey(ns.Ns)]
				if !present {
					srv = imr.Cache.GetOrCreateAuthServer(ns.Ns)
					srv.SetSrc("referral-oob-cached")
					serverMap[cache.ServerKey(ns.Ns)] = srv
				}
				// AuthServer.Addrs stores BARE IPs (no port). Exchange adds
				// the port via JoinHostPort when dialing.
				if haveA {
					for _, addrRR := range cachedA.RRset.RRs {
						if a, ok := addrRR.(*dns.A); ok {
							srv.AddAddr(a.A.String())
						}
					}
				}
				if haveAAAA {
					for _, addrRR := range cachedAAAA.RRset.RRs {
						if a, ok := addrRR.(*dns.AAAA); ok {
							srv.AddAddr(a.AAAA.String())
						}
					}
				}
				oobKnown[cache.ServerKey(ns.Ns)] = srv
				continue
			}
			oobRRset.RRs = append(oobRRset.RRs, rr)
		}
		imr.storeZoneServers(zonename, oobKnown)
		// Depth-aware resolution budget: it matters more to find good
		// addresses near the root because each TLD / SLD NS is reused
		// across millions of downstream queries; a name deep in the
		// long tail benefits only the few queries that touch it. So
		// resolve more aggressively at shallow depths and back off as
		// we descend.
		//
		//   depth(child) ≤ nsLookupShallowDepth → nsLookupBudgetShallow
		//                 lookups per pass (default 3, applies to TLDs
		//                 like net. and SLDs like axfr.net.)
		//   depth(child) >  nsLookupShallowDepth → nsLookupBudgetDeep
		//                 lookups per pass (default 1, applies from
		//                 the third label down)
		//
		// "Per pass" = once per referral that delegates into this zone.
		// Frequently-visited zones converge to full coverage quickly;
		// rarely-visited deep zones converge slowly. Backwaters that
		// never get visited stay sparsely resolved — that's correct,
		// the cost wouldn't be amortized over anything.
		if len(oobRRset.RRs) > 0 {
			budget := nsLookupBudgetDeep
			if zoneDepth(zonename) <= nsLookupShallowDepth {
				budget = nsLookupBudgetShallow
			}
			if len(oobRRset.RRs) > budget {
				// Pick `budget` of them at random. Random spreads the
				// resolution load across an IMR population that all
				// hit the same parent.
				mrand.Shuffle(len(oobRRset.RRs), func(i, j int) {
					oobRRset.RRs[i], oobRRset.RRs[j] = oobRRset.RRs[j], oobRRset.RRs[i]
				})
				oobRRset.RRs = oobRRset.RRs[:budget]
			}
			picked := make([]string, 0, len(oobRRset.RRs))
			for _, rr := range oobRRset.RRs {
				if ns, ok := rr.(*dns.NS); ok {
					picked = append(picked, ns.Ns)
				}
			}
			if imr.Debug {
				imr.lgDns().Debug("handleReferral: OOB resolution budget",
					"zone", zonename, "depth", zoneDepth(zonename),
					"budget", budget, "picked", picked)
			}
			imr.resolveZoneServersInBackground(ctx, zonename, picked)
		}
	}

	imr.scheduleReferralNSRevalidation(zonename, serverMap)
	// A probe caches the delegation and keeps walking from the referred zone.
	// Following the name that was sent would reveal labels the plan had not
	// yet meant to send. With no server addresses yet it gets no servers, and
	// stops (adoptReferral).
	if adopt != nil {
		adopt.zone = zonename
		adopt.servers = serverMap
		return nil, dns.RcodeSuccess, cache.ContextReferral, transport, nil
	}
	// The referral is followed even when no server has an address yet (a
	// glueless delegation): the walk below finds the zone's empty map, looks
	// the servers up and walks the zone with the first that has an address
	// (walkGluelessZone).
	return imr.IterativeDNSQueryWithLoopDetection(ctx, qname, qtype, serverMap, zonename, force, visitedZones, privacy)
}

const maxNSRevalidateServers = 3

// Depth-aware OOB NS lookup budget. See handleReferral for the rationale.
const (
	nsLookupShallowDepth  = 2 // TLD (depth 1) and SLD (depth 2)
	nsLookupBudgetShallow = 3
	nsLookupBudgetDeep    = 1
)

// zoneDepth returns the label depth of a zone name: 0 for root ".",
// 1 for a TLD ("net."), 2 for an SLD ("axfr.net."), etc.
func zoneDepth(zone string) int {
	if zone == "" || zone == "." {
		return 0
	}
	return len(dns.SplitDomainName(zone))
}

func (imr *Imr) scheduleReferralNSRevalidation(zonename string, serverMap map[string]*cache.AuthServer) {
	if imr.Cache == nil || zonename == "" || len(serverMap) == 0 {
		return
	}
	if imr.Options[OptRevalidateNS] != "true" {
		return
	}
	if !imr.Cache.MarkNSRevalidation(zonename) {
		return
	}
	snapshot := cloneServerMap(serverMap)
	if len(snapshot) == 0 {
		imr.Cache.ClearNSRevalidation(zonename)
		return
	}
	go func() {
		defer imr.Cache.ClearNSRevalidation(zonename)
		// Detached (detachedContext): the foreground IterativeDNSQuery returns
		// long before this background chain walk completes, and its deferred
		// cancel would otherwise kill every in-flight DNSKEY fetch this
		// goroutine makes.
		asyncCtx, cancel := detachedContext(60 * time.Second)
		defer cancel()
		imr.revalidateReferralNS(asyncCtx, zonename, snapshot)
	}()
}

func cloneServerMap(src map[string]*cache.AuthServer) map[string]*cache.AuthServer {
	if len(src) == 0 {
		return nil
	}
	dst := make(map[string]*cache.AuthServer, len(src))
	for k, v := range src {
		dst[k] = v
	}
	return dst
}

// revalidateReferralNS asks the zone's own servers for its NS RRset (the
// static authDNSQuery: Do53, RD=0, TC to TCP, the reply's question checked, an
// authoritative NOERROR required), validates the answer, signed or not, and
// caches it as an answer with its verdict, then revalidates the in-bailiwick
// glue. Nothing is cached before the verdict. A reply that is not an answer
// (a lame server's NODATA or referral, an NS RRset without AA, an error
// rcode) moves on to the next server, and when none answers the cache is left
// as it was. An answer cached meanwhile is not overwritten.
func (imr *Imr) revalidateReferralNS(ctx context.Context, zonename string, serverMap map[string]*cache.AuthServer) {
	if imr.Cache == nil || imr.Options[OptRevalidateNS] != "true" || zonename == "" || len(serverMap) == 0 {
		return
	}
	imr.Cache.Logger.Printf("*** revalidateReferralNS: revalidating NS for zone %s", zonename)
	if existing := imr.Cache.Get(zonename, dns.TypeNS); existing != nil && existing.Context == cache.ContextAnswer {
		return
	}
	addrs := collectServerAddressesForRevalidation(serverMap, imr.allowHostLocalServers())
	if len(addrs) == 0 {
		return
	}
	if len(addrs) > maxNSRevalidateServers {
		addrs = addrs[:maxNSRevalidateServers]
	}

	// The addresses are asked one at a time. authDNSQuery ends at the first
	// NOERROR reply without an answer, so handed them all, one lame server's
	// NODATA or referral ended the revalidation with the others never asked.
	// A zone's apex always has an NS RRset: from a server of the zone, a reply
	// without one means that server is lame or broken, and the next is asked.
	// So is a reply without AA, or with an error rcode, whatever it holds:
	// that server is not answering for the zone.
	var rrset *core.RRset
	var rcode int
	var err error
	for _, addr := range addrs {
		select {
		case <-ctx.Done():
			return
		default:
		}
		rrset, rcode, err = authDNSQuery(zonename, imr.Cache.Logger, []string{addr}, dns.TypeNS, imr.Cache.Verbose, true)
		if err == nil && rrset != nil && len(rrset.RRs) > 0 {
			break
		}
		if imr.Cache.Debug && err != nil {
			imr.lgDns().Error("NS revalidation failed", "zonename", zonename, "server", addr, "failed", err)
		}
	}
	if err != nil || rrset == nil || len(rrset.RRs) == 0 {
		return
	}
	rrset.Name = zonename
	rrset.Class = dns.ClassINET
	rrset.RRtype = dns.TypeNS
	// Signed or not, the RRset is validated, as a fresh answer and the glue
	// below are: an unsigned one is judged by its zone (unsignedRRsetState).
	// Only a signed one used to be, and an unsigned NS RRset was cached with
	// state None, which the cache path serves as NOERROR without asking
	// again. AA is one header bit, as easily set by whoever forges the reply
	// as cleared by a broken server. An unsigned NS RRset from a zone held
	// Secure, AA set or not, had its signatures stripped on the way, and is
	// Bogus unless the parent side proves the delegation insecure.
	//
	// A Bogus verdict is stored with the EDE that says why (RRSIGs Missing
	// for those stripped signatures), as a fresh answer's is. Stored
	// without it, the SERVFAIL for the NS RRset carried DNSSEC Bogus, and
	// so did a validation of the same RRset later, which reuses the
	// verdict cached (reusableVerdict).
	var verdict cache.AnswerVerdict
	verdict, err = imr.Cache.ValidateRRsetVerdict(ctx, rrset)
	if err != nil {
		imr.Cache.Logger.Printf("*** revalidateReferralNS: Error from ValidateRRsetVerdict: %v", err)
	}

	// An answer cached while the NS RRset was fetched and validated (a
	// foreground query's, with its own verdict) stays. The Get at the top was
	// made before the fetch; SetUnless decides again under the write's lock.
	// keep sees expired entries too, which Get does not hand out, so an
	// expired answer is replaced.
	if err == nil {
		imr.Cache.SetUnless(zonename, dns.TypeNS, &cache.CachedRRset{
			Name:            zonename,
			RRtype:          dns.TypeNS,
			Rcode:           uint8(rcode),
			RRset:           rrset,
			Context:         cache.ContextAnswer,
			State:           verdict.State,
			EDECode:         verdict.EDECode,
			EDEText:         verdict.EDEText,
			SignerKeysBogus: verdict.SignerKeysBogus,
			Expiration:      cache.Now().Add(cache.GetMinTTL(rrset.RRs)),
			Transport:       core.TransportDo53, // revalidateReferralNS - default to Do53
		}, func(stored cache.CachedRRset) bool {
			return stored.Context == cache.ContextAnswer && stored.Expiration.After(cache.Now())
		})
	}

	imr.revalidateInBailiwickGlue(ctx, zonename, serverMap, true)
}

// collectServerAddressesForRevalidation returns the host:port of each address
// in serverMap that mayQueryAddr allows.
func collectServerAddressesForRevalidation(serverMap map[string]*cache.AuthServer, allowHostLocal bool) []string {
	if len(serverMap) == 0 {
		return nil
	}
	seen := make(map[string]struct{})
	var out []string
	for _, server := range serverMap {
		for _, raw := range server.GetAddrs() {
			if raw == "" {
				continue
			}
			host, hostPort := raw, raw
			if h, _, err := net.SplitHostPort(raw); err == nil {
				host = h
			} else {
				hostPort = net.JoinHostPort(raw, "53")
			}
			if !mayQueryAddr(server, host, allowHostLocal) {
				continue
			}
			if _, ok := seen[hostPort]; ok {
				continue
			}
			out = append(out, hostPort)
			seen[hostPort] = struct{}{}
		}
	}
	return out
}

func collectInBailiwickNS(serverMap map[string]*cache.AuthServer, zonename string) []string {
	if len(serverMap) == 0 || zonename == "" {
		return nil
	}
	zone := dns.Fqdn(zonename)
	var hosts []string
	for name := range serverMap {
		fq := dns.Fqdn(name)
		if dns.IsSubDomain(zone, fq) {
			// Canonical, matching cache.ServerKey, which is what every
			// subscript of the per-zone server map goes through.
			hosts = append(hosts, core.CanonicalizeName(fq))
		}
	}
	return hosts
}

func (imr *Imr) revalidateInBailiwickGlue(ctx context.Context, zonename string, serverMap map[string]*cache.AuthServer, force bool) {
	if imr.Cache == nil || imr.Options[OptRevalidateNS] != "true" {
		return
	}
	hosts := collectInBailiwickNS(serverMap, zonename)
	if len(hosts) == 0 {
		return
	}
	for _, host := range hosts {
		server := serverMap[cache.ServerKey(host)]
		for _, atype := range imr.Cache.AddressTypes() {
			imr.revalidateGlueRR(ctx, zonename, host, atype, server, force)
		}
	}
}

func (imr *Imr) revalidateGlueRR(ctx context.Context, zonename, host string, rrtype uint16, server *cache.AuthServer, force bool) {
	select {
	case <-ctx.Done():
		return
	default:
	}
	if server == nil || len(server.GetAddrs()) == 0 {
		return
	}
	hostServerMap := map[string]*cache.AuthServer{
		server.Name: server,
	}
	rrset, _, _, _, err := imr.IterativeDNSQueryInZone(withOwnTraffic(ctx), host, rrtype, hostServerMap, zonename, force, edns0.PrivacyNone) // privacy is a client signal; glue revalidation is our own traffic
	// A host that is a CNAME is answered with the data at the end of its
	// chain, owned by another name: that is not host's address.
	if err != nil || rrset == nil || len(rrset.RRs) == 0 || !core.EqualNames(rrset.Name, host) {
		return
	}

	// The entry replaced is the one the lookup just made or read; an answer
	// synthesized from a wildcard keeps the proof that came with it. Read
	// before validation: its Get drops an entry stored already expired (a
	// proof with TTL 0), and the proof with it.
	var proof []*core.RRset
	if c := imr.Cache.Peek(host, rrtype); c != nil && c.RRset == rrset {
		proof = c.WildcardProof
	}
	// Validated even when there are no RRSIGs: the zone state decides then.
	// A Bogus verdict is stored with the EDE that says why, as handleAnswer
	// stores it. Without it, an address whose RRSIGs were stripped was
	// served from the cache with DNSSEC Bogus, not RRSIGs Missing.
	var verdict cache.AnswerVerdict
	verdict, err = imr.Cache.ValidateRRsetVerdict(ctx, rrset)
	if err != nil {
		imr.Cache.Logger.Printf("*** revalidateGlueRR: Error from ValidateRRsetVerdict: %v", err)
	}
	imr.Cache.Set(host, rrtype, &cache.CachedRRset{
		Name:            host,
		RRtype:          rrtype,
		Rcode:           uint8(dns.RcodeSuccess),
		RRset:           rrset,
		Context:         cache.ContextAnswer,
		State:           verdict.State,
		EDECode:         verdict.EDECode,
		EDEText:         verdict.EDEText,
		SignerKeysBogus: verdict.SignerKeysBogus,
		WildcardProof:   proof,
		Expiration:      cache.Now().Add(cache.GetMinTTL(rrset.RRs)), // XXX: This will be overridden by imr.Cache.Set(). TODO: Fix this.
		Transport:       core.TransportDo53,                          // revalidateGlueRR - default to Do53
	})
}

// responseKind describes the high-level semantics of a DNS response
// as seen by the iterative resolver.
type responseKind int

const (
	responseKindUnknown responseKind = iota
	responseKindAnswer
	responseKindReferral
	responseKindNegativeNoData
	responseKindNegativeNXDOMAIN
	responseKindError
)

func responseKindToString(k responseKind) string {
	switch k {
	case responseKindAnswer:
		return "answer"
	case responseKindReferral:
		return "referral"
	case responseKindNegativeNoData:
		return "negative-noerror-nodata"
	case responseKindNegativeNXDOMAIN:
		return "negative-nxdomain"
	case responseKindError:
		return "error"
	case responseKindUnknown:
		fallthrough
	default:
		return "unknown"
	}
}

// classifyResponse inspects a DNS message and classifies it into one of a small
// set of semantic categories. This is used to decide whether to treat
// an empty-answer response with Authority data as a negative response
// (NXDOMAIN / NOERROR-NODATA) or as a referral.
//
// The rules are intentionally conservative:
//   - Any non-empty Answer -> responseKindAnswer
//   - NXDOMAIN + SOA in authority that can speak for qname -> NegativeNXDOMAIN
//   - NOERROR + SOA in authority that can speak for qname -> NegativeNoData
//   - Otherwise, if there is at least one NS in authority -> Referral
//   - All other shapes are classified as Unknown/Error and left to callers.
func classifyResponse(qname string, qtype uint16, r *dns.Msg) responseKind {
	if r == nil {
		return responseKindError
	}
	// Any non-empty Answer is considered an "answer" here, even if it also
	// contains referral-ish NS in Authority; the caller is responsible for
	// deciding whether to also treat embedded NS as a referral.
	if len(r.Answer) > 0 {
		return responseKindAnswer
	}

	rcode := r.MsgHdr.Rcode

	// No Authority section: not a referral. An authoritative NXDOMAIN or
	// NODATA with nothing in authority is still a denial (RFC 2308 section 2.1
	// type 3, and the NODATA form of it); handleNegative serves it uncached
	// (#830). Without AA it says nothing.
	if len(r.Ns) == 0 {
		switch {
		case r.Authoritative && rcode == dns.RcodeNameError:
			return responseKindNegativeNXDOMAIN
		case r.Authoritative && rcode == dns.RcodeSuccess:
			return responseKindNegativeNoData
		case rcode == dns.RcodeSuccess:
			return responseKindUnknown
		}
		return responseKindError
	}

	hasSOA := false
	hasNS := false
	var soaOwner string

	for _, rr := range r.Ns {
		if rr == nil {
			continue
		}
		switch rr.Header().Rrtype {
		case dns.TypeSOA:
			hasSOA = true
			if soaOwner == "" {
				soaOwner = rr.Header().Name
			}
		case dns.TypeNS:
			hasNS = true
		}
	}

	// Helper: does this SOA plausibly speak for qname?
	soaSpeaksForQname := func() bool {
		if !hasSOA || soaOwner == "" {
			return false
		}
		return dns.IsSubDomain(dns.Fqdn(soaOwner), dns.Fqdn(qname))
	}

	switch rcode {
	case dns.RcodeNameError:
		// For NXDOMAIN, we require a SOA to be present, but we're more lenient
		// about whether it "speaks for" qname. If there's a SOA present, we
		// accept it as a valid NXDOMAIN response even if the SOA owner doesn't
		// exactly match qname (some servers may return SOA for parent zone).
		if soaSpeaksForQname() {
			return responseKindNegativeNXDOMAIN
		}
		// An authoritative NXDOMAIN without an SOA is still a denial: RFC 2308
		// section 2.1 lists it with an empty authority section (type 3) and
		// with NS records only (type 4). handleNegative serves it without
		// caching it (#830). Without AA it says nothing, and the caller tries
		// the next server.
		if r.Authoritative {
			return responseKindNegativeNXDOMAIN
		}
		return responseKindError

	case dns.RcodeSuccess:
		// Prefer interpreting SOA as a negative response when it can
		// plausibly speak for qname, per RFC 2308 (NOERROR/NODATA).
		if soaSpeaksForQname() {
			return responseKindNegativeNoData
		}
		// Otherwise, if there are NS records, this looks like a referral.
		if hasNS {
			return responseKindReferral
		}
		// Anything else is ambiguous / unexpected.
		return responseKindUnknown

	default:
		return responseKindError
	}
}

// AuthorityRRsets groups the records of an authority section into RRsets, in
// the order each owner and type first appears, each with the RRSIGs that cover
// it. A negative answer's proof is read this way: the SOA, the NSEC or NSEC3
// records, and their signatures, as cache.ValidateNegativeResponse takes them.
func AuthorityRRsets(rrs []dns.RR) []*core.RRset {
	sets := make(map[string]*core.RRset)
	var out []*core.RRset
	setFor := func(name string, rrtype uint16) *core.RRset {
		key := fmt.Sprintf("%s::%d", name, rrtype)
		if rs, ok := sets[key]; ok {
			return rs
		}
		rs := &core.RRset{Name: name, Class: dns.ClassINET, RRtype: rrtype}
		sets[key] = rs
		out = append(out, rs)
		return rs
	}
	for _, rr := range rrs {
		if rr == nil {
			continue
		}
		if sig, ok := rr.(*dns.RRSIG); ok {
			set := setFor(sig.Header().Name, sig.TypeCovered)
			set.RRSIGs = append(set.RRSIGs, dns.Copy(sig))
			continue
		}
		set := setFor(rr.Header().Name, rr.Header().Rrtype)
		set.RRs = append(set.RRs, dns.Copy(rr))
	}
	return out
}

// handleNegative caches a negative answer and reports how it was read.
//
// zone is the zone the answering servers serve, when the caller knows it. It is
// what judges an authoritative denial that carries no SOA (negativeWithoutSOA);
// without it such a denial is not used. And a denial whose SOA names a zone
// above it is not used either (soaAboveServersZone).
//
// ctx is the query's. The validation runs on its values, not its deadline
// (context.WithoutCancel): a DNSKEY or DS it fetches counts against the
// query's minimisation cap (resolveMinimised), and the loop guards it carries
// still apply. It ran on context.Background(), and with minimisation on a
// child-signed denial from the parent's servers could then re-query without
// bound. A denial is still validated and cached when the client has gone.
func (imr *Imr) handleNegative(ctx context.Context, qname string, qtype uint16, r *dns.Msg, transport core.Transport, zone string) (cache.CacheContext, int, bool) {
	if r == nil {
		return cache.ContextFailure, dns.RcodeServerFailure, false
	}
	if len(r.Ns) == 0 && !r.Authoritative {
		return cache.ContextFailure, r.MsgHdr.Rcode, false
	}

	var negContext cache.CacheContext
	switch r.MsgHdr.Rcode {
	case dns.RcodeNameError:
		negContext = cache.ContextNXDOMAIN
	case dns.RcodeSuccess:
		if len(r.Answer) != 0 {
			// We should not get here, but if we do, it's a failure
			return cache.ContextFailure, r.MsgHdr.Rcode, false
		}
		negContext = cache.ContextNoErrNoAns
	default:
		return cache.ContextFailure, r.MsgHdr.Rcode, false
	}

	// The authority section is the proof of the denial. Its first SOA names
	// the zone that denies. How long the denial is cached, the cache decides
	// from the SOA and the proof (RFC 2308 section 5; cache entryLifetime).
	negAuthority := AuthorityRRsets(r.Ns)
	var (
		soaOwner string
		soarrset *core.RRset
	)
	for _, set := range negAuthority {
		for _, rr := range set.RRs {
			if soa, ok := rr.(*dns.SOA); ok && soarrset == nil {
				soarrset = set
				soaOwner = soa.Header().Name
			}
		}
	}

	if soarrset == nil || len(soarrset.RRs) == 0 {
		if r.Authoritative && zone != "" {
			return imr.negativeWithoutSOA(ctx, qname, qtype, r, negContext, zone, transport)
		}
		imr.lgDns().Debug("handleNegative: no SOA found in authority for \" \" ()",
			"qname", qname,
			"s", dns.TypeToString[qtype],
			"rcode", dns.RcodeToString[r.MsgHdr.Rcode])
		return cache.ContextFailure, r.MsgHdr.Rcode, false
	}
	if soaAboveServersZone(soaOwner, zone) && !imr.ConfiguredZone(zone) {
		imr.lgDns().Debug("handleNegative: the denial's SOA is from a zone above the one the servers serve; not used",
			"qname", qname, "qtype", dns.TypeToString[qtype], "soa", soaOwner, "zone", zone,
			"rcode", dns.RcodeToString[r.MsgHdr.Rcode])
		return cache.ContextFailure, r.MsgHdr.Rcode, false
	}

	skipDNSKEYValidation := qtype == dns.TypeDNSKEY
	hasValidatedDS := false
	if skipDNSKEYValidation {
		if ds := imr.Cache.ZoneDS(qname); ds != nil && ds.RRset != nil && len(ds.RRset.RRs) > 0 && ds.State == cache.ValidationStateSecure {
			hasValidatedDS = true
		}
	}

	soaVstate := cache.ValidationStateNone
	var err error
	if !skipDNSKEYValidation && len(soarrset.RRSIGs) > 0 {
		soaVstate, err = imr.Cache.ValidateRRset(context.WithoutCancel(ctx), soarrset)
		if err != nil {
			imr.lgDns().Error("handleNegative: failed to validate SOA RRset", "rrset", err)
			return cache.ContextFailure, r.MsgHdr.Rcode, false
		}
	}

	// RFC 9824: a compact denial of existence proves that qname does not
	// exist with an NSEC owned by qname itself, and the authoritative server
	// sends it with rcode NOERROR unless the query set CO (this resolver does
	// not). That rcode describes how the NSEC reads to a validator without
	// NXNAME support; the bitmap says what it proves. Cache what it proves,
	// NXDOMAIN, marked compact so the responder can pick the rcode each
	// client can cope with (negativeRcode).
	//
	// Decided on the shape of the proof, before validation. Whether the proof
	// validates decides the AD bit, not which name it denies: behind
	// validation, as this once was, a zone without a trust anchor was cached
	// as NODATA and every client was told the name existed.
	compactDenial := cache.CompactDenialNXDOMAIN(qname, negAuthority)
	if compactDenial {
		negContext = cache.ContextNXDOMAIN
	}

	var edeCode uint16
	var edeText string
	if skipDNSKEYValidation && hasValidatedDS && soaOwner != "" {
		edeCode = 9
		zone := strings.TrimSuffix(soaOwner, ".")
		if zone == "" {
			zone = "."
		}
		edeText = fmt.Sprintf("no DNSKEY matches DS for zone %s", zone)
	}

	vstate := cache.ValidationStateNone
	negRcode := uint8(r.MsgHdr.Rcode)
	signerKeysBogus := false
	disproved := false
	if !skipDNSKEYValidation && len(negAuthority) > 0 {
		var verdict cache.DenialVerdict
		verdict, err = imr.Cache.ValidateDenial(context.WithoutCancel(ctx), qname, qtype, negRcode, negAuthority)
		vstate, negRcode, signerKeysBogus = verdict.State, verdict.Rcode, verdict.SignerKeysBogus
		// An NSEC3 proof over the iteration limit is served, Insecure, with
		// EDE 27 beside it (RFC 9276).
		if verdict.EDECode != 0 {
			edeCode, edeText = verdict.EDECode, verdict.EDEText
		}
		if err != nil {
			switch {
			case vstate == cache.ValidationStateIndeterminate:
				// If validation returns ValidationStateIndeterminate (e.g., no trust anchors),
				// we should still cache and return the response, not treat it as a failure.
				imr.lgDns().Debug("handleNegative: validation returned indeterminate state (likely no trust anchors)", "err", err)
				// Continue to cache with indeterminate state
			case vstate == cache.ValidationStateBogus && verdict.SignerKeysBogus:
				// The denial's records failed because the keys of the zone
				// that signed them do not validate beneath its DS or trust
				// anchor: every server of the zone sends records that fail so.
				// Cached Bogus, with the EDE that says why, as an answer that
				// fails through the same keys is: SERVFAIL for a client that
				// leaves validation to the resolver, the denial for one that
				// set CD (RFC 4035 section 3.2.2), for no longer than
				// bogus-ttl. Such a denial came out Indeterminate, and was
				// cached so, until #1232 made it Bogus.
				imr.lgDns().Debug("handleNegative: the denial's signer's keys do not validate; caching it bogus",
					"qname", qname, "qtype", dns.TypeToString[qtype], "ede", verdict.EDECode, "err", err)
			default:
				// A denial whose own records fail, or disprove it, is not
				// taken, and the next server is asked. When none is left, the
				// SERVFAIL says why (noteBogusDenial). One that its own
				// records disprove is kept, as it would be cached, for when
				// none sends better (refusedDenial).
				imr.lgDns().Error("handleNegative: failed to validate negative response", "response", err)
				if vstate == cache.ValidationStateBogus {
					noteBogusDenial(ctx, qname, qtype, verdict)
				}
				if !verdict.Disproved {
					return cache.ContextFailure, r.MsgHdr.Rcode, false
				}
				disproved = true
			}
		}
	}

	cachedRcode := uint8(r.MsgHdr.Rcode)
	if compactDenial {
		cachedRcode = uint8(dns.RcodeNameError)
	}
	// In the specific case where ValidateNegativeResponse has modified the rcode from NOERROR to NXDOMAIN we propagate this change.
	if negRcode != uint8(r.MsgHdr.Rcode) && negRcode == dns.RcodeNameError && uint8(r.MsgHdr.Rcode) == dns.RcodeSuccess {
		imr.lgDns().Debug("handleNegative: ValidateNegativeResponse has modified the rcode from NOERROR to NXDOMAIN")
		cachedRcode = uint8(dns.RcodeNameError)
		negContext = cache.ContextNXDOMAIN
	}

	// A Secure proof supports one rcode, and the denial is cached with that one
	// or not at all. The compact denial reading above is made from the shape
	// of every NSEC in the section before validation, and an NSEC that did not
	// count there -- unsigned, or another zone's -- must not set the rcode of a
	// proof that validated. ValidateDenial reads the RFC 9824 form from the
	// records that count.
	if vstate == cache.ValidationStateSecure && negRcode != cachedRcode {
		imr.lgDns().Debug("handleNegative: the proof that validated does not support the rcode; not used",
			"qname", qname, "qtype", dns.TypeToString[qtype],
			"proof", dns.RcodeToString[int(negRcode)], "rcode", dns.RcodeToString[int(cachedRcode)])
		return cache.ContextFailure, r.MsgHdr.Rcode, false
	}

	// Ensure RCODE matches the context we're caching
	// If we're caching as NXDOMAIN, the RCODE must be NXDOMAIN
	// If we're caching as NODATA, the RCODE must be NOERROR
	if negContext == cache.ContextNXDOMAIN && cachedRcode != uint8(dns.RcodeNameError) {
		imr.lgDns().Warn("*** handleNegative: WARNING - caching as NXDOMAIN but RCODE is (expected NXDOMAIN)",
			"rcode", dns.RcodeToString[r.MsgHdr.Rcode])
		// cachedRcode = uint8(dns.RcodeNameError)
		return cache.ContextFailure, r.MsgHdr.Rcode, false
	} else if negContext == cache.ContextNoErrNoAns && cachedRcode != uint8(dns.RcodeSuccess) {
		imr.lgDns().Warn("*** handleNegative: WARNING - caching as NODATA but RCODE is (expected NOERROR)",
			"rcode", dns.RcodeToString[r.MsgHdr.Rcode])
		// cachedRcode = uint8(dns.RcodeSuccess)
		return cache.ContextFailure, r.MsgHdr.Rcode, false
	}

	entry := &cache.CachedRRset{
		Name:            qname,
		RRtype:          qtype,
		Rcode:           cachedRcode,
		RRset:           soarrset,
		NegAuthority:    negAuthority,
		CompactDenial:   compactDenial,
		Context:         negContext,
		State:           vstate,
		EDECode:         edeCode,
		EDEText:         edeText,
		SignerKeysBogus: vstate == cache.ValidationStateBogus && signerKeysBogus,
		Transport:       transport,
	}
	if disproved {
		keepRefusedDenial(ctx, entry)
		return cache.ContextFailure, r.MsgHdr.Rcode, false
	}

	// Also cache the SOA RRset itself for future direct lookups, for its own
	// TTL: the negative TTL is the denial's. The SOA goes first: in a full
	// cache each new entry evicts the one that expires first, and stored
	// after the denial the SOA would evict it before the caller reads it
	// back.
	//
	// Only an SOA that was validated, as an answer is, and did not come out
	// Bogus. One with no verdict -- unsigned, or in a DNSKEY denial, which
	// is not validated -- was cached as an answer with none, and an answer
	// with no verdict is served from the cache without being validated again
	// (judgeAnswer): the unsigned SOA of a denial that was SERVFAIL, from a
	// zone held Bogus or stripped below one held Secure, was then served as
	// NOERROR to the next question for it. That question now fetches the SOA
	// and judges it. Nor a Bogus SOA, as one in a denial cached because its
	// signer's keys fail: its verdict here does not say whether those keys
	// failed (CachedRRset.SignerKeysBogus), and the next denial from the
	// zone, for another name, would reuse it and read as one whose own
	// records fail: not taken.
	if soaVstate != cache.ValidationStateNone && soaVstate != cache.ValidationStateBogus {
		imr.Cache.Set(soaOwner, dns.TypeSOA, &cache.CachedRRset{
			Name:      soaOwner,
			RRtype:    dns.TypeSOA,
			Rcode:     uint8(dns.RcodeSuccess),
			RRset:     soarrset,
			Context:   cache.ContextAnswer,
			State:     soaVstate,
			Transport: transport,
		})
	}

	imr.Cache.Set(qname, qtype, entry)

	return negContext, int(cachedRcode), true
}

// soaAboveServersZone reports whether soaOwner, the SOA of a denial, names a
// zone above zone, the one the servers that sent it serve. Those servers
// answer for zone, and for any zone below it they also serve; a denial from a
// zone above is not theirs to give. It comes from a server that also serves
// that zone and answers from it for a cut it no longer holds, or it is a reply
// that does not belong to the question. The caller asks the next server. With
// zone unknown ("") nothing is judged.
//
// A configured stub zone's servers are the operator's, and may serve the zone
// above the stub's apex; handleNegative does not ask this of them.
func soaAboveServersZone(soaOwner, zone string) bool {
	if zone == "" || soaOwner == "" {
		return false
	}
	return dns.IsSubDomain(soaOwner, zone) && !core.EqualNames(soaOwner, zone)
}

// negativeWithoutSOA serves an authoritative NXDOMAIN or NODATA that carries no
// SOA (RFC 2308 section 2.1 types 3 and 4, and the NODATA forms of the same).
//
// It is not cached: without an SOA there is no negative TTL, and section 5 says
// such an answer should not be cached. It is stored already expired, which is
// what lets this query -- and a CNAME chain it ends -- be answered from it
// (freshChainGrace), while no later query sees it. Its authority section is not
// kept: there is no proof in it to serve.
//
// With nothing to validate, it gets the verdict unsigned data from zone gets:
// Bogus in a zone held Bogus, Insecure outside a zone held Secure, Bogus below
// one unless an insecure delegation is proven on the way down. A Bogus one is
// not used, and the caller tries the next server; when none is left, the
// SERVFAIL says why (noteBogusDenial): DNSSEC Bogus from a zone held Bogus,
// RRSIGs Missing below one held Secure. It said nothing.
func (imr *Imr) negativeWithoutSOA(ctx context.Context, qname string, qtype uint16, r *dns.Msg, negContext cache.CacheContext, zone string, transport core.Transport) (cache.CacheContext, int, bool) {
	verdict := imr.Cache.UnsignedDenialVerdict(context.WithoutCancel(ctx), zone, qname, qtype, uint8(r.MsgHdr.Rcode))
	vstate := verdict.State
	if vstate == cache.ValidationStateBogus {
		imr.lgDns().Debug("handleNegative: denial without an SOA from a zone that must sign its denials; not used",
			"qname", qname, "qtype", dns.TypeToString[qtype], "zone", zone,
			"rcode", dns.RcodeToString[r.MsgHdr.Rcode], "ede", verdict.EDECode)
		noteBogusDenial(ctx, qname, qtype, verdict)
		return cache.ContextFailure, r.MsgHdr.Rcode, false
	}
	imr.Cache.Set(qname, qtype, &cache.CachedRRset{
		Name:       qname,
		RRtype:     qtype,
		Rcode:      uint8(r.MsgHdr.Rcode),
		Context:    negContext,
		State:      vstate,
		Expiration: cache.Now(),
		Transport:  transport,
	})
	imr.lgDns().Debug("handleNegative: serving a denial without an SOA, uncached",
		"qname", qname, "qtype", dns.TypeToString[qtype], "zone", zone,
		"rcode", dns.RcodeToString[r.MsgHdr.Rcode], "state", cache.ValidationStateToString[vstate])
	return negContext, r.MsgHdr.Rcode, true
}

// MaxCNAMEChain is the most CNAMEs one answer follows, as BIND's default
// max-query-restarts.
const MaxCNAMEChain = 11

// cnameChainKey carries, on the context of a CNAME chase, the chain it is
// following: canonical names, the query name first and the current target
// last.
type cnameChainKey struct{}

// extendCNAMEChain returns the chain with target appended, continuing the
// chain on ctx when owner is its last name. Any other chase -- say, the lookup
// of a nameserver's address made while resolving one link -- is a chain of its
// own and starts from owner. It fails on a name the chain has already visited,
// and on a chain of more than MaxCNAMEChain CNAMEs.
//
// The chain has to be carried on the context because the chase nests: the
// query for each target goes through IterativeDNSQuery and handleAnswer, which
// chase that target's own CNAME. Counted per call, a loop never ended: every
// link was answered from the cache and the stack overflowed.
func extendCNAMEChain(ctx context.Context, owner, target string) ([]string, error) {
	chain, _ := ctx.Value(cnameChainKey{}).([]string)
	if len(chain) == 0 || chain[len(chain)-1] != core.CanonicalizeName(owner) {
		chain = []string{core.CanonicalizeName(owner)}
	}
	t := core.CanonicalizeName(target)
	if slices.Contains(chain, t) {
		return nil, fmt.Errorf("CNAME loop: %s leads back to %s", owner, target)
	}
	if len(chain) > MaxCNAMEChain {
		return nil, fmt.Errorf("CNAME chain from %s is longer than %d", chain[0], MaxCNAMEChain)
	}
	return append(slices.Clone(chain), t), nil
}

// chaseCNAME resolves <target, qtype>, where target is the CNAME target of
// owner. It returns what the chain ends in: the data at its last name (when
// target is itself a CNAME, IterativeDNSQuery has followed it that far), or a
// negative end -- no RRset, and the rcode and context of the name that does
// not exist (NXDOMAIN) or has no qtype (NODATA). Each link is cached on the
// way (cacheCNAMELink); the client's answer is built from them (serveChain).
//
// linkTransport is the transport the link from owner to target arrived over:
// a link that came in cleartext makes the whole chain cleartext, whatever
// the rest came over. For a target in resolver.arpa it is the chain's
// transport, as the resolver answers that name itself without an exchange
// (IterativeDNSQueryWithLoopDetection): no hop past the link, so nothing
// more to report as cleartext.
func (imr *Imr) chaseCNAME(ctx context.Context, owner, target string, qtype uint16, linkTransport core.Transport, force bool, privacy edns0.PrivacyLevel) (*core.RRset, int, cache.CacheContext, core.Transport, error) {
	chain, err := extendCNAMEChain(ctx, owner, target)
	if err != nil {
		return nil, dns.RcodeServerFailure, cache.ContextFailure, core.TransportDo53, err
	}
	ctx = context.WithValue(ctx, cnameChainKey{}, chain)
	imr.lgDns().Debug("IterativeDNSQuery: found CNAME target, chasing", "target", target)
	// From the closest cached zone cut that holds the target, following every
	// referral, glueless ones included (walkGluelessZone).
	rrset, rcode, cctx, transport, err := imr.IterativeDNSQuery(ctx, target, qtype, nil, force, privacy)
	if err != nil {
		imr.Cache.Logger.Printf("*** IterativeDNSQuery: Error from IterativeDNSQuery: %v", err)
		return nil, rcode, cctx, core.TransportDo53, err
	}
	// The chain's privacy is that of its cleartext hop, if it had one: the
	// link from owner, or any hop after it. The local answer for a name in
	// resolver.arpa was no hop.
	if InResolverArpa(target) {
		transport = linkTransport
	}
	if !core.IsEncryptedTransport(transport) || !core.IsEncryptedTransport(linkTransport) {
		transport = core.TransportDo53
	}
	// The data at the chain's last name. When target is itself a CNAME,
	// IterativeDNSQuery has already followed the rest of the chain; chasing
	// it again repeated every later link.
	if rrset != nil && len(rrset.RRs) != 0 {
		return rrset, rcode, cctx, transport, nil
	}
	// A chain that ends in a name that does not exist, or in a name without
	// data of this type.
	if rcode == dns.RcodeNameError || cctx == cache.ContextNXDOMAIN || cctx == cache.ContextNoErrNoAns {
		return nil, rcode, cctx, transport, nil
	}
	return nil, dns.RcodeServerFailure, cache.ContextFailure, core.TransportDo53,
		fmt.Errorf("CNAME target %s: no answer", target)
}

// Fetch resolves <qname, qtype> as the resolver's own traffic: with no
// client's privacy level, routed as any question is (own zone, forward zone,
// closest cached zone cut, the parent's for a DS), and cached with its
// verdict. It is the validator's fetcher (cache.Resolver), and how the rest of
// the server looks a name up through the resolver. It asks the servers
// ServersFor picks, and when there is nothing to ask it asks nothing. No data
// is an error.
func (imr *Imr) Fetch(ctx context.Context, qname string, qtype uint16) (*core.RRset, error) {
	servers, ok := imr.ServersFor(qname, qtype)
	if !ok {
		return nil, fmt.Errorf("fetch of %s %s: no servers", qname, dns.TypeToString[qtype])
	}
	rr, _, _, _, err := imr.IterativeDNSQuery(withOwnTraffic(ctx), qname, qtype, servers, false, edns0.PrivacyNone) // privacy is a client signal; a fetch is our own traffic
	if err != nil || rr == nil || len(rr.RRs) == 0 {
		return nil, fmt.Errorf("fetch failed for %s %s: %v", qname, dns.TypeToString[qtype], err)
	}
	return rr, nil
}

// ServersFor returns the servers that the resolver's own fetch of <qname,
// qtype> is sent to (Fetch), and whether there is anything to send it to. A
// question the resolver answers from an own zone is sent without servers, and
// so is a forwarded one, and for neither is a zone cut looked for: the walk
// answers the first from the zone and forwards the second. Any other goes to
// the closest cached zone cut that holds it (FindClosestKnownZoneFor, the
// parent's for a DS), or to the root's servers when that cut has none: they
// refer onwards. Only a fetch starts at the root; any other question met at an
// empty cut asks the cut's own nameservers (walkGluelessZone), which for a
// private zone the root does not know.
//
// The fetches used to look for the cut first and give up without servers,
// which for a forwarded root is whenever the root NS it holds has expired: the
// root server map goes with it (#722). A parent's own DS for a child, which it
// needs to validate the child's keys, was given up on the same way (#842).
//
// A caller that needs what Fetch does not return, the rcode or a NODATA, picks
// its servers here and asks IterativeDNSQuery itself.
func (imr *Imr) ServersFor(qname string, qtype uint16) (map[string]*cache.AuthServer, bool) {
	if imr.AnsweredLocally(qname, qtype) || imr.Forwarded(qname, qtype) {
		return nil, true
	}
	_, servers, err := imr.Cache.FindClosestKnownZoneFor(qname, qtype)
	if err != nil {
		return nil, false
	}
	if len(servers) == 0 {
		servers, _ = imr.Cache.ServerMapCopy(".")
	}
	return servers, len(servers) > 0
}

// isConnRefused reports whether err is a refused connection: TCP RST, or ICMP
// port unreachable read back on a UDP socket. Either way the host itself
// answered, so the network path to it is fine.
func isConnRefused(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, syscall.ECONNREFUSED) {
		return true
	}
	return strings.Contains(err.Error(), "connection refused")
}
