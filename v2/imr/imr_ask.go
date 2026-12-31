/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package imr

import (
	"context"
	"errors"
	"fmt"

	"github.com/johanix/tdns/v2/cache"
	"github.com/johanix/tdns/v2/core"
	"github.com/johanix/tdns/v2/edns0"
	"github.com/miekg/dns"
)

// walkResult gives a server walk's result.
type walkResult func() (*core.RRset, int, cache.CacheContext, core.Transport, error)

// errHeldBack is validateAnswer's error for an answer it holds back, and
// handleReferral's for a referral whose DS is Bogus.
var errHeldBack = errors.New("a bogus answer, held back until the zone's other servers have been asked")

// acceptBogusReferralKey is set on the context when the walk asks
// handleReferral to keep a referral whose DS is Bogus: every server of the
// parent has been asked, and none sent a DS that validates.
type acceptBogusReferralKey struct{}

// validateAnswer is cache.ValidateAnswer for an answer a server sent. held is
// nil when there is no other server to ask. Otherwise a Bogus answer is not the
// zone's yet: its verdict is put in held, and the error is errHeldBack. Asked
// again with that held, once the others have been asked, it returns the verdict.
// An answer that fails through its signer's keys (SignerKeysBogus) is not held
// back: every server has been asked for those.
func (imr *Imr) validateAnswer(ctx context.Context, rrset *core.RRset, authority []*core.RRset, held *cache.AnswerVerdict) (cache.AnswerVerdict, error) {
	if held != nil && held.State == cache.ValidationStateBogus {
		return *held, nil
	}
	v, err := imr.Cache.ValidateAnswer(ctx, rrset, authority)
	if err == nil && held != nil && v.State == cache.ValidationStateBogus && !v.SignerKeysBogus {
		*held, err = v, errHeldBack
	}
	return v, err
}

// cacheAnswer caches c, an answer validated with held (validateAnswer), and
// reports whether it did: one that was held back does not replace a better one
// that another walk has cached meanwhile (cacheRefusedDenial).
func (imr *Imr) cacheAnswer(c *cache.CachedRRset, held *cache.AnswerVerdict) bool {
	if held != nil && held.State == cache.ValidationStateBogus {
		return imr.cacheRefusedDenial(c)
	}
	imr.Cache.Set(c.Name, c.RRtype, c)
	return true
}

// serverReply is what one response does to a server walk. done stops the
// walk with the result; otherwise the next server is tried. bogus is set for
// an answer held back (validateAnswer): it is the result if no other server
// sends better.
type serverReply struct {
	done      bool
	bogus     walkResult
	rrset     *core.RRset
	rcode     int
	cacheCtx  cache.CacheContext
	transport core.Transport
	err       error
}

func replyDone(rrset *core.RRset, rcode int, cctx cache.CacheContext, transport core.Transport, err error) serverReply {
	return serverReply{done: true, rrset: rrset, rcode: rcode, cacheCtx: cctx, transport: transport, err: err}
}

func replyNext() serverReply { return serverReply{} }

// askServers sends one question to serverMap. Each response that is not a
// transport failure is handed to dispatch. bookLameness is how a probe keeps
// a refusal from being recorded against the zone: the original query still
// records it.
func (imr *Imr) askServers(ctx context.Context, qname string, qtype uint16, serverMap map[string]*cache.AuthServer, serversZone string, privacy edns0.PrivacyLevel, bookLameness bool, dispatch func(server *cache.AuthServer, addr, nsname string, wire core.Transport, r *dns.Msg) serverReply) (*core.RRset, int, cache.CacheContext, core.Transport, error) {
	lg := imr.Cache.Logger

	var rrset core.RRset
	var rcode int

	withOOTS := imr.Options[OptUseTransportSignals] != "false"
	m, err := buildQuery(qname, qtype, withOOTS)
	if err != nil {
		lg.Printf("IterativeDNSQuery: Error building query: %v", err)
		return nil, 0, cache.ContextFailure, core.TransportDo53, err
	}

	dnskeyBypass := imr.dnskeyTransportBypass(qname, qtype, privacy)
	if qtype == dns.TypeDNSKEY {
		imr.noteDNSKEYLookup(dnskeyBypass)
	}

	// Under strict privacy, verify up front that at least one server has an
	// encrypted transport available: failing here names the actual reason,
	// rather than letting the walk below run out of tuples and report a
	// generic dead end. Opportunistic privacy has no such precondition --
	// falling back to cleartext is exactly what it asked for.
	//
	// Availability is asked of candidateTransports (hasStrictCandidate) rather
	// than computed here, so the precheck and the tuple selection below cannot
	// disagree. A hand-rolled scan did disagree in two ways: it read
	// server.Transports without a nil check, where candidateTransports handles
	// a nil entry (as prioritizeServers does), and it counted an encrypted
	// transport of weight 0 or 1 as available, where candidateTransports
	// excludes it.
	//
	// A server may also have no encrypted transport only because it has not
	// told us yet: the zone was met a moment ago, through the referral that
	// brought us here. Its transports are learned before the query gives up on
	// it, or the first strict query to every new zone failed (#776).
	// One signal-wait budget for the whole query: a referral followed below
	// recurses with this context, and waits within the same budget.
	// IterativeDNSQueryInZone has put it on the context already, so the
	// probes and the original question share it.
	ctx, budget := signalWaitBudgetFor(ctx)
	if privacy == edns0.PrivacyStrict && !hasStrictCandidate(serverMap, qname) &&
		!imr.awaitTransportSignals(ctx, qname, serverMap) {
		zoneName, _, _ := imr.Cache.FindClosestKnownZoneFor(qname, qtype)
		return nil, dns.RcodeServerFailure, cache.ContextFailure, core.TransportDo53,
			privacyUnavailable(zoneName, "no servers have encrypted transports available (zone=%s)", zoneName)
	}

	// Prioritize (server, addr, transport) tuples. The privacy level is
	// applied here so tryServer no longer needs to filter.
	//
	// Two-attempt outer loop: if the first pass exhausts every tuple
	// without an answer, try resolving any NS names in the zone whose
	// addresses were not provided as glue (typical for out-of-bailiwick
	// NS where the parent legally cannot glue them), then re-prioritize
	// with the expanded serverMap. Hard cap at 2 attempts to prevent
	// loops if resolution keeps producing nothing.
	var zoneName string
	var zone *cache.Zone
	var prioritized []ServerAddrXportTuple
	var (
		lastNS, lastAddr string
		lastTransport    core.Transport
		lastErr          error
		attempts         int
	)
	dnskeyAttempted := map[cache.AddrXport]bool{}
	// A server whose answer validated Bogus is not asked again in this walk,
	// and the last such answer is the result when no server sends better
	// (#1367). In an RFC 8901 model-2 zone each provider signs its own DNSKEY
	// RRset, so one server's Bogus answer says nothing about the others'.
	bogusFrom := map[string]bool{}
	var bogus walkResult
	addresslessAtStart := map[string]bool{}
	for key, srv := range serverMap {
		if len(srv.GetAddrs()) == 0 {
			addresslessAtStart[key] = true
		}
	}
	// Two passes, and one more when a pass has run out and a tuple it did
	// not have is available, or comes with a transport signal
	// (anotherPassAfter).
	maxPasses := 2
	extraPassAdded := false
	var nextPass *tupleSelection
	for attempt := 0; attempt < maxPasses; attempt++ {
		var triedBefore map[passTuple]bool
		if nextPass != nil {
			zoneName, zone, prioritized = nextPass.zoneName, nextPass.zone, nextPass.tuples
			triedBefore = nextPass.tried
			nextPass = nil
		} else {
			zoneName, zone, prioritized = imr.awaitUsableTuples(ctx, budget, qname, qtype, serverMap, privacy)
		}
		tried := map[passTuple]bool{}
		if imr.Debug {
			lg.Printf("IterativeDNSQuery: prioritized %d (server,addr,transport) tuples (from %d servers) attempt=%d", len(prioritized), len(serverMap), attempt+1)
		}

		for _, tuple := range prioritized {
			select {
			case <-ctx.Done():
				tuple.backoffProbe.release()
				if bogus != nil {
					return bogus()
				}
				return nil, 0, cache.ContextFailure, core.TransportDo53, walkErr(zoneName, lastNS, lastAddr, lastTransport, attempts, lastErr, ctx.Err())
			default:
			}
			server := tuple.Server
			addr := tuple.Addr
			nsname := tuple.NSName
			transport := tuple.Transport
			if bogusFrom[nsname] {
				tuple.backoffProbe.release()
				continue
			}

			effTransport := transport
			var dnskey *dnskeyAttempt
			if dnskeyBypass {
				// All tuples for this (server, addr) collapse to the same
				// preferred transport; skip the ones whose endpoint was
				// tried. The transport and endpoint are resolved once, and
				// the attempt dials what it was checked by; it is recorded
				// once made (dnskeyTried).
				a := imr.resolveDNSKEYAttempt(ctx, server, zone, addr)
				if key, ok := a.key(); ok && dnskeyAttempted[key] {
					tuple.backoffProbe.release()
					continue
				}
				if a.transport != 0 {
					effTransport = a.transport
				}
				dnskey = &a
			}

			lastNS, lastAddr, lastTransport = nsname, addr, transport
			attempts++

			if imr.Debug {
				lg.Printf("IterativeDNSQuery: using nameserver %s@%s over %s (ALPN: %v) for <%s, %s> query\n",
					addr, nsname, core.TransportToString[effTransport], server.GetAlpn(), qname, dns.TypeToString[qtype])
			}

			// wireTransport is the transport tryServer attempted, the one
			// the endpoint's backoff is kept under, not xres.WireTransport:
			// a Do53 answer that came over TCP after TC=1 is still Do53 here.
			r, _, wireTransport, ep, err := imr.tryServer(ctx, server, zone, addr, transport, m, qname, qtype, dnskeyBypass, trafficClass(ctx, privacy), attemptSelection{family: tuple.Family, probe: tuple.Probe, tried: triedBefore, dnskey: dnskey, backoffProbe: tuple.backoffProbe, qminStep: !bookLameness, serversZone: serversZone})
			if dnskeyBypass {
				// Under the endpoint tryServer dialed. An attempt that
				// dialed none is not recorded (dnskeyTried).
				if key, ok := dnskeyTried(ep, wireTransport, err); ok {
					dnskeyAttempted[key] = true
				}
			}
			// The endpoint tried: the one tryServer dialed, or the server's
			// own address when it did not get as far as choosing one, kept
			// under the tuple's transport. anotherPassAfter compares it with
			// what an attempt for that transport would dial, so the two agree
			// when the tuple dialed itself. Under the DNSKEY bypass the
			// endpoint is the preferred transport's, which anotherPassAfter
			// may not see as tried; dnskeyAttempted, which lasts the whole
			// query, is what keeps the extra pass from dialing it again. An
			// attempt refused for its suspect family is none (passTried).
			if key, ok := passTried(server, addr, transport, ep, err); ok {
				tried[key] = true
			}
			lastTransport = wireTransport
			if err != nil {
				lastErr = err
				continue
			}
			if r == nil {
				if imr.Debug {
					lg.Printf("IterativeDNSQuery: nil response from tryServer(dns.Exchange) qname=%s, qtype=%s", qname, dns.TypeToString[qtype])
				}
				continue
			}
			if imr.Debug {
				lg.Printf("IterativeDNSQuery: response from tryServer(dns.Exchange) qname=%s, qtype=%s:\n%s", qname, dns.TypeToString[qtype], PrintMsgFull(r, imr.LineWidth))
			}

			for _, hook := range getImrResponseHooks() {
				hook(ctx, qname, qtype, server.Name, addr, wireTransport, r, r.MsgHdr.Rcode)
			}

			rcode = r.MsgHdr.Rcode

			switch rcode {
			case dns.RcodeRefused, dns.RcodeNotAuth, dns.RcodeServerFailure, dns.RcodeNotImplemented:
				// A minimisation step (bookLameness false) books nothing, as
				// it books no refusal: the original question does. Nor did
				// its probe of an endpoint in backoff (orBackoffProbe) keep
				// its claim once answered with any of these rcodes: tryServer
				// gave it back (backoffClaim.releaseAnswered), before the
				// response hooks ran. The step's question is not the
				// client's, and the original question, sent next, is the
				// probe to send. Kept, the step's claim held the endpoint,
				// and the original question was not sent at all, though the
				// server would have answered it.
				if !bookLameness {
					continue
				}
				// tryServer handled the answer to a probe of an endpoint in
				// backoff (orBackoffProbe), before the response hooks ran.
				// A SERVFAIL for a zone was booked on the zone when the
				// zone's backoff did not hold the endpoint, and lameness on
				// the zone, each before the server backoff was cleared
				// (kept for the zone's SERVFAIL, the server backoff held
				// back the other zones the server answers for). With no
				// zone, lameness took the place of the server backoff in
				// one step (ReplaceEndpointAddrBackoffForRcode), and a
				// REFUSED, NOTAUTH or SERVFAIL is on the ordinary
				// schedule and is not booked: like a probe that fails, it
				// confirms what the server backoff says and must not
				// lengthen it (probeAnswerKeepsBackoff). Booked here, after
				// the hooks, lameness left the endpoint held back by neither
				// backoff while they ran, and a query in between sent it
				// ordinary traffic.
				if ep.backoffProbe {
					continue
				}
				if !refusalIndicatesLameness(qtype, rcode) {
					if imr.Debug {
						lg.Printf("IterativeDNSQuery: %s from %s@%s for a DS query (%s) — parent-side data, not evidence of lameness; not recording a backoff",
							dns.RcodeToString[rcode], addr, nsname, qname)
					}
					continue
				}
				if imr.Debug {
					lg.Printf("IterativeDNSQuery: %s response from %s@%s over %s for %s %s (likely lame delegation for zone %q)",
						dns.RcodeToString[rcode], addr, nsname, core.TransportToString[wireTransport], qname, dns.TypeToString[qtype], zoneName)
				}
				// Booked at the address and port tryServer dialed: the
				// server's own address, or the address of the target the
				// signal sent the transport to. A lame endpoint holds back
				// only itself: one on 5353 not port 53, a target address
				// not the target's others nor the nameserver's own address
				// (design 2026-11-14, section 3). The endpoint is the one
				// tried, not a fresh reading, which a signal update during
				// the exchange may have moved.
				if zone != nil {
					zone.RecordZoneEndpointFailureForRcode(ep.addr, ep.keyPort, wireTransport, uint8(rcode), imr.Debug)
				} else {
					ep.server.RecordEndpointAddrFailureForRcode(ep.addr, ep.keyPort, wireTransport, uint8(rcode))
				}
				continue
			case dns.RcodeSuccess:
				// An answer to a probe of an endpoint in backoff cleared
				// the zone's backoff in tryServer, before the response
				// hooks ran: cleared only here, the zone held the
				// endpoint, with its probe claimed, while they ran. So
				// did any other answer to a probe (default).
				if zone != nil && !ep.backoffProbe {
					zone.RecordZoneEndpointSuccess(ep.addr, ep.keyPort, wireTransport)
				}
			default:
				if zone != nil && !ep.backoffProbe {
					zone.RecordZoneEndpointSuccess(ep.addr, ep.keyPort, wireTransport)
				}
			}

			rep := dispatch(server, addr, nsname, wireTransport, r)
			if rep.bogus != nil {
				bogusFrom[nsname] = true
				bogus = rep.bogus
				continue
			}
			// Neither data nor a denial is no better than a Bogus answer.
			if rep.done && (bogus == nil || !walkFoundNothing(rep.rrset, rep.cacheCtx, rep.err)) {
				return rep.rrset, rep.rcode, rep.cacheCtx, rep.transport, rep.err
			}
		}
		if attempt == 0 {
			added := imr.expandServerMapWithMissingNSSince(ctx, qname, qtype, serverMap, addresslessAtStart)
			if added > 0 {
				if imr.Debug {
					lg.Printf("IterativeDNSQuery: expanded serverMap with %d previously-unresolved NS addresses; retrying", added)
				}
				continue
			}
		}
		// The pass's own attempts may have put the servers' one transport
		// so far in backoff: Do53 to a server that refuses it, or has
		// nothing on port 53, before its signal is in (#1065). A server
		// whose signal came in during the pass, or comes in now, has
		// transports this pass did not: go again, once per query.
		if !extraPassAdded {
			nextPass = imr.anotherPassAfter(ctx, budget, qname, qtype, serverMap, privacy, tried)
		}
		if nextPass != nil {
			extraPassAdded = true
			maxPasses++
			if imr.Debug {
				lg.Printf("IterativeDNSQuery: tuples the pass did not try are available after it ran out; retrying qname=%s", qname)
			}
			continue
		}
		break
	}
	if bogus != nil {
		return bogus()
	}
	// Every server was tried and none answered. The error names the zone and
	// the last server so the failure is diagnosable without the IMR log.
	if privacy == edns0.PrivacyStrict {
		base := privacyUnavailable(zoneName, "no answers found from any server with encrypted transport for '%s %s'", qname, dns.TypeToString[qtype])
		return nil, dns.RcodeServerFailure, cache.ContextFailure, core.TransportDo53, walkErr(zoneName, lastNS, lastAddr, lastTransport, attempts, lastErr, base)
	}
	base := fmt.Errorf("IterativeDNSQuery: no Answers found from any auth server looking up '%s %s'", qname, dns.TypeToString[qtype])
	return &rrset, rcode, cache.ContextNoErrNoAns, core.TransportDo53, walkErr(zoneName, lastNS, lastAddr, lastTransport, attempts, lastErr, base)
}

// referralReply follows a referral, and holds it back when its DS is Bogus
// so the parent's other servers are asked (handleReferral). The held
// referral is followed if none sends a DS that validates.
func (imr *Imr) referralReply(ctx context.Context, qname string, qtype uint16, r *dns.Msg, force bool, visitedZones map[string]bool, serversZone string, wire core.Transport, privacy edns0.PrivacyLevel) serverReply {
	rrset, rcode, cacheCtx, transport, err := imr.handleReferral(ctx, qname, qtype, r, force, visitedZones, serversZone, wire, privacy, nil)
	if errors.Is(err, errHeldBack) {
		return serverReply{bogus: func() (*core.RRset, int, cache.CacheContext, core.Transport, error) {
			return imr.handleReferral(context.WithValue(ctx, acceptBogusReferralKey{}, true), qname, qtype, r, force, visitedZones, serversZone, wire, privacy, nil)
		}}
	}
	return replyDone(rrset, rcode, cacheCtx, transport, err)
}

// dispatchClientQuery is the response handling the iterative walk had inline.
// A finished answer, a negative, or a referral ends the walk. Anything else
// tries the next server.
func (imr *Imr) dispatchClientQuery(ctx context.Context, qname string, qtype uint16, force bool, visitedZones map[string]bool, serversZone string, privacy edns0.PrivacyLevel, server *cache.AuthServer, addr, nsname string, wire core.Transport, r *dns.Msg) serverReply {
	rcode := r.MsgHdr.Rcode

	if len(r.Answer) != 0 {
		// Parse any transport signal for this specific server even on final answers.
		// server is a shared instance across all zones, so modifications are visible everywhere.
		imr.parseTransportForServerFromAdditional(ctx, server, r)
		held := new(cache.AnswerVerdict)
		tmprrset, rcode2, ctx2, transport2, err, done := imr.handleAnswer(ctx, qname, qtype, r, force, wire, privacy, held)
		if errors.Is(err, errHeldBack) {
			return serverReply{bogus: func() (*core.RRset, int, cache.CacheContext, core.Transport, error) {
				rrset, rcode, cacheCtx, transport, err, _ := imr.handleAnswer(ctx, qname, qtype, r, force, wire, privacy, held)
				return rrset, rcode, cacheCtx, transport, err
			}}
		}
		if err != nil || done {
			return replyDone(tmprrset, rcode2, ctx2, transport2, err)
		}
		// If not done, a referral embedded with the answers is followed, and
		// cached, as the same reply without them would be (handleReferral).
		noAnswer := *r
		noAnswer.Answer = nil
		_, zonename, _ := extractReferral(r, qname, qtype)
		if classifyResponse(qname, qtype, &noAnswer) == responseKindReferral && referralLeavesZone(zonename, serversZone) {
			return imr.referralReply(ctx, qname, qtype, r, force, visitedZones, serversZone, wire, privacy)
		}
		return replyNext()
	}

	// A negative answer with an empty authority section (RFC 2308 types 3,
	// and the NODATA form of it) is classified too when it is authoritative
	// (#830); anything else without an authority section falls through as before.
	if len(r.Ns) != 0 || (r.Authoritative && (rcode == dns.RcodeNameError || rcode == dns.RcodeSuccess)) {
		kind := classifyResponse(qname, qtype, r)
		imr.lgDns().Debug("IterativeDNSQuery: classified response",
			"qname", qname, "qtype", dns.TypeToString[qtype],
			"kind", responseKindToString(kind), "rcode", dns.RcodeToString[rcode],
			"answerCount", len(r.Answer), "authorityCount", len(r.Ns))

		switch kind {
		case responseKindNegativeNoData, responseKindNegativeNXDOMAIN:
			if ctxNeg, rcodeNeg, handled := imr.handleNegative(ctx, qname, qtype, r, wire, serversZone); handled {
				return replyDone(nil, rcodeNeg, ctxNeg, wire, nil)
			}
			// If not handled, fall through to try the next server.
			if rcode == dns.RcodeNameError {
				imr.lgDns().Debug("IterativeDNSQuery: NXDOMAIN response lacked usable SOA",
					"qname", qname, "qtype", dns.TypeToString[qtype])
			}
			return replyNext()
		case responseKindReferral:
			// A referral hands the lookup to a zone below the one these
			// servers serve. An NS RRset for that zone itself, or for one
			// above it, is not a referral. Following it would reach the loop
			// check in handleReferral, which aborts the whole lookup (#829).
			if _, refZone, _ := extractReferral(r, qname, qtype); !referralLeavesZone(refZone, serversZone) {
				// With AA set and the zone's own NS RRset, the server is
				// answering NODATA without an SOA (#830). A referral below
				// the zone keeps its meaning even with AA set, as some
				// servers set it on referrals; NS for a zone above is an
				// upward referral, and lame whatever the AA bit.
				if r.Authoritative && rcode == dns.RcodeSuccess && core.EqualNames(refZone, serversZone) {
					if ctxNeg, rcodeNeg, handled := imr.handleNegative(ctx, qname, qtype, r, wire, serversZone); handled {
						return replyDone(nil, rcodeNeg, ctxNeg, wire, nil)
					}
				}
				// Otherwise the server is lame for the zone: try the next one.
				// The fallback below still resolves the zone's glue-less nameservers.
				imr.lgDns().Debug("IterativeDNSQuery: NS RRset does not lead below the zone being queried;"+
					" treating the server as lame and trying the next one",
					"qname", qname, "qtype", dns.TypeToString[qtype],
					"zone", serversZone, "ns_owner", refZone, "server", nsname, "addr", addr,
					"aa", r.Authoritative)
				return replyNext()
			}
			return imr.referralReply(ctx, qname, qtype, r, force, visitedZones, serversZone, wire, privacy)
		case responseKindError:
			imr.lgDns().Debug("IterativeDNSQuery: treating response as error",
				"qname", qname, "qtype", dns.TypeToString[qtype],
				"rcode", dns.RcodeToString[rcode])
			return replyNext()
		case responseKindUnknown:
			imr.lgDns().Debug("IterativeDNSQuery: responseKindUnknown, trying next server",
				"qname", qname, "qtype", dns.TypeToString[qtype])
			return replyNext()
		default:
			// Should not reach here, but be defensive.
			imr.lgDns().Debug("IterativeDNSQuery: unexpected response kind, trying next server",
				"kind", kind, "qname", qname, "qtype", dns.TypeToString[qtype])
			return replyNext()
		}
	}

	if rcode == dns.RcodeSuccess {
		return replyDone(&core.RRset{}, rcode, cache.ContextFailure, wire, nil) // no point in continuing
	}
	return replyNext()
}
