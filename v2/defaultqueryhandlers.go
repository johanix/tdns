/*
 * Copyright (c) 2025 Johan Stenstam, johani@johani.org
 *
 * Default query handlers for TDNS - zone-based query handling and .server. queries
 */

package tdns

import (
	"context"
	"strings"

	core "github.com/johanix/tdns/v2/core"
	edns0 "github.com/johanix/tdns/v2/edns0"
	"github.com/miekg/dns"
)

var lgHandler = Logger("handler")

// ServerQueryHandler handles queries for qnames ending in ".server." with ClassCHAOS.
// NOTE: This function is now optional. .server. queries are automatically handled
// by createAuthDnsHandler() in do53.go as a fallback before returning REFUSED.
// This exported function is kept for backward compatibility or for apps that want
// to handle .server. queries earlier in the handler chain.
func ServerQueryHandler(ctx context.Context, req *DnsQueryRequest) error {
	qname := core.CanonicalizeName(req.Qname)

	// Only handle .server. queries with ClassCHAOS
	if !strings.HasSuffix(qname, ".server.") || req.Msg.Question[0].Qclass != dns.ClassCHAOS {
		return ErrNotHandled
	}

	lgHandler.Debug("query for .server CH TLD", "qname", qname)
	DotServerQnameResponse(qname, req.ResponseWriter, req.Msg)
	return nil
}

// DefaultQueryHandler handles all other queries using zone-based query handling.
// This is registered with qtype=0 to catch all query types that aren't handled by other handlers.
// Exported so apps (like KDC) can register it even when no zones are in config.
func DefaultQueryHandler(ctx context.Context, req *DnsQueryRequest) error {
	conf := &Conf
	kdb := conf.Internal.KeyDB
	qname := req.Qname
	qtype := req.Qtype
	r := req.Msg
	w := req.ResponseWriter
	msgoptions := req.Options

	lgHandler.Debug("query received", "qname", qname, "opcode", dns.OpcodeToString[r.Opcode], "opcodeNum", r.Opcode, "DO", msgoptions.DO, "qtype", dns.TypeToString[qtype], "from", w.RemoteAddr())

	// authoritative.arpa is served locally, before anything else: before any
	// zone, hosted root included, and before a KeyState option is looked at,
	// so the answer never carries one and is never signed
	// (authoritative_arpa.go).
	if conf.answersAuthoritativeArpa(qname) {
		conf.answerAuthoritativeArpa(w, r, msgoptions)
		return nil
	}

	// If the query contains a KeyState EDNS(0) option and we are a parent zone,
	// process the KeyState request and wrap the ResponseWriter to attach the
	// response option to whatever DNS reply is sent. Per draft-berra-dnsop-keystate-03,
	// the response is also signed with the UPDATE Receiver's SIG(0) key.
	if msgoptions.KeyState != nil && kdb != nil {
		if zd := keyStateInquiryZone(qname); zd != nil && zd.Option(OptChildSync) {
			lgHandler.Debug("processing KeyState option from query", "qname", qname, "keyid", msgoptions.KeyState.KeyID, "state", msgoptions.KeyState.KeyState)
			ksResponse, err := kdb.ProcessKeyState(msgoptions.KeyState, qname)
			if err != nil {
				lgHandler.Error("failed to process KeyState option", "err", err)
			} else {
				ksWriter := &keyStateResponseWriter{
					ResponseWriter:   w,
					keyStateResponse: ksResponse,
				}
				// Look up the parent's UPDATE Receiver SIG(0) key for signing
				signerName := DsyncUpdateTargetName(zd.ZoneName)
				if signerName != "" {
					sak, err := kdb.GetSig0Keys(signerName, Sig0StateActive)
					if err != nil {
						lgHandler.Debug("no SIG(0) key for KeyState response signing", "signer", signerName, "err", err)
					} else {
						ksWriter.sig0Signer = signerName
						ksWriter.sig0Keys = sak
					}
				}
				w = ksWriter
			}
		}
	}

	// Check if this is a reporter app handling error channel queries (RFC9567)
	if Globals.App.Type == AppTypeReporter {
		// Prefix test on the folded name; the original is what gets reported on,
		// so the client still sees the name it asked about.
		if strings.HasPrefix(core.CanonicalizeName(qname), "_er.") {
			edns0.ErrorChannelReporter(qname, qtype, w, r)
			return nil
		}
		lgHandler.Warn("bad error channel query format, expected '_er.' prefix", "qname", qname)
		replyRcode(w, r, msgoptions, dns.RcodeRefused)
		return nil
	}

	if zd, ok := Zones.Get(qname); ok {
		// qname is this zone's apex, so a DS is not this zone's data but its
		// parent's (RFC 4035 section 3.1.4.1). With the parent hosted here, the
		// parent's state decides the answer and this zone's does not:
		// dsResponder answers from the parent if it serves, and SERVFAILs if
		// it does not. So the guards below, which are about this zone, are not
		// asked, and a child with no copy, in error, withheld or expired leaves
		// its parent's answer alone. For "." FindParentZone returns the root
		// itself, so there the root's own state decides. dsResponder gets the
		// parent found here and does not look again: a parent removed in
		// between must not leave the answer to this zone's copy, which these
		// guards did not check.
		//
		// With no parent hosted, the answer is this zone's own NODATA, from its
		// copy (sendChildApexDSNodata), and the guards below apply to it as to
		// any other answer from that copy.
		if qtype == dns.TypeDS {
			if pzd := FindParentZone(qname); pzd != nil {
				conf.Internal.authStats.Load().noteZone(req.ResponseWriter, pzd)
				lgHandler.Debug("DS at a zone's apex, parent hosted: the parent answers", "qname", qname, "zone", zd.ZoneName, "parent", pzd.ZoneName)
				if err := zd.dsResponder(ctx, w, r, qname, pzd, msgoptions, kdb); err != nil {
					lgHandler.Error("dsResponder failed", "error", err)
					replyRcode(w, r, msgoptions, dns.RcodeServerFailure)
				}
				return nil
			}
		}

		conf.Internal.authStats.Load().noteZone(req.ResponseWriter, zd)

		// SERVFAIL when the zone has a service-impacting error
		// (config / agent / DNSSEC). Rollover-* errors do NOT trigger
		// SERVFAIL: an unsafe upcoming rollover doesn't invalidate the
		// currently served zone contents.
		if zd.HasServiceImpactingError() {
			lgHandler.Warn("zone in error state", "qname", qname, "errorType", ErrorTypeToString[zd.ErrorType], "error", zd.ErrorMsg)
			replyRcode(w, r, msgoptions, dns.RcodeServerFailure)
			return nil
		}

		// SERVFAIL when there is nothing to answer from. RefreshError
		// alone does not qualify: a zone that holds data is still
		// authoritative for its current contents even when the last
		// refresh failed -- until SOA EXPIRE, which the next guard
		// enforces. Nor is a snapshot a zone that signs its own content
		// has not signed yet something to answer from (#1108).
		if !zd.hasServableData() {
			lgHandler.Warn("zone holds no servable data", "qname", qname, "zone", zd.ZoneName)
			replyRcode(w, r, msgoptions, dns.RcodeServerFailure)
			return nil
		}

		// Withheld: we hold the copy, and its daemon does not know yet what the
		// zone is to it, so an answer from it could be bogus (Withhold). A DS
		// that gets here has no parent hosted, so its NODATA would come from
		// that copy too.
		if zd.Withheld() {
			lgHandler.Debug("zone is withheld", "qname", qname, "zone", zd.ZoneName)
			replyRcode(w, r, msgoptions, dns.RcodeServerFailure)
			return nil
		}

		// Past SOA EXPIRE: we still hold the copy, but RFC 1034 §4.3.5 says
		// we are no longer entitled to answer from it. The refresh ticker
		// keeps trying -- expire is not a service-impacting error -- so the
		// next usable SOA un-expires the zone on its own.
		if zd.HasExpired() {
			lgHandler.Warn("zone has passed SOA EXPIRE since its last confirmed refresh",
				"qname", qname, "zone", zd.ZoneName, "lastRefresh", zd.lastRefresh())
			replyRcode(w, r, msgoptions, dns.RcodeServerFailure)
			return nil
		}

		lgHandler.Debug("query for known zone", "qname", qname)
		err := zd.QueryResponder(ctx, w, r, qname, qtype, msgoptions, kdb, conf.Internal.ImrEngine)
		if err != nil {
			lgHandler.Error("QueryResponder failed", "error", err)
			replyRcode(w, r, msgoptions, dns.RcodeServerFailure)
		}
		return nil
	}

	lgHandler.Debug("qname is not a known zone", "qname", qname)

	// Let's see if we can find the zone. A hosted root answers for whatever no
	// more specific zone covers.
	zd := FindZoneOrRoot(qname)
	if zd == nil {
		// No zone found - return REFUSED
		replyRcode(w, r, msgoptions, dns.RcodeRefused)
		return nil
	}

	lgHandler.Debug("query refers to zone", "qname", qname, "zone", zd.ZoneName)
	conf.Internal.authStats.Load().noteZone(req.ResponseWriter, zd)

	lgHandler.Debug("app mode check", "appMode", AppTypeToString[Globals.App.Type])
	if Globals.App.Type == AppTypeAgent && !agentAnswersKeyStateInquiry(zd, qtype, msgoptions) {
		lgHandler.Debug("agent mode, refusing ordinary query", "qname", qname)
		replyRcode(w, r, msgoptions, dns.RcodeRefused)
		return nil
	}

	if zd.ZoneStore == XfrZone {
		replyRcode(w, r, msgoptions, dns.RcodeRefused)
		return nil
	}

	if zd.HasServiceImpactingError() {
		lgHandler.Warn("zone in error state", "qname", qname, "zone", zd.ZoneName, "errorType", ErrorTypeToString[zd.ErrorType], "error", zd.ErrorMsg)
		replyRcode(w, r, msgoptions, dns.RcodeServerFailure)
		return nil
	}

	// Nothing published means nothing to answer from. This guard used to
	// read RefreshCount == 0, which fired on EVERY sub-apex query to an
	// API-provisioned zone -- unconditionally, with no error present. A
	// snapshot a zone that signs its own content has not signed yet is
	// nothing to answer from either (#1108).
	if !zd.hasServableData() {
		lgHandler.Warn("zone holds no servable data", "qname", qname, "zone", zd.ZoneName)
		replyRcode(w, r, msgoptions, dns.RcodeServerFailure)
		return nil
	}

	// Same withheld guard as the Zones.Get path above. qname is below this zone's
	// apex here, so a DS is this zone's own to answer, and it does not.
	if zd.Withheld() {
		lgHandler.Debug("zone is withheld", "qname", qname, "zone", zd.ZoneName)
		replyRcode(w, r, msgoptions, dns.RcodeServerFailure)
		return nil
	}

	// Same expire guard as the Zones.Get path above.
	if zd.HasExpired() {
		lgHandler.Warn("zone has passed SOA EXPIRE since its last confirmed refresh",
			"qname", qname, "zone", zd.ZoneName, "lastRefresh", zd.lastRefresh())
		replyRcode(w, r, msgoptions, dns.RcodeServerFailure)
		return nil
	}

	err := zd.QueryResponder(ctx, w, r, qname, qtype, msgoptions, kdb, conf.Internal.ImrEngine)
	if err != nil {
		lgHandler.Error("QueryResponder failed", "error", err)
	}
	return nil
}

// replyRcode writes the handler's own reply to r: no data, just rcode, with the
// response OPT when r carried one (RFC 6891 section 6.1.1: an EDNS query MUST
// get an OPT in the response). Every reply DefaultQueryHandler builds itself
// goes through here; the ones QueryResponder builds get theirs from
// respondEDNS on its own message.
func replyRcode(w dns.ResponseWriter, r *dns.Msg, msgoptions *edns0.MsgOptions, rcode int) {
	m := new(dns.Msg)
	m.SetRcode(r, rcode)
	respondEDNS(m, r, msgoptions)
	w.WriteMsg(m)
}

// keyStateInquiryZone is the zone whose UPDATE Receiver answers a KeyState
// inquiry for qname, or nil when this server hosts none.
//
// The inquiry names the child: qname is the name of the key it asks about.
// What it asks about is held on the parent side of that name, as a DS is, and
// the reply is signed by the parent's UPDATE Receiver. So the zone is the
// nearest hosted zone strictly above qname (FindParentZone, as for a DS query
// and for a NOTIFY(CDS/CSYNC)), and not the longest match for qname.
//
// The longest match was used here, and it is the child itself on a server
// that hosts the child zone as well as its parent: the owner's primary of a
// zone that is also the primary of that zone's parent. The child zone offers
// no childsync, so the inquiry was answered as an ordinary KEY query, with no
// KeyState option and no signature, and the child could never learn what the
// parent holds its key as. For a name that is not the apex of a hosted zone
// the two lookups find the same zone.
func keyStateInquiryZone(qname string) *ZoneData {
	return FindParentZone(qname)
}

// agentAnswersKeyStateInquiry is the one carve-out from "an agent answers no
// ordinary query".
//
// A child verifying its SIG(0) key with its parent sends a KEY query carrying
// the KeyState EDNS(0) option to the parent's DSYNC UPDATE target
// (queryKeyState), and treats any rcode but NOERROR as failure. When a
// tdns-agent is that target -- a childsync parent it fronts as a secondary --
// the blanket refusal sat BELOW the KeyState wrapper installed at the top of
// DefaultQueryHandler, so the inquiry got a REFUSED reply with the option
// attached, and the channel was dead against every agent.
//
// The carve-out is exactly the inquiry, as newKeyStateInquiryMsg builds it:
// a KEY query carrying a KeyState option in the inquiry state, for a name in
// a zone that offers childsync. Then the query falls through to
// QueryResponder as it does on tdns-auth, which for a delegation point is a
// referral. Everything else the agent is asked stays refused: the agent is
// not in the NS set and must not look like it is, and a KeyState option
// stapled to some other query must not open it up.
func agentAnswersKeyStateInquiry(zd *ZoneData, qtype uint16, opts *edns0.MsgOptions) bool {
	if zd == nil || opts == nil || opts.KeyState == nil || !zd.Option(OptChildSync) {
		return false
	}
	return qtype == dns.TypeKEY && opts.KeyState.KeyState == edns0.KeyStateInquiryKey
}

// RegisterDefaultQueryHandlers registers the default zone-based query handler.
// This is called automatically during TDNS initialization.
// The default handler is registered if (a) zones are configured in the config,
// (b) app type is Agent (agent gets an autozone from SetupAgent, needed for
// SOA/AXFR), or (c) dynamic zones can appear at runtime (persisted dynamic
// config, or API zone-adds allowed) — a zone-less server that mints its first
// zone via `zone add` must not REFUSE its queries. A tdns-auth that gets
// none of these gets AuthoritativeArpaQueryHandler instead (queryHandlerFor).
// Apps that need .server. query support should register ServerQueryHandler themselves.
func RegisterDefaultQueryHandlers(conf *Config) error {
	// Register default query handler if we will have zones to serve:
	// - zones in config (auth, combiner, etc.), or
	// - agent (autozone is created later in SetupAgent; handler will serve SOA/AXFR at query time)
	// - dynamic zones possible: persisted dynamic zones load at startup
	//   (LoadDynamicZoneFiles) and API adds create zones at runtime
	h := queryHandlerFor(conf)
	if h == nil {
		lgHandler.Debug("no zones configured and not agent, skipping default query handler registration")
		return nil
	}
	if err := RegisterQueryHandler(0, h); err != nil {
		return err
	}
	lgHandler.Debug("registered default query handler")
	return nil
}

// queryHandlerFor is the catch-all query handler conf's daemon gets:
// DefaultQueryHandler where it will have zones to serve (see
// RegisterDefaultQueryHandlers), else, for tdns-auth,
// AuthoritativeArpaQueryHandler, so a server with no zones answers
// authoritative.arpa too; else none.
func queryHandlerFor(conf *Config) QueryHandlerFunc {
	needDefault := conf != nil && (len(conf.Zones) > 0 || Globals.App.Type == AppTypeAgent ||
		conf.DynamicZones.ConfigFile != "" || len(conf.DynamicZones.Dynamic.Allowed) > 0)
	switch {
	case needDefault:
		return DefaultQueryHandler
	case Globals.App.Type == AppTypeAuth:
		return AuthoritativeArpaQueryHandler
	}
	return nil
}
