/*
 * Copyright (c) 2024 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package tdns

import (
	"context"
	"fmt"
	"sync"

	imrcore "github.com/johanix/tdns/v2/imr"

	core "github.com/johanix/tdns/v2/core"
	"github.com/johanix/tdns/v2/edns0"
	"github.com/miekg/dns"
)

// advertisesDsyncNotify reports whether the parent zone's local DSYNC
// RRset advertises NOTIFY for the given RRtype. ANY-typed DSYNC RRs
// match every qtype. The DSYNC owner is "_dsync.<zone>" — same lookup
// that ops_dsync.go uses. In-memory zone read; no DNS round-trip.
//
// Returns false if the zone has no DSYNC RRset, no NOTIFY-scheme RR,
// or no RR matching the qtype. The NOTIFY responder uses this to gate
// incoming NOTIFY(CDS)/NOTIFY(CSYNC) before kicking off the async
// scan: a child mis-configured to send NOTIFY at a parent that
// advertises only UPDATE (or only NOTIFY for the other RRtype) gets
// REFUSED + EDENotifyDsyncSchemeNotAdvertised on the first attempt
// instead of a generic parent-publish-failure after attempt-timeout.
func (zd *ZoneData) advertisesDsyncNotify(qtype uint16) bool {
	owner, err := zd.GetOwner(imrcore.DsyncOwnerName(zd.ZoneName))
	if err != nil || owner == nil {
		return false
	}
	rrset := owner.RRtypes.GetOnlyRRSet(core.TypeDSYNC)
	if rrset.RRs == nil {
		return false
	}
	for _, rr := range rrset.RRs {
		prr, ok := rr.(*dns.PrivateRR)
		if !ok {
			continue
		}
		ds, ok := prr.Data.(*core.DSYNC)
		if !ok {
			continue
		}
		if ds.Scheme != core.SchemeNotify || !ds.Usable() {
			continue
		}
		if ds.Type == qtype || ds.Type == dns.TypeANY {
			return true
		}
	}
	return false
}

// NotifyHandlerWithCallback consumes DnsNotifyRequest messages from the DnsNotifyQ channel
// and calls the provided handler function. This allows custom NOTIFY handlers
// (like KDC for confirmation NOTIFYs) to process NOTIFYs via channels.
// handlerFunc: Function that processes a DnsNotifyRequest
func NotifyHandlerWithCallback(ctx context.Context, conf *Config, handlerFunc func(context.Context, *DnsNotifyRequest) error) error {
	dnsnotifyq := conf.Internal.DnsNotifyQ

	lgHandler.Info("DnsNotifyHandler starting (with callback)")
	lgHandler.Debug("DnsNotifyHandler channel info", "capacity", cap(dnsnotifyq))

	for {
		select {
		case <-ctx.Done():
			lgHandler.Info("DnsNotifyHandler: context cancelled")
			return nil
		case dnr, ok := <-dnsnotifyq:
			if !ok {
				lgHandler.Info("DnsNotifyHandler: dnsnotifyq closed")
				return nil
			}
			lgHandler.Debug("received NOTIFY from channel", "qname", dnr.Qname, "from", dnr.ResponseWriter.RemoteAddr())
			if err := handlerFunc(ctx, &dnr); err != nil {
				lgHandler.Error("error in NOTIFY handler", "err", err)
			} else {
				lgHandler.Debug("NOTIFY handler completed successfully")
			}
		}
	}
}

func NotifyHandler(ctx context.Context, conf *Config) error {
	zonech := conf.Internal.RefreshZoneCh
	dnsnotifyq := conf.Internal.DnsNotifyQ
	scannerq := conf.Internal.ScannerQ
	lgHandler.Info("DnsNotifyResponderEngine starting")

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-ctx.Done():
				lgHandler.Info("DnsNotifyResponderEngine: context cancelled")
				return
			case dhr, ok := <-dnsnotifyq:
				if !ok {
					lgHandler.Info("DnsNotifyResponderEngine: dnsnotifyq closed")
					return
				}
				NotifyResponder(ctx, &dhr, zonech, scannerq)
			}

		}
	}()
	wg.Wait()

	lgHandler.Info("DnsNotifyResponderEngine: terminating")
	return nil
}

// TODO: Add per-source rate limiting for NOTIFY messages. An attacker could flood
// the server with NOTIFY messages to trigger excessive zone refreshes and scanner
// scans. Consider a token bucket or sliding window rate limiter keyed by source IP.
// authorizeInboundNotify applies the secondary-side allow-notify ACL and any
// required TSIG to an inbound NOTIFY(SOA). It returns ok=true to proceed, or
// ok=false with the refusal rcode, an EDE code, and a human reason to log and
// return. An empty allow-notify ACL accepts (unsigned) from any resolved primary
// IP, so operators needn't restate the primary list. The server's TsigProvider
// (do53.go) has already verified the MAC; this only checks that the source is
// permitted and that the named key the ACL requires is the one on the wire.
func (zd *ZoneData) authorizeInboundNotify(w dns.ResponseWriter, r *dns.Msg) (ok bool, rcode int, ede uint16, reason string) {
	src, parsed := peerIP(w.RemoteAddr().String())
	if !parsed {
		return false, dns.RcodeRefused, edns0.EDENotifyNotPermitted, "unparseable source address"
	}
	allowed, approvedKeys := zd.allowNotifyDecision(src)
	if !allowed {
		return false, dns.RcodeRefused, edns0.EDENotifyNotPermitted,
			fmt.Sprintf("source %s not permitted by allow-notify", src)
	}
	if err := checkInboundTSIG(w, r, approvedKeys); err != nil {
		ede := edns0.EDETsigValidationFailure
		if r.IsTsig() == nil {
			ede = edns0.EDETsigRequired
		}
		return false, dns.RcodeNotAuth, ede, err.Error()
	}
	return true, dns.RcodeSuccess, 0, ""
}

// writeNotifyReply signs the reply to mirror a verified request TSIG (RFC 8945,
// no-op for unsigned/unverified requests) and writes it. Used for EVERY NOTIFY
// response — success and refusal — so a TSIG-authenticated NOTIFY never sees its
// intended rcode/EDE turn into a TSIG-failure on an unsigned reply.
func writeNotifyReply(dnr *DnsNotifyRequest, m *dns.Msg) {
	signResponseLikeRequest(dnr.ResponseWriter, dnr.Msg, m)
	if err := dnr.ResponseWriter.WriteMsg(m); err != nil {
		lgHandler.Error("NOTIFY: WriteMsg failed", "zone", dnr.Qname, "err", err)
	}
}

func NotifyResponder(ctx context.Context, dnr *DnsNotifyRequest, zonech chan ZoneRefresher, scannerq chan ScanRequest) error {

	qname := dnr.Qname
	// ntype := dnr.Msg.Question[0].Qtype
	if dnr.Msg == nil || len(dnr.Msg.Question) == 0 {
		lgHandler.Warn("received NOTIFY with no question", "zone", qname)
		m := new(dns.Msg)
		m.MsgHdr.Rcode = dns.RcodeFormatError
		m.MsgHdr.Response = true
		m.MsgHdr.Authoritative = true
		if dnr.Msg != nil {
			m.MsgHdr.Id = dnr.Msg.MsgHdr.Id
		}
		edns0.EnsureResponseOPT(m, dnr.Msg, dns.DefaultMsgSize)
		writeNotifyReply(dnr, m)
		return nil
	}
	ntype := dnr.Msg.Question[0].Qtype

	lgHandler.Info("received NOTIFY", "type", dns.TypeToString[ntype], "zone", qname, "from", dnr.ResponseWriter.RemoteAddr())

	m := new(dns.Msg)
	m.SetReply(dnr.Msg)
	m.SetRcode(dnr.Msg, dns.RcodeSuccess)
	m.MsgHdr.Authoritative = true
	// RFC 6891 section 7: a response carries an OPT if and only if the
	// request did, the NOERROR as much as a refusal. Mirrored once, here, so
	// that the EDEs below have it to go into; the DO bit is the request's.
	edns0.EnsureResponseOPT(m, dnr.Msg, dns.DefaultMsgSize)

	// Determine which zone this NOTIFY should target based on the NOTIFY type
	// - NOTIFY(SOA): targets the zone itself (qname)
	// - NOTIFY(CDS/CSYNC): targets the parent zone of qname
	// - NOTIFY(DNSKEY): targets the zone itself (qname) for multi-signer communication
	var zd *ZoneData
	var targetZoneName string

	switch ntype {
	case dns.TypeSOA, dns.TypeDNSKEY:
		// For SOA and DNSKEY, target the zone for qname itself.
		// FindZone walks up from qname so it can return a containing
		// zone for an interior name (e.g. host.example.com. resolves
		// to example.com.). NOTIFY(SOA)/NOTIFY(DNSKEY) for an
		// interior name is not a valid request — refuse it rather
		// than silently refreshing the containing zone.
		zd = FindZone(qname)
		if zd == nil {
			lgHandler.Warn("received NOTIFY for unknown zone, ignoring", "type", dns.TypeToString[ntype], "zone", qname)
			m.SetRcode(dnr.Msg, dns.RcodeRefused)
			edns0.AttachEDEWithExtraText(m, edns0.EDENotifyParentNotAuthoritative,
				fmt.Sprintf("server is not authoritative for %s", qname))
			writeNotifyReply(dnr, m)
			return nil
		}
		if !core.EqualNames(dns.Fqdn(zd.ZoneName), dns.Fqdn(qname)) {
			// FindZone returned a containing zone, not an exact
			// zone match. Could be a child delegation point or a
			// plain interior name; either way we don't accept the
			// NOTIFY against the containing zone.
			if zd.IsChildDelegation(qname) {
				lgHandler.Warn("received NOTIFY for child delegation, ignoring", "type", dns.TypeToString[ntype], "qname", qname)
				m.SetRcode(dnr.Msg, dns.RcodeRefused)
				edns0.AttachEDEWithExtraText(m, edns0.EDENotifyTargetNotChildDelegation,
					fmt.Sprintf("%s is a child delegation, not authoritative on this server", qname))
				writeNotifyReply(dnr, m)
				return nil
			}
			lgHandler.Warn("received NOTIFY for interior name in zone, ignoring", "type", dns.TypeToString[ntype], "qname", qname, "zone", zd.ZoneName)
			m.SetRcode(dnr.Msg, dns.RcodeRefused)
			edns0.AttachEDEWithExtraText(m, edns0.EDENotifyParentNotAuthoritative,
				fmt.Sprintf("%s is not a zone apex on this server (containing zone %s)", qname, zd.ZoneName))
			writeNotifyReply(dnr, m)
			return nil
		}
		targetZoneName = zd.ZoneName

	case dns.TypeCDS, dns.TypeCSYNC:
		// For CDS and CSYNC, find the parent zone locally. FindParentZone
		// walks up from one label in and reads a TLD's empty remainder as the
		// root, so a hosted root is the parent of its TLDs. Stripping the label
		// by hand and handing the rest to FindZone refused every TLD as having
		// "no parent", and FindZone never returns the root anyway.
		if dns.CountLabel(qname) == 0 {
			lgHandler.Warn("NOTIFY(CDS/CSYNC) qname has no parent", "qname", qname)
			m.SetRcode(dnr.Msg, dns.RcodeRefused)
			edns0.AttachEDEWithExtraText(m, edns0.EDENotifyTargetNotChildDelegation,
				fmt.Sprintf("%s has no parent label", qname))
			recordNotifyRefusal(ntype, "", qname, dns.RcodeRefused, edns0.EDENotifyTargetNotChildDelegation,
				fmt.Sprintf("%s has no parent label", qname))
			writeNotifyReply(dnr, m)
			return nil
		}
		zd = FindParentZone(qname)
		if zd == nil {
			lgHandler.Warn("parent zone not authoritative, refusing NOTIFY", "type", dns.TypeToString[ntype], "qname", qname)
			m.SetRcode(dnr.Msg, dns.RcodeNotAuth)
			edns0.AttachEDEWithExtraText(m, edns0.EDENotifyParentNotAuthoritative,
				fmt.Sprintf("server is not authoritative for parent of %s", qname))
			recordNotifyRefusal(ntype, "", qname, dns.RcodeNotAuth, edns0.EDENotifyParentNotAuthoritative,
				fmt.Sprintf("server is not authoritative for parent of %s", qname))
			writeNotifyReply(dnr, m)
			return nil
		}
		if !zd.IsChildDelegation(qname) {
			lgHandler.Warn("qname is not a child delegation in parent zone", "type", dns.TypeToString[ntype], "qname", qname, "parent", zd.ZoneName)
			m.SetRcode(dnr.Msg, dns.RcodeRefused)
			edns0.AttachEDEWithExtraText(m, edns0.EDENotifyTargetNotChildDelegation,
				fmt.Sprintf("%s is not a child delegation of %s", qname, zd.ZoneName))
			recordNotifyRefusal(ntype, zd.ZoneName, qname, dns.RcodeRefused, edns0.EDENotifyTargetNotChildDelegation,
				fmt.Sprintf("%s is not a child delegation of %s", qname, zd.ZoneName))
			writeNotifyReply(dnr, m)
			return nil
		}
		// DSYNC scheme gate: refuse NOTIFY for an RRtype the parent
		// does not advertise NOTIFY for. Catches misconfigured
		// children on the very first push instead of after
		// attempt-timeout. In-memory zone read; no DNS round-trip.
		if !zd.advertisesDsyncNotify(ntype) {
			lgHandler.Warn("parent does not advertise NOTIFY for type, refusing",
				"type", dns.TypeToString[ntype], "parent", zd.ZoneName, "qname", qname)
			m.SetRcode(dnr.Msg, dns.RcodeRefused)
			edns0.AttachEDEWithExtraText(m, edns0.EDENotifyDsyncSchemeNotAdvertised,
				fmt.Sprintf("parent zone %s does not advertise NOTIFY for type %s; ignoring",
					zd.ZoneName, dns.TypeToString[ntype]))
			recordNotifyRefusal(ntype, zd.ZoneName, qname, dns.RcodeRefused, edns0.EDENotifyDsyncSchemeNotAdvertised,
				fmt.Sprintf("the parent does not advertise NOTIFY for %s", dns.TypeToString[ntype]))
			writeNotifyReply(dnr, m)
			return nil
		}
		targetZoneName = zd.ZoneName

	default:
		lgHandler.Warn("unknown NOTIFY type", "type", dns.TypeToString[ntype])
		m.SetRcode(dnr.Msg, dns.RcodeRefused)
		edns0.AttachEDEWithExtraText(m, edns0.EDENotifyUnknownType,
			fmt.Sprintf("NOTIFY for type %s not supported", dns.TypeToString[ntype]))
		writeNotifyReply(dnr, m)
		return nil
	}

	// Authorize NOTIFY(SOA) BEFORE exposing any zone state: an unauthorized or
	// unsigned NOTIFY to an errored zone must get the ACL/TSIG refusal, not the
	// zone-error response (which would leak zone state). CDS/CSYNC/DNSKEY keep
	// their own authorization (checked above) and are intentionally not gated here.
	if ntype == dns.TypeSOA {
		if ok, rcode, ede, reason := zd.authorizeInboundNotify(dnr.ResponseWriter, dnr.Msg); !ok {
			lgHandler.Warn("NOTIFY(SOA) refused", "zone", targetZoneName, "from", dnr.ResponseWriter.RemoteAddr(), "reason", reason)
			recordNotifySoaRefused(dnr, targetZoneName, ede, reason)
			m.SetRcode(dnr.Msg, rcode)
			edns0.AttachEDEWithExtraText(m, ede, reason)
			writeNotifyReply(dnr, m)
			return nil
		}
	}

	// Refuse NOTIFY only when the zone has a service-impacting error
	// (config / agent / DNSSEC). RefreshError and rollover-* errors do
	// NOT block NOTIFY: stale data and unsafe upcoming rollovers don't
	// make the zone unservable.
	if zd.HasServiceImpactingError() {
		lgHandler.Error("zone in error state, refusing NOTIFY", "type", dns.TypeToString[ntype], "qname", qname, "zone", targetZoneName, "errorMsg", zd.ErrorMsg)
		m.SetRcode(dnr.Msg, dns.RcodeServerFailure)
		edns0.AttachEDEWithExtraText(m, edns0.EDENotifyZoneInErrorState,
			fmt.Sprintf("zone %s in error state: %s", targetZoneName, zd.ErrorMsg))
		if ntype == dns.TypeCDS || ntype == dns.TypeCSYNC {
			recordNotifyRefusal(ntype, targetZoneName, qname, dns.RcodeServerFailure, edns0.EDENotifyZoneInErrorState,
				fmt.Sprintf("the parent zone is in error state: %s", zd.ErrorMsg))
		}
		if ntype == dns.TypeSOA {
			recordNotifySoaRefused(dnr, targetZoneName, edns0.EDENotifyZoneInErrorState,
				fmt.Sprintf("zone %s in error state: %s", targetZoneName, zd.ErrorMsg))
		}
		writeNotifyReply(dnr, m)
		return nil
	}

	lgHandler.Info("NOTIFY will be handled", "type", dns.TypeToString[ntype], "qname", qname, "zone", targetZoneName)

	switch ntype {
	case dns.TypeSOA:
		// allow-notify ACL + TSIG were already enforced above (before any
		// zone-state response), so an unauthorized NOTIFY can't observe zone state.
		select {
		case <-ctx.Done():
			// Send immediate failure so NOTIFY sender doesn't block on cancellation
			m.SetRcode(dnr.Msg, dns.RcodeServerFailure)
			recordNotifySoaRefused(dnr, targetZoneName, 0, "server shutting down; the NOTIFY was not acted on")
			writeNotifyReply(dnr, m)
			return nil
		case zonech <- ZoneRefresher{
			Name:         targetZoneName, // send zone name into RefreshEngine
			ZoneStore:    zd.ZoneStore,
			Edns0Options: dnr.Options,
		}:
		}
		recordNotifyAccepted(dnr, targetZoneName)
		lgHandler.Info("refreshing zone on NOTIFY", "type", dns.TypeToString[ntype], "qname", qname, "zone", targetZoneName)

	case dns.TypeCDS, dns.TypeCSYNC:
		// NOTIFY(CDS/CSYNC) targets the parent zone, which should scan the child zone's CDS/CSYNC RRset
		lgHandler.Info("scanning child zone on NOTIFY", "type", dns.TypeToString[ntype], "child", qname, "parentZone", targetZoneName)
		select {
		case <-ctx.Done():
			// Send immediate failure so NOTIFY sender doesn't block on cancellation
			m.SetRcode(dnr.Msg, dns.RcodeServerFailure)
			writeNotifyReply(dnr, m)
			return nil
		case scannerq <- ScanRequest{
			Cmd:          "SCAN",
			ChildZone:    qname, // The child zone name (where CDS/CSYNC RRset is)
			ZoneData:     zd,    // The parent zone data (which will perform the scan)
			RRtype:       ntype,
			Edns0Options: dnr.Options,
		}:
		}

	case dns.TypeDNSKEY:
		// NOTIFY(DNSKEY) targets the zone itself for multi-signer communication
		lgHandler.Info("scanning zone on DNSKEY NOTIFY", "type", dns.TypeToString[ntype], "qname", qname, "zone", targetZoneName)
		select {
		case <-ctx.Done():
			// Send immediate failure so NOTIFY sender doesn't block on cancellation
			m.SetRcode(dnr.Msg, dns.RcodeServerFailure)
			writeNotifyReply(dnr, m)
			return nil
		case scannerq <- ScanRequest{
			Cmd:          "SCAN",
			ChildZone:    qname, // The zone name (where DNSKEY RRset is)
			ZoneData:     zd,    // The zone data (which will perform the scan)
			RRtype:       ntype,
			Edns0Options: dnr.Options,
		}:
		}
	}

	writeNotifyReply(dnr, m)
	return nil
}
