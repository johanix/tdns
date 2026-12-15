/*
 * Copyright (c) 2024 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package tdns

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	// "github.com/gookit/goutil/dump"
	core "github.com/johanix/tdns/v2/core"
	edns0 "github.com/johanix/tdns/v2/edns0"
	"github.com/miekg/dns"
)

type DnsHandlerRequest struct {
	ResponseWriter dns.ResponseWriter
	Msg            *dns.Msg
	Qname          string
}

type DnsUpdateRequest struct {
	ResponseWriter dns.ResponseWriter
	Msg            *dns.Msg
	Wire           []byte // Msg as received, when the transport kept it (requestWire); SIG(0) is verified over it
	Qname          string
	Options        *edns0.MsgOptions
	Status         *UpdateStatus
}

type DnsNotifyRequest struct {
	ResponseWriter dns.ResponseWriter
	Msg            *dns.Msg
	Qname          string
	Options        *edns0.MsgOptions
	Status         *NotifyStatus
}

type DnsQueryRequest struct {
	ResponseWriter dns.ResponseWriter
	Msg            *dns.Msg
	Qname          string
	Qtype          uint16
	Options        *edns0.MsgOptions
}

func UpdateHandler(ctx context.Context, conf *Config) error {
	dnsupdateq := conf.Internal.DnsUpdateQ
	updateq := conf.Internal.UpdateQ

	lgHandler.Info("DnsUpdateResponderEngine starting")

	//	var wg sync.WaitGroup
	//	wg.Add(1)
	//    go func() {
	//		defer wg.Done()
	for {
		select {
		case <-ctx.Done():
			lgHandler.Info("DnsUpdateResponderEngine: context cancelled")
			return nil
		case dhr, ok := <-dnsupdateq:
			if !ok {
				lgHandler.Info("DnsUpdateResponderEngine: dnsupdateq closed")
				return nil
			}
			err := UpdateResponder(ctx, &dhr, updateq)
			if err != nil {
				lgHandler.Error("error from UpdateResponder", "err", err)
			}
		}
	}
}

// applyValidationFailure stamps the response with the rcode and EDE that
// ValidateUpdate / TrustUpdate recorded for a rejected SIG(0) UPDATE, rather
// than a hardcoded guess at the reason. Every rejection path in
// UpdateResponder must use this so they cannot drift apart again — there are
// three (ValidateUpdate, TrustUpdate, ApproveUpdate), and the ApproveUpdate one
// was originally missed.
//
// us.ValidationRcode is authoritative: ValidateUpdate fails closed by
// defaulting it to REFUSED on entry, and TrustUpdate defends the same way, so
// an error return always carries a non-success rcode. The EDE is attached only
// when one was actually selected — an EDE of 0 is "none recorded", not a
// meaningful extended error — and only to the OPT the response mirrors from
// the request (RFC 6891 section 7): a request without one gets no EDE.
func applyValidationFailure(m *dns.Msg, us *UpdateStatus) {
	rcode := int(us.ValidationRcode)
	if rcode == dns.RcodeSuccess {
		// A validation error must never answer NOERROR. ValidateUpdate
		// defaults ValidationRcode to REFUSED on entry, and TrustUpdate
		// defends the same way, precisely so this cannot happen — fail
		// closed if some future path forgets to set it. (Carried over from
		// PR #307, which guarded only the ValidateUpdate branch inline;
		// living in the shared helper it now covers TrustUpdate too.)
		lgHandler.Error("SIG(0) UPDATE rejected but ValidationRcode was left at NOERROR; failing closed with SERVFAIL")
		rcode = dns.RcodeServerFailure
	}
	setUpdateRcode(m, rcode)
	if us.RejectionEDE != 0 {
		edns0.AttachEDEWithExtraText(m, us.RejectionEDE, us.RejectionEDEText)
	}
}

// setUpdateRcode sets the rcode of the UPDATE response m.
//
// BADKEY(17) and BADTIME(18) are extended rcodes: the header field is 4 bits,
// and the upper bits travel in the OPT record, which a response carries only
// if the request did (RFC 6891 section 7). Pack() refuses an Rcode > 0xF with
// no OPT to carry it (ErrExtendedRcode), and the child would see a timeout
// instead of an answer. A delegation-management UPDATE always has an OPT (it
// is FORMERR otherwise, check 1 of draft-ietf-dnsop-delegation-mgmt-via-ddns-03),
// so only a plain RFC 2136 update without one can get here; it is answered
// REFUSED, the nearest rcode that fits the header. The response used to grow
// an OPT of its own for the purpose, which RFC 6891 does not allow.
func setUpdateRcode(m *dns.Msg, rcode int) {
	if rcode > 0xF && m.IsEdns0() == nil {
		lgHandler.Info("extended rcode cannot be sent without an OPT in the request; answering REFUSED",
			"rcode", dns.RcodeToString[rcode])
		rcode = dns.RcodeRefused
	}
	m.SetRcode(m, rcode)
}

func UpdateResponder(ctx context.Context, dur *DnsUpdateRequest, updateq chan UpdateRequest) error {
	// A child's UPDATE is recorded in the delegation-sync log with the answer
	// it gets, whenever that is written: see syncLogUpdateWriter. Updates that
	// turn out not to be a child's are not recorded.
	slw := &syncLogUpdateWriter{ResponseWriter: dur.ResponseWriter}
	// The UPDATE Receiver signs its answers with its own SIG(0) key
	// (draft-ietf-dnsop-delegation-mgmt-via-ddns-03 §"Mutual
	// Authentication"); see receiverSigningWriter for which.
	rsw := &receiverSigningWriter{ResponseWriter: slw, req: dur.Msg, wire: dur.Wire, status: dur.Status}
	w := dns.ResponseWriter(rsw)
	r := dur.Msg
	qname := dur.Qname
	if dur.Status != nil && dur.Status.SourceAddr == "" && dur.ResponseWriter != nil {
		dur.Status.SourceAddr = remoteIP(dur.ResponseWriter.RemoteAddr())
	}

	m := new(dns.Msg)
	m.SetReply(r)
	// RFC 6891 section 7: a response carries an OPT record if and only if the
	// request did. Mirrored here, once, right after SetReply, so that every
	// answer below has it when the request had one -- the refusals that carry
	// an EDE, and the NOERROR an applied update gets, which SetReply alone
	// does not give an OPT -- and none otherwise. The EDE helpers attach only
	// to an OPT that is already there. The DO bit is the request's.
	edns0.EnsureResponseOPT(m, r, dns.DefaultMsgSize)

	lgHandler.Info("received UPDATE", "zone", qname, "updateRRs", len(r.Ns), "additionalRRs", len(r.Extra))

	if len(r.Ns) > 0 {
		lgHandler.Debug("update section RRs", "count", len(r.Ns))
		lgHandler.Debug("update contents", "updates", SprintUpdates(r.Ns))
	}
	if len(r.Extra) > 0 {
		lgHandler.Debug("additional section RRs", "count", len(r.Extra))
		for _, rr := range r.Extra {
			lgHandler.Debug("additional RR", "rr", rr.String())
		}
	}

	// This is a DNS UPDATE, so the Query Section becomes the Zone Section
	zone := qname

	// 1. RFC 2136 §2.3: the zone section names the zone to be updated, however
	// many records the update section holds. Routing a one-record update by
	// its owner instead sent a parent's DS change for a child this server
	// also serves to the child zone, which refused it as an update of its own
	// data.
	//
	// The lookup is FindZone's longest match, not an exact one. A zone
	// section that names a zone served here finds that zone. One that names
	// a name inside a served zone -- a sender that puts the child's name
	// there for its KEY or delegation, or a TLD's name for its delegation --
	// finds the zone that contains it. RFC 2136 would answer NOTAUTH; this is
	// a tolerance, and the NOTZONE check below keeps it to records inside the
	// zone it finds. OrRoot: a hosted root is the zone for any name no more
	// specific hosted zone covers.
	zd := FindZoneOrRoot(qname)
	if zd == nil {
		lgHandler.Warn("zone not found", "qname", qname)
		m.SetRcode(r, dns.RcodeRefused)
		edns0.AttachEDEToResponse(m, edns0.EDEZoneNotFound)
		w.WriteMsg(m)
		return nil // didn't find any zone for that qname
	}
	// From here on the zone being updated is the one found. It differs from
	// the zone section when that names a name inside a served zone, and the
	// updater looks the zone up by this name. Its UPDATE Receiver signs the
	// answers.
	zone = zd.ZoneName
	rsw.zd = zd

	// RFC 2136 §3.4.1.3: every record in the update section must be in the
	// zone being updated. Nothing else enforces it: the classifiers look only
	// at names relative to the zone they were given, so an out-of-zone record
	// would be judged as that zone's own data, with only the update policy's
	// signer check between it and the zone.
	for _, rr := range r.Ns {
		if !dns.IsSubDomain(zd.ZoneName, rr.Header().Name) {
			lgHandler.Warn("update rejected: record outside the zone", "zone", zd.ZoneName, "owner", rr.Header().Name)
			m.SetRcode(r, dns.RcodeNotZone)
			w.WriteMsg(m)
			return nil
		}
	}

	// RFC 2136 §2.4/§3.2: the prerequisite section (the Answer section of an
	// UPDATE) is not evaluated here, and an update that carries one is
	// refused rather than applied without it. Applying it would turn the
	// sender's compare-and-swap into a plain write and answer NOERROR, which
	// is exactly what a sender that bothers with prerequisites relies on not
	// happening. Both mechanisms, SIG(0) and TSIG.
	if len(r.Answer) > 0 {
		lgHandler.Warn("update refused: prerequisites are not supported",
			"zone", zd.ZoneName, "prerequisites", len(r.Answer))
		m.SetRcode(r, dns.RcodeNotImplemented)
		edns0.AttachEDEWithExtraText(m, dns.ExtendedErrorCodeNotSupported,
			"UPDATE prerequisites (RFC 2136 section 2.4) are not supported; nothing was changed")
		w.WriteMsg(m)
		return nil
	}

	// Which mechanism authorizes this update. TSIG when the message carries a
	// TSIG and no SIG(0); a message with a SIG RR takes the SIG(0) path as it
	// always has, a TSIG beside it being transport only.
	viaTsig := r.IsTsig() != nil && !hasSigRR(r.Extra)

	// Refuse UPDATE on a service-impacting error, or when the zone holds
	// no published data to update. Same predicate as the query path in
	// defaultqueryhandlers.go, deliberately: an UPDATE that the query
	// path would answer for must not be refused here, and vice versa.
	// RefreshError alone does not qualify -- a zone with data is still
	// authoritative for its current contents.
	if zd.HasServiceImpactingError() {
		lgHandler.Error("zone in error state", "qname", qname, "errorType", ErrorTypeToString[zd.ErrorType], "errorMsg", zd.ErrorMsg)
		m.SetRcode(r, dns.RcodeServerFailure)
		edns0.AttachEDEToResponse(m, edns0.EDEZoneNotFound)
		w.WriteMsg(m)
		return nil // didn't find any zone for that qname
	}
	if !zd.HasPublishedData() {
		lgHandler.Error("zone holds no published data", "qname", qname, "zone", zd.ZoneName)
		m.SetRcode(r, dns.RcodeServerFailure)
		edns0.AttachEDEToResponse(m, edns0.EDEZoneNotFound)
		w.WriteMsg(m)
		return nil // didn't find any zone for that qname
	}
	// The same withheld guard as the query path.
	if zd.Withheld() {
		lgHandler.Warn("zone is withheld", "qname", qname, "zone", zd.ZoneName)
		m.SetRcode(r, dns.RcodeServerFailure)
		w.WriteMsg(m)
		return nil
	}
	// And the same expire guard as the query path: a zone we may no longer
	// answer for is not one we may accept updates to either.
	if zd.HasExpired() {
		lgHandler.Error("zone has passed SOA EXPIRE since its last confirmed refresh",
			"qname", qname, "zone", zd.ZoneName, "lastRefresh", zd.lastRefresh())
		m.SetRcode(r, dns.RcodeServerFailure)
		w.WriteMsg(m)
		return nil
	}

	// dump.P(zd.Options)
	// dump.P(zd.UpdatePolicy)

	if zd.Option(OptFrozen) {
		lgHandler.Warn("zone is frozen, ignoring update", "zone", zd.ZoneName, "owner", qname)
		m.SetRcode(r, dns.RcodeRefused)
		edns0.AttachEDEToResponse(m, edns0.EDEZoneFrozen)
		w.WriteMsg(m)
		return nil
	}

	// isdel := false

	lgHandler.Debug("setting update type", "zone", zd.ZoneName, "qname", qname)

	// 0. Is this key material for a child rather than delegation data? That is
	// decided by what the update section CONTAINS, so it is asked before the
	// QNAME-shaped questions below: the bootstrap ceremony arrives with the
	// RFC 2136 QNAME (the parent zone) while a bare KEY upload arrives with
	// the child's own name, and the two are the same request.
	if child, ok := zd.classifyTruststoreUpdate(r.Ns); ok {
		lgHandler.Info("update carries child key material", "child", child)
		dur.Status.Type = updateTypeTruststore
		dur.Status.ChildZone = child
		slw.setChild(zd.ZoneName, child, SyncMechUpdateKey, r.Ns)
		// Deliberately not gated on allow-child-updates: a truststore update
		// writes no zone content at all. ApproveTrustUpdate is its gate.
	} else if keyRR := zd.childKeyRR(r.Ns); keyRR != nil {
		// Key material for a child that step 0 could not accept as a clean
		// truststore update. Two kinds, answered differently.
		if isChild, child := zd.classifyDelegationUpdate(r.Ns); isChild && child != "" && !viaTsig {
			// KEY records and delegation records of ONE child: a
			// delegation-management UPDATE that mixes the two kinds of change
			// the draft keeps apart ("An UPDATE message MUST NOT contain both
			// changes to the delegation information and changes to the KEY
			// RRset", §"Sending the UPDATE"). That is a format error, check 1,
			// answered after the admission gate like any other check. Classed
			// as the CHILD-UPDATE it is, so that the gate and the sync log
			// treat it as one.
			lgHandler.Info("update mixes KEY and delegation records of one child", "child", child)
			dur.Status.Type = updateTypeChild
			dur.Status.ChildZone = child
			dur.Status.KeyAndDelegationMixed = true
			slw.setChild(zd.ZoneName, child, SyncMechUpdate, r.Ns)
			if !zd.Option(OptAllowChildUpdates) {
				lgHandler.Warn("zone does not allow child updates, ignoring", "zone", zd.ZoneName, "child", child)
				m.SetRcode(r, dns.RcodeRefused)
				edns0.AttachEDEToResponse(m, edns0.EDEZoneUpdatesNotAllowed)
				w.WriteMsg(m)
				return nil
			}
		} else {
			// Keys for two children, or a key beside another child's
			// records, or any of it under TSIG. Refused HERE, because the
			// classifiers below would both decline it and drop it into
			// ZONE-UPDATE, where updatepolicy.zone -- which has no notion of
			// zone cuts -- would be the only thing standing between a child's
			// KEY and the parent zone.
			lgHandler.Warn("update rejected: child key material that does not identify a single child",
				"zone", zd.ZoneName, "owner", keyRR.Header().Name, "updateRRs", len(r.Ns))
			slw.setChild(zd.ZoneName, keyRR.Header().Name, SyncMechUpdateKey, r.Ns)
			m.SetRcode(r, dns.RcodeRefused)
			edns0.AttachEDEToResponse(m, edns0.EDEZoneUpdateRRtypeNotAllowed)
			w.WriteMsg(m)
			return nil
		}
	} else if core.EqualNames(qname, zd.ZoneName) {
		// Per RFC 2136 the QNAME is the zone being updated, so the apex here
		// says nothing about what is being changed. The update section does.
		isChildUpdate, childDel := zd.classifyDelegationUpdate(r.Ns)

		if isChildUpdate && childDel != "" {
			lgHandler.Info("update targets child delegation", "child", childDel)
			dur.Status.Type = updateTypeChild
			dur.Status.ChildZone = childDel
			slw.setChild(zd.ZoneName, childDel, SyncMechUpdate, r.Ns)
			if !zd.Option(OptAllowChildUpdates) {
				lgHandler.Warn("zone does not allow child updates, ignoring", "zone", zd.ZoneName, "child", childDel)
				m.SetRcode(r, dns.RcodeRefused)
				edns0.AttachEDEToResponse(m, edns0.EDEZoneUpdatesNotAllowed)
				w.WriteMsg(m)
				return nil
			}
		} else if child, ok := zd.nullUpdateChild(r, viaTsig); ok {
			// A null UPDATE: a child asking about the state of its key
			// (draft-ietf-dnsop-delegation-mgmt-via-ddns-03 §"Rolling the
			// SIG(0) Key and Re-bootstrapping"). It is a child's request, so
			// allow-child-updates admits it and allow-updates, which is about
			// the zone's own data, does not come into it. It used to be a
			// ZONE-UPDATE, refused on a parent that takes no updates to its
			// own data, and handed to the ZoneUpdater on one that does.
			lgHandler.Info("null UPDATE from child", "child", child)
			dur.Status.Type = updateTypeNull
			dur.Status.ChildZone = child
			slw.setChild(zd.ZoneName, child, SyncMechUpdateNull, nil)
			if !zd.Option(OptAllowChildUpdates) {
				lgHandler.Warn("zone does not allow child updates, ignoring null UPDATE", "zone", zd.ZoneName, "child", child)
				m.SetRcode(r, dns.RcodeRefused)
				edns0.AttachEDEToResponse(m, edns0.EDEZoneUpdatesNotAllowed)
				w.WriteMsg(m)
				return nil
			}
		} else {
			dur.Status.Type = "ZONE-UPDATE"
			// Name the owner that could not be placed, not the QNAME. The
			// QNAME is SUPPOSED to be the apex here (RFC 2136: it is the zone
			// being updated), so reporting that says nothing about why this
			// was not a child update -- and reads as "the name you tried to
			// update was the apex", which is usually false.
			unplaced := qname
			if len(r.Ns) > 0 {
				unplaced = r.Ns[0].Header().Name
			}
			zd.Logger.Printf("UpdateResponder: zone %s: no child delegation covers owner %s; treating as ZONE-UPDATE",
				zd.ZoneName, unplaced)
			if !zoneUpdatesAdmitted(zd, viaTsig) {
				lgHandler.Warn("zone does not allow updates to auth data, ignoring", "zone", zd.ZoneName, "qname", qname, "tsig", viaTsig)
				m.SetRcode(r, dns.RcodeRefused)
				edns0.AttachEDEToResponse(m, edns0.EDEZoneUpdatesNotAllowed)
				w.WriteMsg(m)
				return nil
			}
		}
		// 2. Is qname a zone cut for a child zone? Then this is delegation
		// data for that child. The KEY case that used to be split out here is
		// gone: step 0 above answers it for every message shape, rather than
		// only for an update section holding exactly one record.
	} else if zd.IsChildDelegation(qname) {
		zd.Logger.Printf("UpdateResponder: zone %s: qname %s is the name of an existing child zone",
			zd.ZoneName, qname)
		dur.Status.Type = updateTypeChild
		dur.Status.ChildZone = qname
		slw.setChild(zd.ZoneName, qname, SyncMechUpdate, r.Ns)
		if !zd.Option(OptAllowChildUpdates) {
			lgHandler.Warn("zone does not allow child updates, ignoring", "zone", zd.ZoneName, "qname", qname)
			m.SetRcode(r, dns.RcodeRefused)
			edns0.AttachEDEToResponse(m, edns0.EDEZoneUpdatesNotAllowed)
			w.WriteMsg(m)
			return nil
		}

		// 3. Does qname exist in auth zone?
		// XXX: It doesn't have to exist!
	} else {
		dur.Status.Type = "ZONE-UPDATE"
		zd.Logger.Printf("UpdateResponder: qname %s is in auth zone %s", qname, zd.ZoneName)
		if !zoneUpdatesAdmitted(zd, viaTsig) {
			lgHandler.Warn("zone does not allow updates to auth data, ignoring", "zone", zd.ZoneName, "qname", qname, "tsig", viaTsig)
			m.SetRcode(r, dns.RcodeRefused)
			edns0.AttachEDEToResponse(m, edns0.EDEZoneUpdatesNotAllowed)
			w.WriteMsg(m)
			return nil
		}
	}

	// Now we know that the update is for the zd.ZoneName zone, whether it is a
	// delegation-management UPDATE from a child or an update of the zone's own
	// data. Either way it is authenticated and then judged against policy.
	//
	// A SIG(0) key is never looked up in the DNS here: an unknown signer is
	// BADKEY, and the child bootstraps its key (draft check 2). The zone's own
	// SIG(0) keys are in the truststore, trusted, so an update of the zone's
	// own data signed by one of them validates and is trusted.

	// applyValidationFailure is deliberately shared by all three rejection
	// paths below: ValidateUpdate, TrustUpdate, and ApproveUpdate. They
	// previously each hardcoded
	// their own rcode + EDE, and correcting only one of them is exactly how
	// they drifted apart: the TrustUpdate path was fixed to relay the recorded
	// values while the ValidateUpdate path kept answering SERVFAIL + "key not
	// known" for what is actually FORMERR + a format error — mislabelling a
	// malformed request as a server-side fault and directing the child at
	// bootstrapping a key, which does not fix a malformed message.
	if viaTsig {
		return zd.respondTsigUpdate(ctx, w, m, r, dur, updateq)
	}

	// draft-ietf-dnsop-delegation-mgmt-via-ddns-03 §"Processing the UPDATE in
	// the UPDATE Receiver", check 1 (format), for a delegation-management
	// UPDATE only, after the admission gates and before any signature work.
	// An ordinary RFC 2136 update of the zone's own data is not held to it:
	// the draft does not cover those, and nsupdate-style clients do not always
	// send an OPT.
	if isDelegationManagementUpdate(dur.Status.Type) {
		if r.IsEdns0() == nil {
			// "An UPDATE MUST include an OPT record": the answers this
			// mechanism uses (BADKEY, BADTIME, the EDEs) cannot be conveyed
			// without one. FORMERR fits the header, and the response carries
			// no OPT and so no EDE, because the request had none.
			lgHandler.Warn("delegation-management UPDATE without an OPT record: FORMERR",
				"zone", zd.ZoneName, "child", dur.Status.ChildZone, "type", dur.Status.Type)
			dur.Status.ValidationRcode = dns.RcodeFormatError
			setUpdateRcode(m, dns.RcodeFormatError)
			w.WriteMsg(m)
			return nil
		}
		if dur.Status.KeyAndDelegationMixed {
			lgHandler.Warn("delegation-management UPDATE mixes KEY and delegation records: FORMERR",
				"zone", zd.ZoneName, "child", dur.Status.ChildZone)
			dur.Status.ValidationRcode = dns.RcodeFormatError
			dur.Status.RejectionEDE = edns0.EDESig0FormatError
			dur.Status.RejectionEDEText = "an UPDATE changes the delegation or the KEY RRset, never both"
			applyValidationFailure(m, dur.Status)
			w.WriteMsg(m)
			return nil
		}
	}

	err := zd.ValidateUpdate(ctx, r, dur.Wire, dur.Status)
	if err != nil {
		zd.Logger.Printf("Error from ValidateUpdate(): %v", err)
		applyValidationFailure(m, dur.Status)
		w.WriteMsg(m)
		return err
	}

	// The null UPDATE rate limit, per child (§"Denial of Service"). Taken
	// only once a signature by a key named as the child has verified, so
	// that null UPDATEs anyone can forge in a child's name -- unsigned by the
	// child, or carrying a verified signature of some other key beside a
	// bogus one naming the child -- cannot use up that child's allowance. An
	// unknown key is BADKEY at no cost anyway, and check 5 refuses a null
	// UPDATE that the child's own key did not sign.
	if dur.Status.Type == updateTypeNull && validatedSignerNamed(dur.Status, dur.Status.ChildZone) &&
		!nullUpdates.allow(dur.Status.ChildZone, time.Now()) {
		return zd.refuseRateLimitedNullUpdate(w, m, dur.Status)
	}

	// Now we have the update validated by one or more keys, but we don't yet know if any of these keys
	// are trusted.

	err = zd.TrustUpdate(r, dur.Status)
	if err != nil {
		zd.Logger.Printf("Error from TrustUpdate(): %v", err)
		applyValidationFailure(m, dur.Status)
		w.WriteMsg(m)
		return err
	}

	// The bootstrap UPDATE rate limit, per source address (§"Denial of
	// Service"). Taken once the self-signature has verified, so that only a
	// bootstrap UPDATE that would make the receiver store a key and verify it
	// counts, and before anything is stored. A re-send for a key already
	// queued makes the receiver neither store nor verify anything, and is not
	// counted. Every key upload not signed by a trusted key is such a
	// bootstrap, whatever its signature type says: the re-upload of a key
	// whose row kept DnssecValidated is "by-dnssec-validated", and is stored
	// untrusted and verified all the same.
	if dur.Status.Type == updateTypeTruststore && !dur.Status.ValidatedByTrustedKey && !dur.Status.BootstrapQueued &&
		!bootstrapUpdates.allow(bootstrapSourceKey(dur.Status.SourceAddr), time.Now()) {
		return zd.refuseRateLimitedBootstrap(w, m, dur.Status)
	}

	lgHandler.Info("update status", "type", dur.Status.Type, "rcode", dur.Status.ValidationRcode, "validated", dur.Status.Validated, "trusted", dur.Status.ValidatedByTrustedKey, "signer", dur.Status.SignerName)

	// Check 5 (authorization): a delegation-management UPDATE signed by a
	// trusted key is allowed only if that key's name is the child's, exactly
	// (authorizedChildSigner). The signer it names is the one the update
	// policy then judges. A bootstrap UPDATE whose key is not yet trusted is
	// exempt (check 4 sends it to the bootstrap instead), and so is anything
	// that is not a delegation-management UPDATE.
	if isDelegationManagementUpdate(dur.Status.Type) && dur.Status.ValidatedByTrustedKey {
		signer := authorizedChildSigner(dur.Status)
		if signer == nil {
			lgHandler.Warn("delegation-management UPDATE refused: not signed by the child's own trusted key",
				"zone", zd.ZoneName, "child", dur.Status.ChildZone, "signer", dur.Status.SignerName, "type", dur.Status.Type)
			dur.Status.Approved = false
			dur.Status.ValidationRcode = dns.RcodeRefused
			dur.Status.RejectionEDE = edns0.EDEZoneUpdateOwnerOutsidePolicy
			dur.Status.RejectionEDEText = fmt.Sprintf("signer %s is not the child %s; only the child's own SIG(0) key may change its delegation",
				dur.Status.SignerName, dur.Status.ChildZone)
			applyValidationFailure(m, dur.Status)
			w.WriteMsg(m)
			return nil
		}
		dur.Status.SignerName = signer.Name
	}

	// A null UPDATE is answered here and goes no further: there is nothing to
	// approve and nothing to apply.
	if dur.Status.Type == updateTypeNull {
		return zd.answerNullUpdate(w, m, dur.Status)
	}

	if dur.Status.ValidationRcode != dns.RcodeSuccess {
		lgHandler.Error("error verifying DNS UPDATE, most likely ignoring contents")
		// Don't return here: the final rcode and EDE are decided after
		// ApproveUpdate returns (see below).
	}

	approved, updatezone, err := zd.ApproveUpdate(zone, dur.Status, r)
	dur.Status.Approved = approved
	if !updatezone {
		dur.Status.Type = updateTypeTruststore
	}
	if err != nil {
		lgHandler.Error("error from ApproveUpdate, ignoring update", "err", err)
		// Even on internal error, send a response with the validation
		// rcode + EDE so the child sees something coherent. This is the
		// third rejection path and it needs the same two guards as the
		// other two: ApproveUpdate only errors on an unknown update type,
		// which it reaches with validation having SUCCEEDED — so relaying
		// ValidationRcode raw would answer NOERROR for an update that was
		// never applied.
		applyValidationFailure(m, dur.Status)
		w.WriteMsg(m)
		return err
	}

	// Decide the final wire rcode + EDE based on the combined
	// validation + approval outcome, then write the response.
	// Rollover-overhaul phase 11 moved this from before ApproveUpdate
	// to after it: the previous order made policy-rejected updates
	// look like NOERROR-but-don't-publish to the child, which the
	// rollover engine had no way to distinguish from a true publish-
	// pipeline failure on the parent side.
	finalRcode := int(dur.Status.ValidationRcode)
	if !dur.Status.Approved && dur.Status.ValidationRcode == dns.RcodeSuccess {
		// Validation succeeded but approval rejected — REFUSED is the
		// right wire rcode (NOERROR would be a wire-protocol lie).
		finalRcode = dns.RcodeRefused
	}
	if dur.Status.RejectionEDE != 0 {
		edns0.AttachEDEWithExtraText(m, dur.Status.RejectionEDE, dur.Status.RejectionEDEText)
	}

	// A rejected update is answered immediately: there is nothing to wait for.
	// An approved one is NOT answered here -- see below, where the response is
	// sent only after the update has actually been applied.
	if !dur.Status.Approved {
		setUpdateRcode(m, finalRcode)
		w.WriteMsg(m)
		lgHandler.Warn("ApproveUpdate rejected the update, ignored")
		for _, rr := range r.Ns {
			switch rr.Header().Class {
			case dns.ClassINET:
				lgHandler.Warn(fmt.Sprintf("REJECTED[ADD]: %s", rr.String()))
			case dns.ClassNONE:
				lgHandler.Warn(fmt.Sprintf("REJECTED[DEL]: %s", rr.String()))
			case dns.ClassANY:
				lgHandler.Warn(fmt.Sprintf("REJECTED[DEL-rrset]: %s %s",
					rr.Header().Name, dns.TypeToString[rr.Header().Rrtype]))
			}
		}
		return nil
	}

	if dur.Status.ValidationRcode == dns.RcodeSuccess {
		zd.Logger.Printf("DnsEngine: Update validated and approved. Queued for zone update.")
	} else {
		zd.Logger.Printf("DnsEngine: Update NOT validated BUT still approved. Queued for zone update.")
	}

	// An accepted delegation-management UPDATE: its signature's inception is
	// the key's last accepted inception from now on (§"Replay"). For a change
	// signed by the child's trusted key that is the key check 5 named; for a
	// bootstrap UPDATE it is the key being bootstrapped, which the ZoneUpdater
	// stores with it.
	if isDelegationManagementUpdate(dur.Status.Type) {
		accepted := firstValidatedSigner(dur.Status)
		if dur.Status.ValidatedByTrustedKey {
			accepted = authorizedChildSigner(dur.Status)
		}
		if err := zd.noteAcceptedSigner(dur.Status, accepted); err != nil {
			refuseUnrecordedUpdate(w, m, dur.Status)
			return err
		}
	}

	// A bootstrap UPDATE re-sent for a key that is already queued for
	// validation: NOERROR, and nothing is handed to the ZoneUpdater, so the
	// stored key and the verification already under way are left alone
	// (reBootstrapDecision). Its signature's inception was recorded above.
	if dur.Status.BootstrapQueued {
		// One thing a re-send can add: the DEL ANY KEY of the ceremony, when
		// the upload that queued the key was a plain ADD. It is kept on the
		// key's row, to take effect at the promotion as it would have.
		if s := queuedBootstrapSigner(dur.Status); s != nil && s.BootstrapQueuedDel && zd.KeyDB != nil {
			if err := zd.KeyDB.keepQueuedKeyDel(s.Name, s.KeyId, &s.Sig0Key.Key); err != nil {
				text := "the receiver could not record the DEL ANY KEY; retry"
				if errors.Is(err, errQueuedKeyChanged) {
					text = "the key's state changed while this UPDATE was processed; retry"
					lgHandler.Info("the queued key changed under a re-sent bootstrap UPDATE; answering SERVFAIL for the child to retry",
						"zone", zd.ZoneName, "signer", s.Name, "keyid", s.KeyId)
				} else {
					lgHandler.Error("could not keep the DEL ANY KEY of a re-sent bootstrap UPDATE",
						"zone", zd.ZoneName, "signer", s.Name, "keyid", s.KeyId, "err", err)
				}
				dur.Status.Approved = false
				setUpdateRcode(m, dns.RcodeServerFailure)
				edns0.AttachEDEWithExtraText(m, edns0.EDEZoneUpdateNotApplied, text)
				w.WriteMsg(m)
				return err
			}
		}
		lgHandler.Info("bootstrap UPDATE re-sent for a key already queued for validation; answering NOERROR, key and verification left as they are",
			"zone", zd.ZoneName, "child", dur.Status.ChildZone, "signer", dur.Status.SignerName)
		setUpdateRcode(m, dns.RcodeSuccess)
		w.WriteMsg(m)
		return nil
	}

	// dump.P(dur.Status)
	lgHandler.Info("update queued for zone update", "cmd", dur.Status.Type, "zone", zone, "validated", dur.Status.Validated, "trusted", dur.Status.ValidatedByTrustedKey)

	req := UpdateRequest{
		Cmd:       dur.Status.Type,
		ZoneName:  zone,
		Actions:   r.Ns,
		Validated: dur.Status.Validated,
		Trusted:   dur.Status.ValidatedByTrustedKey,
		Status:    dur.Status,
	}

	// A zone that syncs its own delegation: an update that removes a
	// nameserver goes to the parent before it is applied, a network round trip
	// of up to parentFirstTimeout, and every other update to the zone waits for
	// it (delegation_parent_first.go). This goroutine serves every UPDATE on the
	// server -- including, when the parent is served here too, the very UPDATE
	// that round trip sends -- so neither the round trip nor the wait may
	// happen on it. The update runs on its own goroutine and answers the client
	// when it is done. The DNS handler does not wait for this function either
	// way.
	if req.Cmd == "ZONE-UPDATE" && zd.syncsOwnDelegation() {
		go zd.answerOwnDelegationUpdate(ctx, w, m, req, updateq, finalRcode)
		return nil
	}

	return answerWhenApplied(ctx, w, m, req, updateq, finalRcode)
}

// maxUpdatesAwaitingAnswer bounds how many DNS UPDATEs may wait for their
// publish at once. Each holds a goroutine for at most updateWaitBound.
const maxUpdatesAwaitingAnswer = 256

// updatesAwaitingAnswer holds a slot per update that has been handed to the
// ZoneUpdater and not yet answered.
var updatesAwaitingAnswer = make(chan struct{}, maxUpdatesAwaitingAnswer)

// answerWhenApplied hands an approved update to the ZoneUpdater and answers the
// client once it has been applied, without holding up the next update.
//
// UpdateHandler is one goroutine serving every UPDATE on the server. Under the
// publish gate an update to a busy zone is answered only after the publish
// that carries it, up to a cadence later. Waiting for that here made every
// UPDATE on the server, to any zone, queue behind the publish of the one
// before it: a burst of N updates took N cadences, and a UDP client heard
// nothing meanwhile and retransmitted.
//
// The hand-over stays on the caller's goroutine, so updates reach the
// ZoneUpdater in the order they arrived. Only the wait for the outcome and the
// answer move to a goroutine of their own. Past maxUpdatesAwaitingAnswer the
// update is not handed over and the client is told SERVFAIL at once, which it
// retries.
func answerWhenApplied(ctx context.Context, w dns.ResponseWriter, m *dns.Msg, req UpdateRequest,
	updateq chan UpdateRequest, finalRcode int) error {

	slots := updatesAwaitingAnswer
	select {
	case slots <- struct{}{}:
	default:
		lgHandler.Warn("too many updates waiting to be applied; answering SERVFAIL",
			"zone", req.ZoneName, "limit", maxUpdatesAwaitingAnswer)
		m.SetRcode(m, dns.RcodeServerFailure)
		edns0.AttachEDEWithExtraText(m, edns0.EDEZoneUpdateNotApplied,
			"too many updates waiting to be applied; retry")
		w.WriteMsg(m)
		return nil
	}

	respch, err := handOverUpdate(ctx, req, updateq)
	if err != nil {
		<-slots
		return err
	}
	go func() {
		defer func() { <-slots }()
		answerUpdateOutcome(w, m, req, respch, finalRcode)
	}()
	return nil
}

// answerAfterApply hands an approved update to the ZoneUpdater and answers the
// client once it has been applied, waiting for that on the caller's goroutine.
// For a caller that must not go on until the update is applied, such as one
// holding the zone's delegation lock (answerOwnDelegationUpdate).
func answerAfterApply(ctx context.Context, w dns.ResponseWriter, m *dns.Msg, req UpdateRequest,
	updateq chan UpdateRequest, finalRcode int) error {

	respch, err := handOverUpdate(ctx, req, updateq)
	if err != nil {
		return err
	}
	answerUpdateOutcome(w, m, req, respch, finalRcode)
	return nil
}

// handOverUpdate puts an approved update on the ZoneUpdater's queue with a
// reply channel, and returns that channel.
func handOverUpdate(ctx context.Context, req UpdateRequest, updateq chan UpdateRequest) (chan ZoneUpdateResult, error) {

	// RFC 2136 §3.4.2.5: a NOERROR response means the requested update HAS been
	// made. Answering as soon as the request was queued makes that a statement
	// of intent rather than of fact -- the client is told the change is safe
	// while it is still a message on a channel, and a crash or a refusal in the
	// updater loses it silently after the client was told otherwise.
	//
	// So: hand the request over with a reply channel and answer only once the
	// update has been applied, persisted and published. Buffered, so the
	// updater's non-blocking send always lands even if the wait below has
	// already timed out.
	respch := make(chan ZoneUpdateResult, 1)

	// XXX: This should be separated into updates to auth data in the zone and updates to child data.
	//
	// Cancellable. A bare send here blocked forever if the updater had already
	// stopped -- and the updater exits on the SAME root context, so at shutdown
	// this was a handoff to a queue nobody would ever read again, holding the
	// DNS update engine open indefinitely. The waiter below is answered with a
	// failure rather than left hanging.
	req.Resp = respch

	select {
	case updateq <- req:
	case <-ctx.Done():
		lgHandler.Info("shutting down before the update could be handed to the updater",
			"zone", req.ZoneName, "type", req.Cmd)
		return nil, fmt.Errorf("update for %s not queued: %w", req.ZoneName, ctx.Err())
	}
	return respch, nil
}

// answerUpdateOutcome waits for the outcome of a handed-over update, at most
// updateWaitBound, and answers the client with it.
func answerUpdateOutcome(w dns.ResponseWriter, m *dns.Msg, req UpdateRequest, respch chan ZoneUpdateResult, finalRcode int) {
	select {
	case res := <-respch:
		var notInZone *ChildDeleteNotInZoneError
		switch {
		case errors.As(res.Err, &notInZone):
			// A delete of a record the zone does not hold: refused, nothing
			// in the update applied, as a failed "RR exists" prerequisite is
			// (RFC 2136 §3.2.5). Not SERVFAIL, which the child would retry
			// unchanged.
			lgHandler.Warn("update deletes a record the zone does not hold; answering NXRRSET",
				"zone", req.ZoneName, "error", res.Err)
			m.SetRcode(m, dns.RcodeNXRrset)
			text := res.Err.Error()
			if len(text) > 300 {
				text = text[:300]
			}
			edns0.AttachEDEWithExtraText(m, edns0.EDEZoneUpdateNotApplied, text)
		case res.Err != nil:
			// The update was refused or could not be made durable. SERVFAIL is
			// the honest answer: the client learns to retry or escalate,
			// instead of believing a change that was never made.
			lgHandler.Error("update was not applied; answering SERVFAIL",
				"zone", req.ZoneName, "error", res.Err)
			m.SetRcode(m, dns.RcodeServerFailure)
			edns0.AttachEDEToResponse(m, edns0.EDEZoneUpdateNotApplied)
		default:
			m.SetRcode(m, finalRcode)
		}

	case <-time.After(updateWaitBound(req.ZoneName)):
		// The updater is a single goroutine serving every zone, so a slow or
		// wedged apply shows up here. Do NOT answer NOERROR on a timeout: the
		// update may yet be applied, but we no longer know, and the whole point
		// of this wait is to stop claiming otherwise. SERVFAIL is retryable and
		// an RFC 2136 update is idempotent, so a retry that arrives after a
		// late apply is harmless.
		lgHandler.Error("timed out waiting for the update to be applied; answering SERVFAIL",
			"zone", req.ZoneName, "timeout", updateWaitBound(req.ZoneName))
		m.SetRcode(m, dns.RcodeServerFailure)
		edns0.AttachEDEToResponse(m, edns0.EDEZoneUpdateApplyTimeout)
	}
	w.WriteMsg(m)
}

// answerOwnDelegationUpdate applies an update to a zone that syncs its own
// delegation, holding the zone's delegation lock, and answers the client. A
// nameserver removal goes to the parent first. A DNS UPDATE has no way to say
// "apply it anyway", so a removal the parent does not confirm is REFUSED, with
// the parent's reason in the EDE.
func (zd *ZoneData) answerOwnDelegationUpdate(ctx context.Context, w dns.ResponseWriter, m *dns.Msg,
	req UpdateRequest, updateq chan UpdateRequest, finalRcode int) {

	unlock := zd.lockDelegationChanges()
	defer unlock()

	handled, msg, err := zd.applyParentFirst(ctx, req, false, dnsZoneUpdateSubmitter(updateq), parentConfirmerFor(zd))
	if !handled {
		// Removes no nameserver: applied as before, but still in turn.
		if aerr := answerAfterApply(ctx, w, m, req, updateq, finalRcode); aerr != nil {
			lgHandler.Error("error from answerAfterApply", "zone", req.ZoneName, "err", aerr)
		}
		return
	}
	if err != nil {
		rcode := dns.RcodeServerFailure
		var notConfirmed *ParentNotConfirmedError
		if errors.As(err, &notConfirmed) {
			rcode = dns.RcodeRefused
		}
		lgHandler.Error("update not applied", "zone", req.ZoneName, "rcode", dns.RcodeToString[rcode], "err", err)
		m.SetRcode(m, rcode)
		text := err.Error()
		if len(text) > 300 {
			text = text[:300]
		}
		edns0.AttachEDEWithExtraText(m, edns0.EDEZoneUpdateNotApplied, text)
	} else {
		lgHandler.Info("update applied parent-first", "zone", req.ZoneName, "msg", msg)
		m.SetRcode(m, finalRcode)
	}
	w.WriteMsg(m)
}

// dnsZoneUpdateSubmitter applies one step of a parent-first update through the
// ZoneUpdater, for the DNS UPDATE channel. Bounded on both sides: the steps run
// detached from any cancellation, so a stopped updater must not hold them
// forever.
func dnsZoneUpdateSubmitter(updateq chan UpdateRequest) zoneUpdateSubmitter {
	return func(ctx context.Context, ur UpdateRequest) (ZoneUpdateResult, error) {
		respch := make(chan ZoneUpdateResult, 1)
		ur.Resp = respch
		select {
		case updateq <- ur:
		case <-ctx.Done():
			return ZoneUpdateResult{}, fmt.Errorf("update for %s not queued: %w", ur.ZoneName, ctx.Err())
		case <-time.After(5 * time.Second):
			return ZoneUpdateResult{}, fmt.Errorf("timed out queueing the update for zone %s", ur.ZoneName)
		}
		select {
		case res := <-respch:
			return res, nil
		case <-ctx.Done():
			return ZoneUpdateResult{}, fmt.Errorf("stopped waiting for the update to %s: %w", ur.ZoneName, ctx.Err())
		case <-time.After(updateWaitBound(ur.ZoneName)):
			return ZoneUpdateResult{}, fmt.Errorf("timed out after %s waiting for the update to %s to be applied;"+
				" it may or may not have taken effect", updateWaitBound(ur.ZoneName), ur.ZoneName)
		}
	}
}

// UpdateApplyTimeout bounds how long an UPDATE responder waits for the
// ZoneUpdater to apply, persist and publish a change before giving up and
// answering SERVFAIL. Generous: the wait covers a database write and, on a
// signed zone, re-signing the affected RRsets.
const UpdateApplyTimeout = 10 * time.Second

// twiceCadence is twice the zone's publish cadence, the longest a change can
// wait for the gate's publish plus one cadence of margin; zero for a zone
// that is not registered.
func twiceCadence(zone string) time.Duration {
	if zd, ok := Zones.Get(zone); ok && zd != nil {
		return 2 * publishCadenceForZone(zd)
	}
	return 0
}

// updateWaitBound is how long a sender waits for its change to be applied,
// persisted and published: the larger of UpdateApplyTimeout and twice the
// zone's cadence. A wait equal to the cadence loses the race with the gate.
func updateWaitBound(zone string) time.Duration {
	return max(UpdateApplyTimeout, twiceCadence(zone))
}

// Returns approved, updatezone, error
func (zd *ZoneData) ApproveUpdate(zone string, us *UpdateStatus, r *dns.Msg) (bool, bool, error) {
	// dump.P(us)
	switch us.Type {
	case updateTypeChild:
		return zd.ApproveChildUpdate(zone, us, r)
	case "ZONE-UPDATE":
		return zd.ApproveAuthUpdate(zone, us, r)
	case updateTypeTruststore:
		// XXX: Perhaps there should be a separate function for approval of truststore updates?
		// XXX: Then the ApproveChildUpdate() could be simplified.
		return zd.ApproveTrustUpdate(zone, us, r)
	default:
		return false, false, fmt.Errorf("ApproveUpdate: unknown update type: %s", us.Type)
	}
}

// Child updates are validated updates for child delegation data, signed by
// the child's trusted key.
// Returns approved, updatezone, error
func (zd *ZoneData) ApproveChildUpdate(zone string, us *UpdateStatus, r *dns.Msg) (bool, bool, error) {
	lgHandler.Info("analysing child update", "validated", us.ValidationRcode == dns.RcodeSuccess && us.Validated,
		"policyType", zd.UpdatePolicy.Child.Type, "allowedRRtypes", zd.UpdatePolicy.Child.RRtypes)

	// A CHILD-UPDATE carries delegation data. Key material is a truststore
	// matter, and step 0 of UpdateResponder classified every KEY-only update
	// as one -- so a KEY arriving HERE is in a message that MIXES the two.
	// Those go to different stores, and one wire rcode cannot honestly report
	// "the delegation half landed, the key half did not", so the message is
	// refused whole and the child is told which record made it unacceptable.
	//
	// Before this, a mixed message published the child's KEY into the parent
	// zone along with its NS and DS.
	for _, rr := range r.Ns {
		if rr.Header().Rrtype == dns.TypeKEY {
			us.Approved = false
			us.RejectionEDE = edns0.EDEZoneUpdateRRtypeNotAllowed
			lgHandler.Warn("child update rejected: KEY records must be sent on their own, not mixed with delegation data",
				"zone", zd.ZoneName, "owner", rr.Header().Name)
			return false, false, nil
		}
	}

	// A change to delegation data must be signed by a trusted key; check 5 in
	// UpdateResponder has already made sure that key is the child's own. The
	// only untrusted signer the update path accepts at all is a bootstrap
	// UPDATE's own key, and that is a TRUSTSTORE-UPDATE, not this.
	if us.ValidationRcode != dns.RcodeSuccess || !us.Validated {
		us.Approved = false
		if us.RejectionEDE == 0 {
			us.RejectionEDE = edns0.EDESig0BadSignature
		}
		lgHandler.Warn("update rejected: signature did not validate")
		return false, false, nil
	}
	if !us.ValidatedByTrustedKey {
		us.Approved = false
		us.RejectionEDE = edns0.EDESig0KeyKnownButNotTrusted
		lgHandler.Warn("update rejected: signature validated but key not trusted")
		return false, false, nil
	}

	for _, rr := range r.Ns {
		lgHandler.Debug("ApproveChildUpdate checking RR", "rrtype", dns.TypeToString[rr.Header().Rrtype],
			"class", dns.ClassToString[rr.Header().Class], "updateRRs", len(r.Ns))
		// The policy itself, shared with ApproveAuthUpdate and with the
		// DSYNC API handler.
		if ok, ede := evalUpdatePolicyRR(zd.UpdatePolicy.Child, us.SignerName, rr, "update"); !ok {
			us.Approved = false
			us.RejectionEDE = ede
			return false, false, nil
		}
	}
	us.Approved = true
	lgHandler.Info("child update approved")

	// Coherence: the policy above decided whether this child MAY change these
	// RRtypes. Whether the delegation that results still works is a separate
	// question, and the parent answers it on every channel -- the DSYNC API
	// handler applies the same check.
	//
	// A refusal here is permanent, so it must not answer SERVFAIL. Returning an
	// error alone did: applyValidationFailure reads us.ValidationRcode, which
	// is still NOERROR because the signature validated perfectly well, and its
	// fail-closed branch substitutes SERVFAIL. A child's rollover engine
	// categorises that as a transport softfail and retries a hard no for as
	// long as it is configured to, which is why the rcode is set explicitly
	// alongside an EDE that names the reason.
	if cerr := zd.CheckDelegationCoherenceForUpdate(r.Ns,
		coherenceDnskeyFetcher(&Conf)); cerr != nil {
		lgHandler.Warn("child update refused as incoherent",
			"zone", zd.ZoneName, "err", cerr)
		us.ValidationRcode = dns.RcodeRefused
		// The exception: a parent whose own resolver has not started yet has
		// not checked anything, and that is exactly what a child should retry.
		if errors.Is(cerr, ErrNoImrEngine) {
			us.ValidationRcode = dns.RcodeServerFailure
		}
		us.RejectionEDE = delegationCoherenceEDE(cerr)
		return false, false, cerr
	}

	// The NS/glue half of the same question (RFC 7477 via the CSYNC rules):
	// the delegation that results must be the one the child's nameservers
	// serve. Same refusal shape as the DS check above, for the same reason.
	ctx, cancel := context.WithTimeout(context.Background(), delegationCheckTimeout)
	defer cancel()
	if cerr := zd.CheckDelegationNSCoherenceForUpdate(ctx, r.Ns,
		Conf.Internal.GetScanner().childNameserverAsker(nil)); cerr != nil {
		lgHandler.Warn("child update refused as incoherent",
			"zone", zd.ZoneName, "err", cerr)
		us.ValidationRcode = dns.RcodeRefused
		us.RejectionEDE = delegationCoherenceEDE(cerr)
		return false, false, cerr
	}

	return true, true, nil
}

// delegationCoherenceEDE picks the code that says what actually happened.
//
// Both outcomes used to be reported as EDEZoneUpdatesNotAllowed, "Zone does not
// allow DNS UPDATE" -- on a zone that allows child updates, is configured for
// them, and had just authenticated, authorised and APPROVED the update it was
// about to refuse. The EDE named the one thing demonstrably not wrong, and an
// operator reading it went and checked allow-child-updates, the update policy
// and the DSYNC target, all of which were fine (#571).
//
// The split matters because the two want different responses: a mismatch is the
// child's to fix, while a parent that could not ask -- a nameserver refusing
// connections, or a missing parent-side precondition -- is worth retrying and
// says nothing about the update.
func delegationCoherenceEDE(err error) uint16 {
	if errors.Is(err, ErrDelegationUnverifiable) {
		return edns0.EDEDelegationUnverifiable
	}
	return edns0.EDEDelegationIncoherent
}

// Updates to auth data must be validated.
func (zd *ZoneData) ApproveAuthUpdate(zone string, us *UpdateStatus, r *dns.Msg) (bool, bool, error) {

	if us.ValidationRcode != dns.RcodeSuccess || !us.Validated {
		us.Approved = false
		// Don't overwrite a more specific RejectionEDE set during
		// validation (e.g. EDESig0BadTime) — fall back only if no
		// validation EDE was recorded.
		if us.RejectionEDE == 0 {
			us.RejectionEDE = edns0.EDESig0BadSignature
		}
		lgHandler.Warn("auth update rejected: signature did not validate")
		return false, false, nil
	}

	if !us.ValidatedByTrustedKey {
		us.Approved = false
		us.RejectionEDE = edns0.EDESig0KeyKnownButNotTrusted
		lgHandler.Warn("auth update rejected: signature validated but key not trusted")
		return false, false, nil
	}

	var rrtypes []string
	for rrt := range zd.UpdatePolicy.Zone.RRtypes {
		rrtypes = append(rrtypes, dns.TypeToString[rrt])
	}
	lgHandler.Info("analysing auth update", "policyType", zd.UpdatePolicy.Zone.Type, "allowedRRtypes", strings.Join(rrtypes, ", "))

	for i := 0; i <= len(r.Ns)-1; i++ {
		rr := r.Ns[i]
		rrtype := rr.Header().Rrtype
		rrclass := rr.Header().Class

		lgHandler.Debug("ApproveAuthUpdate checking RR", "rrtype", dns.TypeToString[rrtype], "class", dns.ClassToString[rrclass], "updateRRs", len(r.Ns))

		if ok, ede := evalUpdatePolicyRR(zd.UpdatePolicy.Zone, us.SignerName, rr, "auth update"); !ok {
			us.Approved = false
			us.RejectionEDE = ede
			return false, false, nil
		}
	}
	us.Approved = true
	lgHandler.Info("auth update approved")
	return true, true, nil
}

// Trust updates are either validated updates (signed by an already trusted
// key) or bootstrap UPDATEs (self-signed uploads of the key they add). In both
// cases the update section must only contain a single KEY RR, or the
// bootstrap DEL ANY KEY + ADD KEY.
// Returns approved, updatezone, error
func (zd *ZoneData) ApproveTrustUpdate(zone string, us *UpdateStatus, r *dns.Msg) (bool, bool, error) {
	lgHandler.Info("approving trust update", "zone", zone)
	lgHandler.Info("analysing trust update", "validated", us.ValidationRcode == dns.RcodeSuccess && us.Validated,
		"policyType", zd.UpdatePolicy.Child.Type, "allowedRRtypes", zd.UpdatePolicy.Child.RRtypes)

	// A trust update is either a single KEY RR, or the self-signed bootstrap
	// ceremony "DEL <child> ANY KEY" + "ADD <child> KEY" (draft §"Bootstrapping
	// the Child's Key"). For the ceremony we approve/inspect the ADD KEY; the
	// accompanying DEL-ANY-KEY is DEFERRED by the apply path (it must not evict
	// an already-trusted key until the new key validates). A bare untrusted
	// DEL-ANY-KEY (no ADD) is not a ceremony and remains refused below.
	addKey, _, isCeremony := bootstrapCeremony(r.Ns)
	if len(r.Ns) != 1 && !isCeremony {
		us.Approved = false
		us.RejectionEDE = edns0.EDESig0FormatError
		lgHandler.Warn("trust update rejected: only a single KEY record or a bootstrap DEL+ADD ceremony allowed", "rrs", len(r.Ns))
		return false, false, nil
	}

	rr := r.Ns[0]
	if isCeremony {
		rr = addKey // operate on the ADD KEY; the DEL is handled by the apply path
	}
	rrtype := rr.Header().Rrtype
	rrclass := rr.Header().Class

	lgHandler.Debug("ApproveTrustUpdate checking RR", "rrtype", dns.TypeToString[rrtype], "delegationpolicy", zd.boundDelegationPolicy().Name, "class", dns.ClassToString[rrclass], "updateRRs", len(r.Ns))

	// A child's key, or nobody's. The receiver keeps SIG(0) keys for the
	// children it delegates to, and a key is not stored for any other name:
	// "if the key is not queued (e.g., because the name is not delegated), the
	// response is REFUSED" (draft §"Bootstrapping the Child's Key"; §"Denial
	// of Service": refuse "bootstrap UPDATEs for names that are not
	// delegated"). The classifier sends only a child's key material here, but
	// ValidateUpdate re-types a self-signed key upload as a TRUSTSTORE-UPDATE
	// whatever it was classified as, so a ceremony for an in-zone name that is
	// no delegation, admitted as a ZONE-UPDATE under allow-updates, used to
	// reach the truststore past every delegation check.
	if !zd.IsChildDelegation(rr.Header().Name) {
		us.Approved = false
		us.RejectionEDE = edns0.EDEZoneUpdateOwnerOutsidePolicy
		us.RejectionEDEText = fmt.Sprintf("%s is not a child delegation of %s; SIG(0) keys are kept only for delegated children",
			rr.Header().Name, zd.ZoneName)
		lgHandler.Warn("trust update rejected: the key's owner is not a child delegation",
			"zone", zone, "owner", rr.Header().Name, "signer", us.SignerName)
		return false, false, nil
	}

	// A key of an algorithm the receiver does not accept is not stored, by a
	// bootstrap or by a rollover signed with the child's trusted key
	// (sig0RefusedAlgorithms; draft §"Choice of SIG(0) Signature Algorithm").
	if key, isKey := rr.(*dns.KEY); isKey && rrclass == dns.ClassINET && sig0AlgorithmRefused(key.Algorithm) {
		us.Approved = false
		us.RejectionEDE = edns0.EDESig0AlgorithmNotAccepted
		us.RejectionEDEText = sig0AlgorithmRefusedText(key.Algorithm)
		lgHandler.Warn("trust update rejected: the key's algorithm is not accepted",
			"zone", zone, "owner", key.Hdr.Name, "keyid", key.KeyTag(), "algorithm", sig0AlgorithmName(key.Algorithm))
		return false, false, nil
	}

	// A key this child retired with a trusted UPDATE is not taken back: not
	// as a self-signed upload, not as the bootstrap ceremony, not from the
	// child's trusted key (truststore_tombstone.go). Asked before the
	// bootstrap below, so that the child is told why instead of being left
	// to wait for a verification that would never start.
	if key, isKey := rr.(*dns.KEY); isKey && rrclass == dns.ClassINET && zd.KeyDB != nil {
		dead, deletedAt, terr := zd.KeyDB.Sig0KeyTombstoned(key.Hdr.Name, key)
		if terr != nil {
			us.Approved = false
			return false, false, fmt.Errorf("ApproveTrustUpdate: looking for a tombstone of %s keyid %d: %v",
				key.Hdr.Name, key.KeyTag(), terr)
		}
		if dead {
			us.Approved = false
			us.RejectionEDE = edns0.EDESig0KeyRetired
			lgHandler.Warn("trust update rejected: the key was retired by its child's trusted UPDATE",
				"zone", zone, "child", key.Hdr.Name, "keyid", key.KeyTag(), "deleted", deletedAt,
				"signer", us.SignerName)
			return false, false, nil
		}
	}

	if us.ValidationRcode != dns.RcodeSuccess || !us.Validated {
		us.Approved = false
		if us.RejectionEDE == 0 {
			us.RejectionEDE = edns0.EDESig0BadSignature
		}
		lgHandler.Warn("trust update rejected: signature did not validate")
		return false, false, nil
	}

	if !us.ValidatedByTrustedKey {
		// Not signed by a trusted key: acceptable only as the bootstrap
		// UPDATE, the key adding itself.
		if rrtype != dns.TypeKEY {
			us.Approved = false
			us.RejectionEDE = edns0.EDEZoneUpdateRRtypeNotAllowed
			lgHandler.Warn("trust update rejected: must be for a KEY RR", "rrtype", dns.TypeToString[rrtype])
			return false, false, nil
		}

		if rrclass == dns.ClassNONE || rrclass == dns.ClassANY {
			us.Approved = false
			us.RejectionEDE = edns0.EDESig0KeyKnownButNotTrusted
			lgHandler.Warn("trust update rejected: KEY delete signed by untrusted key")
			return false, false, nil
		}

		// The bootstrap UPDATE (draft §"Bootstrapping the Child's Key"): a
		// validly self-signed upload is stored as known -- not trusted -- and
		// queued for validation by the methods the delegation policy allows
		// (the ZoneUpdater stores it and starts that). It is the mechanism
		// itself, so no policy refuses it as such: with no mechanisms, or
		// manual: true, the key stays known until an operator trusts it. The
		// response is NOERROR, which does not say the key is trusted.
		//
		// Self-signed: the key that made the verified signature is the key
		// being added. Any other untrusted signer adding a key is not a
		// bootstrap, and adds nothing.
		key, _ := rr.(*dns.KEY)
		if !selfSignedUpload(us, key) {
			us.Approved = false
			us.RejectionEDE = edns0.EDESig0KeyKnownButNotTrusted
			lgHandler.Warn("trust update rejected: KEY added by an untrusted key other than itself",
				"zone", zone, "owner", rr.Header().Name, "signer", us.SignerName)
			return false, false, nil
		}
		lgHandler.Info("trust update approved: bootstrap UPDATE, key stored as known and queued for validation",
			"zone", zone, "child", key.Hdr.Name, "keyid", key.KeyTag(), "delegationpolicy", zd.boundDelegationPolicy().Name)
		us.Approved = true
		return true, false, nil
	}

	if !zd.UpdatePolicy.Child.RRtypes[rrtype] {
		us.Approved = false
		us.RejectionEDE = edns0.EDEZoneUpdateRRtypeNotAllowed
		lgHandler.Warn("trust update rejected: unapproved RR type", "rrtype", dns.TypeToString[rr.Header().Rrtype])
		return false, false, nil
	}

	switch zd.UpdatePolicy.Child.Type {
	case "selfsub":
		// AUTHORISATION CHECK -- dns.IsSubDomain, not strings.HasSuffix.
		// HasSuffix is true for evilchild.example. against child.example.,
		// because it compares bytes and knows nothing about label boundaries:
		// a signer authorised for one name could update names under a
		// DIFFERENT name that merely ends with it. It is also case-sensitive,
		// which denied legitimate updates. IsSubDomain gets both right, and is
		// true for the signer name itself, which selfsub has always allowed.
		if !dns.IsSubDomain(us.SignerName, rr.Header().Name) {
			us.Approved = false
			us.RejectionEDE = edns0.EDEZoneUpdateOwnerOutsidePolicy
			lgHandler.Warn("trust update rejected: owner name outside selfsub tree", "owner", rr.Header().Name, "signer", us.SignerName)
			return false, false, nil
		}

	case "self":
		if !core.EqualNames(rr.Header().Name, us.SignerName) {
			us.Approved = false
			us.RejectionEDE = edns0.EDEZoneUpdateOwnerOutsidePolicy
			lgHandler.Warn("trust update rejected: owner name differs from signer name violating self policy", "owner", rr.Header().Name, "signer", us.SignerName)
			return false, false, nil
		}
	default:
		us.Approved = false
		lgHandler.Warn("unknown policy type", "policyType", zd.UpdatePolicy.Child.Type)
		return false, false, nil
	}

	switch rrclass {
	case dns.ClassNONE:
		lgHandler.Debug("remove RR", "rr", rr.String())
	case dns.ClassANY:
		lgHandler.Debug("remove RRset", "rr", rr.String())
	default:
		lgHandler.Debug("add RR", "rr", rr.String())
	}

	us.Approved = true
	lgHandler.Info("trust update approved")

	return true, false, nil
}

// selfSignedUpload reports whether key is the key of a signer of the update
// whose own signature verified, and which ValidateUpdate took from the update
// itself as a bootstrap (a first upload, or a re-bootstrap of a known key that
// reBootstrapDecision let through): the bootstrap UPDATE's self-signature. A
// known key that is not being bootstrapped -- one whose verification is still
// running, say -- does not qualify; it is already queued, and the answer to it
// is that it is known but not trusted.
func selfSignedUpload(us *UpdateStatus, key *dns.KEY) bool {
	if us == nil || key == nil {
		return false
	}
	for _, s := range us.Signers {
		if !s.Validated || s.Sig0Key == nil || s.Sig0Key.Source != "child-key-upload" {
			continue
		}
		k := s.Sig0Key.Key
		if core.EqualNames(s.Name, key.Hdr.Name) && k.Flags == key.Flags && k.Protocol == key.Protocol &&
			k.Algorithm == key.Algorithm && k.PublicKey == key.PublicKey {
			return true
		}
	}
	return false
}

// firstKeyRR returns the first KEY record in an update section, or nil. The
// record rather than a bool, so the caller can name the owner it refused.
func firstKeyRR(rrs []dns.RR) dns.RR {
	for _, rr := range rrs {
		if rr.Header().Rrtype == dns.TypeKEY {
			return rr
		}
	}
	return nil
}

// classifyTruststoreUpdate reports whether an update section is key material
// for one child rather than delegation data, and for which child.
//
// A KEY at a child's name is never parent zone content. The name is below a
// zone cut, so the parent cannot serve the record; publishing it anyway puts
// KEY into the NSEC/NSEC3 type bitmap of a delegation the parent does not
// control, and hands the parent's signer an RRset at a cut to sign. The record
// belongs in the truststore, which is what the child is asking for by sending
// it: this is the SIG(0) bootstrap of
// draft-ietf-dnsop-delegation-mgmt-via-ddns-03 §"Bootstrapping the Child's
// Key".
//
// THE REGRESSION. ValidateUpdate also recognises a self-signed KEY upload and
// rewrites us.Type to TRUSTSTORE-UPDATE -- but only on the paths where the
// signing key was NOT already in the truststore. So the first bootstrap was
// routed to the truststore and every re-send of the identical ceremony was
// classified as a delegation update and published into the parent zone, where
// it stayed. Deciding it here, from what the message contains rather than from
// where its key happened to be found, gives the same answer on the first send
// and on the hundredth.
//
// The shapes this covers are the ADD-KEY upload, the DEL-ANY-KEY + ADD-KEY
// ceremony, and the removal of a key the child no longer uses -- all classes,
// because "which store does this belong in" does not depend on whether the
// record is being added or removed. What the truststore then accepts is
// ApproveTrustUpdate's decision, not this one.
func (zd *ZoneData) classifyTruststoreUpdate(rrs []dns.RR) (string, bool) {
	if len(rrs) == 0 {
		return "", false
	}
	owner := ""
	for _, rr := range rrs {
		if rr.Header().Rrtype != dns.TypeKEY {
			return "", false
		}
		name := rr.Header().Name
		if owner == "" {
			owner = name
			continue
		}
		if !core.EqualNames(owner, name) {
			// Key material for two children in one message. The truststore
			// applier authorises per child, exactly as classifyDelegationUpdate
			// does for delegations, so this is not split -- it is not a
			// truststore update, and the delegation classifier will refuse it
			// in turn.
			return "", false
		}
	}
	if !zd.IsChildDelegation(owner) {
		// A KEY anywhere else in the zone -- at the apex above all -- is the
		// zone's own data, judged by updatepolicy.zone like any other RRset.
		return "", false
	}
	return owner, true
}

// childKeyRR returns the first KEY record in an update section whose owner is
// one of this zone's child delegations, or nil.
//
// classifyTruststoreUpdate answers the clean case: KEY records for ONE child,
// which are that child's key material. This answers the leftovers, and they
// have to be refused rather than left to fall through. A message carrying KEY
// records for TWO children, or one child's KEY beside another child's DS, is
// not a truststore update (the applier authorises per child) and not a
// delegation update either (classifyDelegationUpdate refuses a message
// spanning two delegations) -- so it would land on ZONE-UPDATE, be judged
// against updatepolicy.zone, and, if that policy permits the signer and the
// KEY type, be written into the parent zone at a delegation point. Which is
// the very thing the rest of this change exists to prevent, reached by a
// different road.
func (zd *ZoneData) childKeyRR(rrs []dns.RR) dns.RR {
	for _, rr := range rrs {
		if rr.Header().Rrtype == dns.TypeKEY && zd.IsChildDelegation(rr.Header().Name) {
			return rr
		}
	}
	return nil
}

// classifyDelegationUpdate reports whether every RR in an update section
// targets a single existing child delegation, and which one.
//
// Extracted from UpdateResponder so it can be tested directly: the bug this
// guards against (a KEY at a child's apex classified as a ZONE-UPDATE and
// refused) survived because the only coverage went through the full responder,
// where a message, a policy and a ResponseWriter all have to be right before
// the classification is even reached.
//
// Three shapes count as a child update:
//   - NS or DS AT the delegation point
//   - anything else AT the delegation point (a child publishing at its own
//     apex; the SIG(0) bootstrap KEY is the case that matters)
//   - glue BELOW the delegation point
//
// All RRs must land on the SAME child; an update spanning two delegations is
// not a child update.
func (zd *ZoneData) classifyDelegationUpdate(rrs []dns.RR) (bool, string) {
	childDel := ""
	isChildUpdate := len(rrs) > 0
	for _, rr := range rrs {
		ownerName := rr.Header().Name
		rrtype := rr.Header().Rrtype

		switch {
		case rrtype == dns.TypeNS || rrtype == dns.TypeDS:
			// NS and DS must be AT a child delegation point.
			if !zd.IsChildDelegation(ownerName) {
				return false, childDel
			}
			if childDel == "" {
				childDel = ownerName
			} else if !core.EqualNames(childDel, ownerName) {
				return false, childDel
			}

		case zd.IsChildDelegation(ownerName):
			// AT the delegation point, and not NS or DS: a child publishing
			// something at its own apex. Step 2 in UpdateResponder still
			// describes this ("it may be a KEY update and hence really a
			// TRUSTSTORE-UPDATE"), but step 2 is no longer reached for these
			// messages, because the child now sends the RFC 2136 QNAME (the
			// zone) rather than its own name.
			//
			// Without this case the ancestor walk below starts one label ABOVE
			// the owner, immediately hits the zone apex, and a child bootstrap
			// is classified as a ZONE-UPDATE -- refused by updatepolicy.zone,
			// which is normally "none".
			if childDel == "" {
				childDel = ownerName
			} else if !core.EqualNames(childDel, ownerName) {
				return false, childDel
			}

		default:
			// Glue (A, AAAA, ...) BELOW an existing child delegation. The
			// owner itself was handled above, so start one label up.
			found := false
			labels := dns.SplitDomainName(ownerName)
			for i := 1; i < len(labels); i++ {
				ancestor := dns.Fqdn(strings.Join(labels[i:], "."))
				if core.EqualNames(ancestor, zd.ZoneName) {
					break
				}
				if zd.IsChildDelegation(ancestor) {
					if childDel == "" {
						childDel = ancestor
					} else if !core.EqualNames(childDel, ancestor) {
						return false, childDel
					}
					found = true
					break
				}
			}
			if !found {
				return false, childDel
			}
		}
	}
	return isChildUpdate, childDel
}
