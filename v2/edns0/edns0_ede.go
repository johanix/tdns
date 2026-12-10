/*
 * Copyright (c) 2024 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */
package edns0

import (
	"fmt"

	"github.com/miekg/dns"
)

// Standard EDE codes (RFC 8914).
//
// These MUST stay in their own const block. They were previously declared at
// the head of the private-code block below, where each additional standard code
// consumed one iota step and silently shifted EVERY private code up by one:
// EDESig0KeyNotKnown, documented and specified as 513, was actually compiled as
// 514, and the whole block after it drifted with it. Adding a standard code
// here can no longer renumber the private codes. See TestEDECodeValues.
const (
	EDEDNSSECIndeterminate        uint16 = 5  // RFC 8914: DNSSEC Indeterminate
	EDEDNSSECBogus                uint16 = 6  // RFC 8914: DNSSEC Bogus
	EDEUnsupportedNSEC3Iterations uint16 = 27 // RFC 9276: Unsupported NSEC3 Iterations Value
)

// Private EDE codes. The first entry pins the base; the rest follow by iota,
// so this block MUST begin at iota == 0 — do not prepend entries.
//
// The base is 49152, the first code of the Private Use range of the Extended
// DNS Error registry (RFC 8914 section 5.2: 49152-65535). The block used to
// start at 513, in the First Come First Served range, where IANA may assign
// any of these numbers to somebody else. draft-ietf-dnsop-delegation-mgmt-
// via-ddns-03 asks IANA for its three codes (§"Extended DNS Error Codes");
// until they are assigned tdns uses private-use codes for them, and for its
// own diagnostic codes, as for every other code point the draft has not got
// yet. The order is unchanged, so an old code N is 49152 + (N - 513) now. A
// clean break: tdns does not read the old numbers.
const (
	EDESig0KeyNotKnown uint16 = 49152 + iota
	EDESig0KeyKnownButNotTrusted
	EDEDelegationSyncNotSupported
	EDEZoneFrozen
	EDEZoneNotFound
	EDEZoneUpdatesNotAllowed
	EDEMPZoneXfrFailure
	EDEMPParentSyncFailure
	EDEReportOptionNotFound
	EDETsigRequired
	EDETsigValidationFailure

	EDECDSScannerNotImplemented
	EDECSyncScannerNotImplemented
	EDEPrivacyRequestedUnavailable // Privacy requested but only unencrypted transport available

	// SIG(0) validation-failure detail codes (rollover-overhaul phase 11).
	// These let the parent tell the child WHY a signed UPDATE was
	// rejected on the wire. Today's parent returns a bare BadSig
	// rcode with no EDE; the child can't tell clock skew apart from
	// algorithm mismatch apart from genuinely-broken signature.
	EDESig0BadTime      // SIG(0) signature outside validity window (clock skew, stale signature, etc.)
	EDESig0BadSignature // SIG(0) verification failed for non-time reasons (algorithm, key bytes, packed-msg mismatch)
	EDESig0FormatError  // SIG(0) message structure invalid (no signature, no question section, etc.)

	// Approval-policy rejection detail codes (rollover-overhaul
	// phase 11). The parent's update-policy rejected the message
	// even though the signature validated. EDEZoneUpdatesNotAllowed
	// already exists for the zone-wide opt-out; these cover the
	// per-record cases.
	EDEZoneUpdateRRtypeNotAllowed       // RR type not in update-policy.<scope>.rrtypes
	EDEZoneUpdateOwnerOutsidePolicy     // owner name violates self/selfsub policy
	EDEZoneUpdateChildUpdatesNotAllowed // OptAllowChildUpdates is false for this zone

	// NOTIFY-side synchronous-rejection detail codes (rollover NOTIFY
	// scheme phase 8). Mirror the UPDATE-side EDEZoneUpdate* codes:
	// the parent's NotifyResponder rejects with REFUSED/NOTAUTH/etc.
	// and attaches one of these so the child rollover engine's
	// parent-rejected category renders an actionable diagnostic.
	//
	// EDENotifyDsyncSchemeNotAdvertised is the most operationally
	// important: a child mis-pointed at a parent that doesn't
	// advertise NOTIFY for the RRtype gets an immediate, precise
	// diagnostic instead of waiting attempt-timeout for a generic
	// parent-publish-failure.
	EDENotifyDsyncSchemeNotAdvertised // parent does not advertise NOTIFY for this RRtype
	EDENotifyTargetNotChildDelegation // qname is not a child delegation in receiving parent zone
	EDENotifyParentNotAuthoritative   // parent zone not authoritative on this server
	EDENotifyZoneInErrorState         // target zone in error state
	EDENotifyUnknownType              // unsupported NOTIFY RRtype
	EDENotifyNotPermitted             // source not permitted by the zone's allow-notify ACL

	// UPDATE apply-stage failures. Everything above rejects a message before
	// anything is attempted; these two say the message was accepted and
	// authorized, and then the change itself did not happen.
	//
	// RFC 2136 §3.4.2.5 makes NOERROR a statement that the update HAS been
	// made, so both of these answer SERVFAIL. The EDE is what tells the client
	// which kind of not-made it was, because the two want different reactions:
	// a retry is pointless for the first and correct for the second.
	EDEZoneUpdateNotApplied   // authorized, but the change could not be applied or made durable
	EDEZoneUpdateApplyTimeout // authorized, but the server stopped waiting for the apply to finish

	// The other two bootstrap states of draft-ietf-dnsop-delegation-mgmt-via-
	// ddns-03 §"Interpretation of the Response", alongside
	// EDESig0KeyKnownButNotTrusted above. All three ride on RCODE REFUSED for
	// an UPDATE signed by a key the receiver knows but does not trust, a null
	// UPDATE's included, and the child reads them as the KeyState codes 9, 8
	// and 10 respectively (keyStateFromNullUpdate). Private codepoints until
	// IANA assigns (plan Phase 3).
	EDESig0KeyValidationFailed     // "SIG(0) key is known, but validation failed": waiting will not help
	EDESig0ManualBootstrapRequired // "Automatic bootstrap of SIG(0) keys not supported; manual bootstrap required"

	// Delegation-coherence outcomes. A coherence refusal is not a policy
	// refusal: the update was authenticated, authorised and approved, and then
	// the parent asked whether the delegation it would produce still works.
	// Reporting that as EDEZoneUpdatesNotAllowed sent the operator to check
	// allow-child-updates and the update policy, which are the two things
	// demonstrably not wrong.
	//
	// Split in two because the answers differ. Incoherent is the child's to
	// fix; unverifiable is a parent that could not ask -- a nameserver that
	// refused the connection, or a parent-side precondition -- and is worth
	// retrying.
	EDEDelegationIncoherent
	EDEDelegationUnverifiable

	// Retired: this slot was EDESig0UnvalidatedUploadNotAccepted, the refusal
	// of a self-signed bootstrap UPDATE under allow-unvalidated-upload: false.
	// In draft-ietf-dnsop-delegation-mgmt-via-ddns-03 the bootstrap UPDATE is
	// the mechanism itself (§"Bootstrapping the Child's Key"): a validly
	// self-signed one for a delegated child is always queued, so the option
	// and its refusal are gone. The slot stays, unused, so that the codes
	// after it keep their place in the block.
	_

	// The key in the upload is one this child retired: its own trusted UPDATE
	// deleted it, and the parent keeps a tombstone so that whoever still
	// holds the private half cannot bootstrap it back. Terminal: the child
	// bootstraps a new key, or the parent's operator clears the tombstone.
	EDESig0KeyRetired

	// A re-bootstrap of a key whose verification failed, refused because the
	// last verification of it ended less than the parent's cooldown ago
	// (#1172). It used to get EDESig0KeyValidationFailed, whose text asks for
	// the re-bootstrap it was refusing. Not terminal: the same re-bootstrap is
	// accepted once the cooldown ends, and the EXTRA-TEXT says when.
	EDESig0ReBootstrapTooSoon

	// draft-ietf-dnsop-delegation-mgmt-via-ddns-03 §"Replay": the UPDATE's
	// SIG(0) inception is earlier than that of an UPDATE the receiver already
	// accepted for the same key. Rides on BADTIME, as the other time failure
	// (EDESig0BadTime) does; the child re-signs with a later inception.
	EDESig0Replayed

	// draft-ietf-dnsop-delegation-mgmt-via-ddns-03 §"Choice of SIG(0)
	// Signature Algorithm": the key's algorithm is "MUST NOT" in the "Use for
	// DNSSEC Signing" column of the DNSSEC algorithm registry (RFC 9904), so
	// the receiver does not accept it, in a bootstrap, in a rollover, or as
	// the signer of an UPDATE. Rides on REFUSED.
	EDESig0AlgorithmNotAccepted

	// draft-ietf-dnsop-delegation-mgmt-via-ddns-03 §"Denial of Service": null
	// UPDATEs are rate-limited per child, separately from changes, and this
	// child has used up its allowance for now. Rides on REFUSED, which the
	// draft makes a transient answer for exactly this case.
	EDENullUpdateRateLimited

	// draft-ietf-dnsop-delegation-mgmt-via-ddns-03 §"Denial of Service":
	// bootstrap UPDATEs are rate-limited per source address, and this address
	// has used up its allowance for now. Rides on REFUSED; nothing was stored.
	EDEBootstrapRateLimited
)

// NOTE for anyone adding codes above: append at the END of the const block.
// These are iota-numbered and they travel on the wire, so inserting in the
// middle silently changes the meaning of every code after it -- including ones
// already emitted to clients and sitting in someone's logs.

var EDECodeToString = map[uint16]string{
	EDEDNSSECIndeterminate:         "DNSSEC Indeterminate",               // RFC 8914
	EDEDNSSECBogus:                 "DNSSEC Bogus",                       // RFC 8914
	EDEUnsupportedNSEC3Iterations:  "Unsupported NSEC3 Iterations Value", // RFC 9276
	EDESig0KeyNotKnown:             "SIG(0) key not known",
	EDESig0KeyKnownButNotTrusted:   "SIG(0) key known but not yet trusted", // draft-ietf-dnsop-delegation-mgmt-via-ddns-03 §"Interpretation of the Response"
	EDEDelegationSyncNotSupported:  "Delegation sync via DNS UPDATE is not supported",
	EDEZoneFrozen:                  "Zone is frozen, updates not currently possible",
	EDEZoneNotFound:                "Zone not found",
	EDEZoneUpdatesNotAllowed:       "Zone does not allow DNS UPDATE",
	EDEMPZoneXfrFailure:            "Zone XFR between providers failed",
	EDEMPParentSyncFailure:         "Parent sync by provider failed",
	EDEReportOptionNotFound:        "Expected Report option not found",
	EDETsigRequired:                "TSIG required",
	EDETsigValidationFailure:       "TSIG validation failure",
	EDECDSScannerNotImplemented:    "CDS scanner not implemented",
	EDECSyncScannerNotImplemented:  "CSYNC scanner not implemented",
	EDEPrivacyRequestedUnavailable: "Privacy requested but only unencrypted transport available",

	EDESig0BadTime:      "SIG(0) signature outside validity window (likely clock skew between signer and verifier)",
	EDESig0BadSignature: "SIG(0) signature verification failed",
	EDESig0FormatError:  "UPDATE message structure invalid",

	EDEZoneUpdateRRtypeNotAllowed:       "RR type not permitted by update policy",
	EDEZoneUpdateOwnerOutsidePolicy:     "owner name outside update policy scope",
	EDEZoneUpdateChildUpdatesNotAllowed: "child updates are not allowed for this zone",

	EDENotifyDsyncSchemeNotAdvertised: "parent does not advertise NOTIFY for this RRtype",
	EDENotifyTargetNotChildDelegation: "qname is not a child delegation in this parent zone",
	EDENotifyParentNotAuthoritative:   "this server is not authoritative for the parent zone",
	EDENotifyZoneInErrorState:         "target zone is in error state",
	EDENotifyUnknownType:              "unsupported NOTIFY RRtype",
	EDENotifyNotPermitted:             "source not permitted by allow-notify ACL",

	EDEZoneUpdateNotApplied:   "update was authorized but could not be applied or made durable",
	EDEZoneUpdateApplyTimeout: "timed out waiting for the update to be applied; it may or may not have taken effect",

	// The texts of the draft's three codes begin with the draft's words
	// (draft-ietf-dnsop-delegation-mgmt-via-ddns-03 §"Interpretation of the
	// Response"); anything after them is tdns's own advice.
	EDESig0KeyValidationFailed:     "SIG(0) key known but validation failed; re-bootstrap after fixing the key's publication",
	EDESig0ManualBootstrapRequired: "Automatic SIG(0) bootstrap not supported; manual bootstrap required",

	EDEDelegationIncoherent:     "the resulting delegation is not what the child's nameservers serve",
	EDEDelegationUnverifiable:   "the parent could not verify the delegation against the child's nameservers; try again later",
	EDESig0KeyRetired:           "SIG(0) key was deleted by the child's own trusted UPDATE and will not be accepted again; bootstrap a new key",
	EDESig0ReBootstrapTooSoon:   "SIG(0) key validation failed and the last verification ended too recently; re-bootstrap again after the parent's cooldown",
	EDESig0Replayed:             "SIG(0) inception is earlier than that of an UPDATE already accepted for this key",
	EDESig0AlgorithmNotAccepted: "SIG(0) key algorithm not accepted (MUST NOT for DNSSEC signing, RFC 9904)",
	EDENullUpdateRateLimited:    "too many null UPDATEs for this child; retry later",
	EDEBootstrapRateLimited:     "too many bootstrap UPDATEs from this source address; retry later",
}

// AttachEDEToResponse attaches an Extended DNS Error (EDE) option to the
// response msg, in the OPT record msg already carries. A response without an
// OPT gets none: see AttachEDEWithExtraText.
func AttachEDEToResponse(msg *dns.Msg, edeCode uint16) {
	AttachEDEWithExtraText(msg, edeCode, "")
}

// AttachEDEWithExtraText is AttachEDEToResponse with an EXTRA-TEXT of the
// caller's: one that says more than the code's standard text, such as how long
// to wait. An empty extraText gives the standard text.
//
// The EDE goes into the OPT record msg already carries, and only there. A
// response carries an OPT only if the request did (RFC 6891 section 7), so
// the responder mirrors the request's OPT right after SetReply
// (EnsureResponseOPT), and a request without one gets a response without one,
// and without the EDE, which has nowhere else to go. These helpers used to
// create an OPT when the response had none -- with the DO bit set, whatever
// the request said -- which put an OPT into answers to plain-DNS requests.
func AttachEDEWithExtraText(msg *dns.Msg, edeCode uint16, extraText string) {
	if msg == nil {
		return
	}
	opt := msg.IsEdns0()
	if opt == nil {
		return
	}
	opt.Option = append(opt.Option, newEDE(edeCode, extraText))
}

// AttachEDEToResponseWithText is AttachEDEWithExtraText that also sets the
// response OPT's DO bit to dnssecOK. Like it, it attaches nothing to a
// response without an OPT.
func AttachEDEToResponseWithText(msg *dns.Msg, edeCode uint16, extraText string, dnssecOK bool) {
	if msg == nil {
		return
	}
	opt := msg.IsEdns0()
	if opt == nil {
		return
	}
	const doBit = uint32(1 << 15)
	if dnssecOK {
		opt.Hdr.Ttl |= doBit
	} else {
		opt.Hdr.Ttl &^= doBit
	}
	opt.Option = append(opt.Option, newEDE(edeCode, extraText))
}

// newEDE is the EDE option for edeCode, with extraText as its EXTRA-TEXT or,
// when that is empty, the code's standard text.
func newEDE(edeCode uint16, extraText string) *dns.EDNS0_EDE {
	ede := new(dns.EDNS0_EDE)
	ede.InfoCode = edeCode
	if extraText != "" {
		ede.ExtraText = extraText
	} else if s, ok := EDECodeToString[edeCode]; ok {
		ede.ExtraText = s
	} else if s, ok := dns.ExtendedErrorCodeToString[edeCode]; ok {
		ede.ExtraText = s
	}
	return ede
}

func AddEDEToOPT(opt *dns.OPT, edeCode uint16) {
	ede := new(dns.EDNS0_EDE)
	ede.InfoCode = edeCode
	if s, ok := EDECodeToString[edeCode]; ok {
		ede.ExtraText = s
	} else if s, ok := dns.ExtendedErrorCodeToString[edeCode]; ok {
		ede.ExtraText = s
	}

	opt.Option = append(opt.Option, ede)
}

func EDEToString(edeCode uint16) (string, bool) {
	if s, ok := EDECodeToString[edeCode]; ok {
		return s, true
	} else if s, ok := dns.ExtendedErrorCodeToString[edeCode]; ok {
		return s, true
	}

	return "", false
}

func ExtractEDEFromMsg(msg *dns.Msg) (bool, uint16, string) {
	// log.Printf("ExtractEDEFromMsg: msg.Extra: %+v", msg.Extra)
	var edemsg string
	for _, extra := range msg.Extra {
		if opt, ok := extra.(*dns.OPT); ok {
			// log.Printf("ExtractEDEFromMsg: opt.Option: %+v", opt.Option)
			for _, option := range opt.Option {
				if ede, ok := option.(*dns.EDNS0_EDE); ok {
					privede, privexist := EDECodeToString[ede.InfoCode]
					stdede, stdexist := dns.ExtendedErrorCodeToString[ede.InfoCode]
					switch {
					case ede.ExtraText != "":
						edemsg = ede.ExtraText
					case privexist:
						edemsg = privede
					case stdexist:
						edemsg = stdede

					default:
						edemsg = fmt.Sprintf("Unknown EDE code: %d", ede.InfoCode)
					}
					// log.Printf("EDE Code: %d, EDE Message: %s EDE local code2msg: %s", ede.InfoCode, ede.ExtraText, edemsg)
					return true, ede.InfoCode, edemsg
				}
			}
		}
	}
	return false, 0, ""
}
