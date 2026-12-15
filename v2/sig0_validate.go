/*
 * Copyright (c) 2024 Johan Stenstam, johani@johani.org
 */
package tdns

import (
	"context"
	"errors"
	"fmt"
	"time"

	core "github.com/johanix/tdns/v2/core"
	"github.com/johanix/tdns/v2/edns0"
	"github.com/miekg/dns"
	// "github.com/gookit/goutil/dump"
)

// The general idea is to iterate over all SIG RRs in the Additional section of the update to find
// all keys that signed the update. Then iterate over all the located keys to see which key, if any,
// successfully validates the update.

// XXX: This should perhaps not be a method of ZoneData, but rather of KeyDB.

// ValidateUpdate locates the keys of the update's SIG(0) signatures and
// verifies the signatures: checks 2 and 3 of
// draft-ietf-dnsop-delegation-mgmt-via-ddns-03 §"Processing the UPDATE in the
// UPDATE Receiver". wire is r as the transport received it
// (DnsUpdateRequest.Wire); the signatures are verified over it. nil means the
// transport kept nothing, and r is packed again instead, which fails for any
// sender that compressed names differently.
//
// ctx is not used: it carried the shutdown context to the verification that
// the DNS discovery of an unknown signer's key used to start, and that
// discovery is gone (see the signer loop below).
func (zd *ZoneData) ValidateUpdate(ctx context.Context, r *dns.Msg, wire []byte, us *UpdateStatus) error {
	// Fail closed by default. Each branch that successfully verifies a
	// signature lifts ValidationRcode to RcodeSuccess (or another specific
	// rcode such as RcodeBadTime for unacceptable signature times).
	// RcodeFormatError early-returns overwrite this for structural problems.
	// Without this default, an UPDATE that arrives with a SIG(0) signature but
	// no key successfully verifies it would land at the function's end with
	// the zero-valued ValidationRcode (RcodeSuccess), causing the responder to
	// return NOERROR for an update it actually rejected.
	//
	// REFUSED, which is what -03 answers when a signature does not verify
	// (check 3). It used to be BADSIG, which the draft forbids: under EDNS the
	// value 16 is BADVERS (§"Interpretation of the Response").
	us.ValidationRcode = dns.RcodeRefused

	var extraTypes []string
	for _, rr := range r.Extra {
		extraTypes = append(extraTypes, fmt.Sprintf("%s(%d)", dns.TypeToString[rr.Header().Rrtype], rr.Header().Rrtype))
	}
	lgDns.Info("ValidateUpdate: message details", "compress", r.Compress, "id", r.Id, "extra_count", len(r.Extra), "extra_types", extraTypes, "ns_count", len(r.Ns), "question", len(r.Question), "answer", len(r.Answer))

	// SIG(0) verification has to run over the wire bytes of the message
	// as it was signed. The transport hands those over as wire
	// (requestWire), and they are used as they are. Without them the
	// parsed message is packed again. That fallback fails for any sender
	// that compressed names differently from miekg, such as BIND's
	// nsupdate (tdns #1028). Even for a miekg sender the round-trip is
	// not the identity for §2.5.2 delete-RRset records (RFC 2136): an
	// Update RR with class ANY and rdlength 0.
	//
	// On unpack, miekg looks at the type byte and constructs the typed
	// RR (e.g. *dns.DS, *dns.A, *dns.RRSIG) with all rdata fields at
	// their zero values, then short-circuits via noRdata(h) before
	// calling rr.unpack(). The resulting struct has empty fields. So
	// far so good — except that on re-pack, miekg's per-type pack()
	// unconditionally serializes the fixed-size scalar fields. For
	// example *dns.DS.pack writes KeyTag (2) + Algorithm (1) +
	// DigestType (1) + Digest (variable, 0 bytes when empty) = 4 bytes
	// of phantom rdata. The repack ends up 4 bytes longer than the
	// wire, the SIG hash is computed over the wrong bytes, and
	// signature verification fails with "dns: bad signature".
	//
	// Types whose rdata is a single domain name (NS, CNAME, PTR, MX,
	// SOA, ...) escape this because packDomainName special-cases the
	// empty string at msg.go:211 — comment there literally says "Ok,
	// for instance when dealing with update RR without any rdata."
	// That handling was added for delete-RRset records but only covers
	// the domain-name field. Types with fixed scalar fields (DS,
	// DNSKEY, A, AAAA, RRSIG, SVCB, ...) all repack with phantom rdata.
	//
	// We believe this is a bug in miekg/dns. The local fork carries a
	// fix on the unpack path (commit 8da19b0b on branch mldsa44-sig0):
	// CLASS=ANY+Rdlength=0 records now return *dns.ANY directly from
	// UnpackRRWithHeader, matching what high-level RemoveRRset already
	// produces and what §2.5.3 (CLASS=ANY+TYPE=ANY) already does. With
	// that patch this loop is a self-replacement no-op.
	//
	// We keep the workaround in mainline tdns so consumers building
	// against unpatched upstream miekg/dns don't need the fork. Remove
	// when the fix lands upstream and minimum miekg/dns ≥ vX.Y.Z is
	// pinned in go.mod.
	//
	// Until then we patch the parsed message here: any §2.5.2 record
	// (class ANY, rdlength 0) is replaced with a *dns.ANY placeholder
	// before re-pack. *dns.ANY's pack() correctly writes 0 bytes,
	// so the repack matches the wire and SIG verification succeeds.
	for i, rr := range r.Ns {
		if rr == nil {
			continue
		}
		h := rr.Header()
		if h.Class == dns.ClassANY && h.Rdlength == 0 {
			r.Ns[i] = &dns.ANY{Hdr: *h}
		}
	}

	var err error
	msgbuf, source := wire, "as received"
	if msgbuf == nil {
		if msgbuf, err = r.Pack(); err != nil {
			lgDns.Error("ValidateUpdate: error from msg.Pack()", "err", err)
			us.ValidationRcode = dns.RcodeFormatError
			us.RejectionEDE = edns0.EDESig0FormatError
			return err
		}
		source = "re-packed"
	}
	lgDns.Info("ValidateUpdate: message to verify", "source", source, "buflen", len(msgbuf), "first32", fmt.Sprintf("%x", msgbuf[:min(32, len(msgbuf))]))

	if len(r.Extra) == 0 { // there is no signature on the update
		us.ValidationRcode = dns.RcodeFormatError
		us.RejectionEDE = edns0.EDESig0FormatError
		us.Validated = false
		us.ValidatedByTrustedKey = false
		return fmt.Errorf("update has no signature")
	}

	// A located key whose algorithm the receiver refuses (sig0RefusedAlgorithms)
	// is not a signer. If no other signer is located, the update is refused
	// for that, not answered BADKEY: the key is known, or is the one being
	// bootstrapped, and bootstrapping it again would not help.
	var refusedAlg uint8
	refusedSigner := ""

	// Iterate over all SIG RRs in the Additional section of the update to find all keys that
	// signed the update.
	for idx, rr := range r.Extra {
		sig, ok := rr.(*dns.SIG)
		if !ok {
			lgDns.Debug("ValidateUpdate: RR in Additional is not a SIG RR, continuing", "index", idx, "type", fmt.Sprintf("%T", rr))
			continue
		}

		keyid := sig.RRSIG.KeyTag
		signername := sig.RRSIG.SignerName
		lgDns.Info("ValidateUpdate: update is signed by SIG(0) key", "signer", signername, "keyid", keyid)

		// We have the name and keyid of the key that generated this signature.
		// draft-ietf-dnsop-delegation-mgmt-via-ddns-03 check 2: the key is
		// known to the receiver, or, for a bootstrap UPDATE, it is the key the
		// UPDATE adds. Otherwise the signer is unknown and the answer is
		// BADKEY (TrustUpdate), on which the child bootstraps.
		//
		// The receiver does not go looking for an unknown signer's key in the
		// DNS. It used to (findSig0KeyViaDNS), and record what it found for
		// verification (#574): an on-demand bootstrap the draft does not
		// have, which answered a child that had never bootstrapped REFUSED
		// rather than BADKEY, and let anyone who could name a child make the
		// parent do DNS lookups.

		// 1. Is the key in the TrustStore?
		sig0key, err := zd.FindSig0TrustedKey(signername, keyid)
		if err == nil && sig0key != nil {
			lgDns.Info("ValidateUpdate: SIG(0) key found in TrustStore",
				"signer", signername, "keyid", keyid, "validated", sig0key.Validated, "trusted", sig0key.Trusted)
			if sig0AlgorithmRefused(sig0key.Key.Algorithm) {
				lgDns.Warn("ValidateUpdate: signing key has an algorithm the receiver does not accept",
					"signer", signername, "keyid", keyid, "algorithm", sig0AlgorithmName(sig0key.Key.Algorithm))
				refusedAlg, refusedSigner = sig0key.Key.Algorithm, signername
				continue
			}
			// Known, untrusted, and uploading itself again: a re-bootstrap,
			// which starts verification over exactly as a first upload does,
			// unless the key is still queued. That is answered NOERROR, and
			// neither replaces the key nor starts another verification: only
			// the signature's inception is recorded, and a DEL ANY KEY kept.
			reupload, tooSoon, queued := reBootstrapDecision(r.Ns, sig, sig0key, time.Now())
			if queued {
				lgDns.Info("ValidateUpdate: bootstrap UPDATE re-sent for a key already queued for validation",
					"signer", signername, "keyid", keyid)
				copied := *sig0key
				copied.Source = "child-key-upload"
				_, hasDel, _ := bootstrapCeremony(r.Ns)
				us.Signers = append(us.Signers, Sig0UpdateSigner{Name: signername, KeyId: keyid, Sig: sig, Sig0Key: &copied,
					BootstrapQueued: true, BootstrapQueuedDel: hasDel})
				us.Data = "key"
				us.Type = "TRUSTSTORE-UPDATE"
				continue
			}
			if reupload != nil {
				lgDns.Info("ValidateUpdate: untrusted key re-uploaded through the bootstrap ceremony; verification starts over",
					"signer", signername, "keyid", keyid, "validation_failed", sig0key.ValidationFailed)
				us.Signers = append(us.Signers, Sig0UpdateSigner{Name: signername, KeyId: keyid, Sig: sig, Sig0Key: reupload})
				us.Data = "key"
				us.Type = "TRUSTSTORE-UPDATE"
				continue
			}
			us.Signers = append(us.Signers, Sig0UpdateSigner{Name: signername, KeyId: keyid, Sig: sig, Sig0Key: sig0key,
				ReBootstrapTooSoon: tooSoon})
			continue // key found
		}
		lgDns.Debug("ValidateUpdate: SIG(0) key NOT found in TrustStore", "signer", signername, "keyid", keyid)

		// 2. A bootstrap UPDATE: the plain single-KEY upload or the
		// DEL-ANY-KEY + ADD-KEY ceremony (draft §"Bootstrapping the Child's
		// Key"), self-signed. "For a bootstrap UPDATE, the key is taken from
		// the UPDATE itself" -- but only the key that made this signature: the
		// ADD KEY's tag and algorithm must be the SIG's, and its owner the
		// signer. A ceremony whose ADD KEY did not sign it is signed by a key
		// the receiver does not know, and that is BADKEY like any other
		// unknown signer. (The DNS arm this replaces made the same tag and
		// algorithm check; this arm used to make none, so any SIG at all
		// beside a ceremony was paired with the ceremony's key.)
		if addKey, _, ok := bootstrapCeremony(r.Ns); ok && addKey.KeyTag() == keyid &&
			addKey.Algorithm == sig.RRSIG.Algorithm && core.EqualNames(addKey.Hdr.Name, signername) {
			if sig0AlgorithmRefused(addKey.Algorithm) {
				lgDns.Warn("ValidateUpdate: bootstrap UPDATE for a key with an algorithm the receiver does not accept",
					"signer", signername, "keyid", keyid, "algorithm", sig0AlgorithmName(addKey.Algorithm))
				refusedAlg, refusedSigner = addKey.Algorithm, signername
				continue
			}
			sig0key = &Sig0Key{
				Name:   signername,
				Keyid:  keyid,
				Key:    *addKey,
				Source: "child-key-upload",
			}
			us.Signers = append(us.Signers, Sig0UpdateSigner{Name: signername, KeyId: keyid, Sig: sig, Sig0Key: sig0key})
			us.Data = "key"
			us.Type = "TRUSTSTORE-UPDATE"
			lgDns.Info("ValidateUpdate: update is a self-signed KEY upload", "signer", signername, "keyid", keyid)
			continue
		}
		lgDns.Info("ValidateUpdate: SIG(0) key is not known and the update does not bootstrap it",
			"signer", signername, "keyid", keyid)
	}

	if len(us.Signers) == 0 && refusedAlg != 0 {
		us.ValidationRcode = dns.RcodeRefused
		us.RejectionEDE = edns0.EDESig0AlgorithmNotAccepted
		us.RejectionEDEText = sig0AlgorithmRefusedText(refusedAlg)
		return fmt.Errorf("update signed by %s with a key of algorithm %s, which is not accepted",
			refusedSigner, sig0AlgorithmName(refusedAlg))
	}

	// At this point we have a set of zero or more keys that match the signername and keyid for a
	// SIG validating the update. Now we must iterate over the keys to see if any of them actually
	// verify correctly.
	verifySigners(us, msgbuf)

	// When we get here then we have tried to validate all signatures and the result is in
	// the us.Signers data.
	return nil
}

// sig0Verify indirects SIG(0) signature verification so that verifySigners can
// be exercised without a real, fully-packed, genuinely-signed DNS message.
//
// This seam exists because the per-signer semantics below CANNOT be driven
// end-to-end against the real verifier today: miekg/dns's SIG.Verify always
// verifies the LAST record in the packed buffer whatever *SIG receiver it is
// called on (it derives bodyend and `sig := buf[sigend:]` from the buffer
// tail, using the receiver only for the KeyTag/SignerName/Algorithm sanity
// checks). With multiple SIG(0) RRs only the last one can ever verify, so in a
// real message "the first signer that verifies" is necessarily also the last,
// and the multi-signer ordering behaviour is unreachable.
//
// Production code MUST NOT reassign this. Tests reassign it and restore the
// original via t.Cleanup (see stubSig0Verify).
var sig0Verify = func(sig *dns.SIG, key *dns.KEY, msgbuf []byte) error {
	return sig.Verify(key, msgbuf)
}

// sig0MaxSkew bounds a SIG(0) signature's validity on each side of now:
// draft-ietf-dnsop-delegation-mgmt-via-ddns-03 §"Replay" (after RFC 2931
// section 3.3) has the receiver reject an UPDATE "whose inception time is
// more than 5 minutes in the past, or whose expiration time is more than 5
// minutes in the future".
const sig0MaxSkew = 5 * time.Minute

// sig0TimeVerdict judges a SIG(0) signature's inception and expiration
// against now and the inception of the last UPDATE accepted with the key
// (lastInception, zero when none was), as check 3 of
// draft-ietf-dnsop-delegation-mgmt-via-ddns-03 §"Processing the UPDATE in the
// UPDATE Receiver" requires, with the rules of its §"Replay":
//
//   - now must lie between inception and expiration (MUST);
//   - inception at most sig0MaxSkew in the past, expiration at most
//     sig0MaxSkew in the future (SHOULD, done);
//   - inception no earlier than lastInception (SHOULD, done). An equal
//     inception is an identical retransmission after a lost response, and is
//     accepted.
//
// It returns 0 for acceptable times, EDESig0BadTime or EDESig0Replayed
// otherwise; both are answered BADTIME. The times are 32-bit serial numbers
// (RFC 4034 section 3.1.5), so every comparison is of a signed 32-bit
// difference, as cache.WithinValidityPeriod compares, and is right across the
// 2106 wrap.
func sig0TimeVerdict(inception, expiration, lastInception uint32, now time.Time) uint16 {
	n := uint32(now.Unix())
	skew := int64(sig0MaxSkew / time.Second)
	incOff := int64(int32(inception - n))  // > 0: inception in the future
	expOff := int64(int32(expiration - n)) // < 0: already expired
	switch {
	case incOff > 0 || expOff < 0:
		return edns0.EDESig0BadTime
	case incOff < -skew || expOff > skew:
		return edns0.EDESig0BadTime
	case lastInception != 0 && int32(inception-lastInception) < 0:
		return edns0.EDESig0Replayed
	}
	return 0
}

// verifySigners verifies each located signer's own signature over msgbuf and
// records the outcome in us: signer.Validated per signer, plus the aggregate
// ValidationRcode / RejectionEDE / Validated / SignerName fields.
//
// Check 3 of draft-ietf-dnsop-delegation-mgmt-via-ddns-03: the signature's
// times are acceptable (sig0TimeVerdict), otherwise BADTIME; and it verifies,
// otherwise REFUSED. The times are judged first, before any cryptography:
// they are cheap to check, and the verifier refuses a signature outside its
// validity window without verifying it anyway.
//
// Iterate by index so signer.Validated writes back into the
// slice (the previous range-over-value form mutated a copy).
//
// EVERY signer is verified; we deliberately do NOT stop at the first
// success. signer.Validated is a PER-SIGNER property ("this signer's own
// signature verified over the message bytes") and TrustUpdate reads it to
// decide whether a given signer may confer trust. Breaking on the first
// success left every later signer at Validated=false, which made trust
// depend on SIG RR ORDER: in a dual-signed rollover UPDATE (old trusted
// key + new not-yet-trusted key, both signing genuinely), if the untrusted
// key's SIG happened to come first the trusted key was never verified,
// TrustUpdate skipped it on !key.Validated, and a legitimate rollover was
// refused. Reversing the SIG order accepted the very same message.
//
// The aggregate fields (ValidationRcode / RejectionEDE / Validated /
// SignerName) still mean "at least one signature verified", so a later
// FAILING signer must not overwrite an earlier success — every failure
// path below is guarded on !us.Validated, which is what the old `break`
// was really protecting. First success wins for SignerName.
//
// This does not weaken the check TrustUpdate relies on: a forged SIG
// naming a trusted key still fails Verify(), keeps Validated=false, and is
// still skipped there. The signer set is bounded by ValidateUpdate's
// signer loop, which only appends signers whose key was actually locatable.
func verifySigners(us *UpdateStatus, msgbuf []byte) {
	now := time.Now().UTC()
	for i := range us.Signers {
		signer := &us.Signers[i]
		// Use the per-signer SIG, not the outer sig variable (which
		// holds whichever SIG was last parsed in the discovery loop
		// above). For a single-signature UPDATE this is the same
		// pointer, but for multi-signature UPDATEs the discovery
		// loop iterated multiple SIG RRs and would have left the
		// outer sig pointing at the last one.
		ssig := signer.Sig
		if ssig == nil {
			continue
		}

		// Times first. A failure here is BADTIME: clock skew, a stale
		// signature, or a replay of an UPDATE older than one already
		// accepted with this key. Surfaced as a specific rcode + EDE so the
		// child operator can diagnose it without parent-side log access.
		//
		// Guarded on !us.Validated: an earlier signer may already have
		// verified, and this failure must not downgrade that success.
		if ede := sig0TimeVerdict(ssig.Inception, ssig.Expiration, signer.Sig0Key.LastInception, now); ede != 0 {
			if !us.Validated {
				us.ValidationRcode = dns.RcodeBadTime
				us.RejectionEDE = ede
				us.RejectionEDEText = ""
			}
			lgDns.Warn("ValidateUpdate: SIG(0) signature times not acceptable", "signer", signer.Name, "keyid", signer.KeyId,
				"reason", edns0.EDECodeToString[ede], "now", now.Unix(), "inception", ssig.Inception,
				"expiration", ssig.Expiration, "lastInception", signer.Sig0Key.LastInception)
			continue
		}

		keyrr := signer.Sig0Key.Key
		err := sig0Verify(ssig, &keyrr, msgbuf)
		if errors.Is(err, dns.ErrTime) {
			// The verifier checks the validity period too, and the signature
			// can expire between the check above and this one (a second
			// boundary). That is a time failure, BADTIME, not a signature
			// that does not verify.
			if !us.Validated {
				us.ValidationRcode = dns.RcodeBadTime
				us.RejectionEDE = edns0.EDESig0BadTime
			}
			lgDns.Warn("ValidateUpdate: SIG(0) signature expired during verification", "signer", signer.Name,
				"keyid", signer.KeyId, "inception", ssig.Inception, "expiration", ssig.Expiration)
			continue
		}
		if err != nil {
			// The signature does not verify: REFUSED, with the EDE that says
			// so (check 3). Never BADSIG. A time failure an earlier signer
			// recorded is left in place: it says more than "did not verify".
			if !us.Validated && us.RejectionEDE == 0 {
				us.ValidationRcode = dns.RcodeRefused
				us.RejectionEDE = edns0.EDESig0BadSignature
			}
			lgDns.Warn("ValidateUpdate: signature verification failed", "signer", signer.Name, "keyid", signer.KeyId, "err", err)
			continue
		}

		// Signature is valid and within its validity period. Mark THIS signer
		// unconditionally — that is the per-signer fact TrustUpdate consumes.
		lgDns.Info("ValidateUpdate: signature verified", "signer", signer.Name, "keyid", signer.KeyId)
		signer.Validated = true

		// Aggregate status: record the first success and leave it alone
		// thereafter, so SignerName stays stable and a later signer cannot
		// churn the rcode/EDE.
		if !us.Validated {
			us.ValidationRcode = dns.RcodeSuccess
			us.RejectionEDE = 0 // success — clear any prior key's failure EDE
			us.RejectionEDEText = ""
			us.Validated = true // Now at least one key has validated the update
			us.SignerName = signer.Name
		}
	}
}

// BERRA TODO kolla om man kan förbättra detta, så man kan skicka en EDE
// Evaluate the keys that signed the update and determine the trust status of the update.
func (zd *ZoneData) TrustUpdate(r *dns.Msg, us *UpdateStatus) error {
	// dump.P(us)
	if len(us.Signers) == 0 {
		// No locatable signing key for any SIG in the UPDATE. Per
		// draft-ietf-dnsop-delegation-mgmt-via-ddns-03 §"Processing the
		// UPDATE in the UPDATE Receiver" (check 2), an unknown key is a
		// definitive BADKEY(17) so the child falls back to bootstrapping its
		// key into the receiver.
		//
		// This also covers an UPDATE carrying no SIG RR at all but a
		// non-empty Additional section (in practice: an OPT RR) — the
		// discovery loop finds no SIG, so us.Signers is empty and we land
		// here. Conflating "unsigned" with "unknown key" is a deliberate
		// choice: a child re-bootstrapping off its own unsigned UPDATE is
		// harmless. Note it does NOT cover an UPDATE with a completely
		// empty Additional section: that short-circuits earlier, in
		// ValidateUpdate's len(r.Extra)==0 branch, as FORMERR +
		// EDESig0FormatError, which the responder now relays.
		us.ValidationRcode = dns.RcodeBadKey
		us.RejectionEDE = edns0.EDESig0KeyNotKnown
		return fmt.Errorf("update has no locatable signing key")
	}

	// A key was located but no signature actually verified over the message
	// bytes (forged/tampered signature, or one outside its validity window).
	// ValidateUpdate already recorded the precise failure (REFUSED / BADTIME
	// plus the matching EDE); do NOT fall through to the trust checks below,
	// which read only the key's stored flags. Without this guard a trusted
	// key's KeyTag placed over tampered bytes would be reported as trusted
	// (us.ValidatedByTrustedKey=true) while ValidationRcode is still REFUSED.
	// ApproveUpdate also hard-rejects a non-Success ValidationRcode, but we
	// fail closed here so the trust flags are never set for an unverified
	// signature. A well-formed self-signed key upload verifies, so it has
	// Validated=true and is unaffected.
	if !us.Validated {
		// Defensive: this branch relies on ValidateUpdate having run first and
		// left a non-success ValidationRcode (its line-31 fail-closed default).
		// If TrustUpdate is ever reached with a fresh UpdateStatus{} from a
		// future call site, ValidationRcode would still be its zero value
		// (RcodeSuccess) while we return an error — reintroducing exactly the
		// "responder answers NOERROR for a rejected update" bug that default
		// was added to prevent. Do not rely on a precondition we can enforce.
		if us.ValidationRcode == dns.RcodeSuccess {
			us.ValidationRcode = dns.RcodeRefused
		}
		if us.RejectionEDE == 0 {
			us.RejectionEDE = edns0.EDESig0BadSignature
		}
		return fmt.Errorf("update signed by %s (keyid %d) but no signature verified", us.Signers[0].Name, us.Signers[0].KeyId)
	}

	for _, key := range us.Signers {
		// dump.P(key)
		// A located key confers trust ONLY if its OWN signature verified over
		// the message bytes. us.Validated above is an aggregate ("at least one
		// signature verified"), which is not sufficient here: ValidateUpdate's
		// discovery loop appends a signer for every SIG RR matched on
		// SignerName+KeyTag alone, before any signature is checked, so a signer
		// whose signature then failed to verify is still present with
		// Validated=false. Without this per-signer check, a multi-SIG(0) UPDATE
		// could pair a genuine signature from an untrusted key with a forged SIG
		// naming a trusted key and be granted "by-trusted" status even though
		// the trusted key's signature was never verified. That would also defeat
		// the untrusted-KEY-delete refusal in ApproveTrustUpdate, which is gated
		// on us.ValidatedByTrustedKey.
		//
		// ValidateUpdate verifies every signer (it does not stop at the first
		// success), so in a legitimately dual-signed rollover UPDATE both the
		// old and the new key carry Validated=true and the loop below finds the
		// trusted one regardless of SIG RR order.
		if !key.Validated {
			continue
		}
		if key.Sig0Key.Trusted {
			lgDns.Info("TrustUpdate: update signed by trusted SIG(0) key", "signer", key.Name, "keyid", key.KeyId)
			us.SignatureType = "by-trusted"
			us.ValidatedByTrustedKey = true
			return nil
		}
	}
	// No trusted key's signature verified. Only then is the UPDATE read as a
	// bootstrap: a trusted key that signed it decides, whatever the order of
	// the SIG RRs, or a rollover signed by the old key and the new one would
	// be taken for the new key's bootstrap when the new key's SIG came first.
	for _, key := range us.Signers {
		if !key.Validated {
			continue
		}
		// A bootstrap UPDATE re-sent for a key already queued: the
		// self-signature of a bootstrap, answered NOERROR by the responder,
		// which leaves the stored key and its verification as they are
		// (reBootstrapDecision).
		if key.BootstrapQueued {
			us.SignatureType = "self-signed"
			us.BootstrapQueued = true
			return nil
		}
		if key.Sig0Key.DnssecValidated {
			us.SignatureType = "by-dnssec-validated"
			return nil
		}
		if key.Sig0Key.Source == "child-key-upload" {
			us.SignatureType = "self-signed"
			return nil
		}
	}
	// A signature verified with a located key that is nonetheless neither
	// trusted, DNSSEC-validated, nor a self-signed upload. Per
	// draft-ietf-dnsop-delegation-mgmt-via-ddns-03 check 4 the key is known
	// but not (or no longer) trusted, so respond REFUSED carrying one of the
	// three bootstrap-state EDEs of §"Interpretation of the Response" --
	// distinct from BADKEY, which means the key is unknown. The EDE is chosen
	// for the signer whose signature actually verified.
	signer := us.Signers[0]
	for i := range us.Signers {
		if us.Signers[i].Validated {
			signer = us.Signers[i]
			break
		}
	}
	us.ValidationRcode = dns.RcodeRefused
	us.RejectionEDE = knownUntrustedKeyEDE(signer.Sig0Key, zd.boundDelegationPolicy().Manual)
	why := edns0.EDECodeToString[us.RejectionEDE]
	// A re-bootstrap refused for the cooldown alone says so, and when to try
	// again. Only in place of the automatic-bootstrap answers: under a manual
	// policy no re-bootstrap would help anyway.
	if signer.ReBootstrapTooSoon > 0 && us.RejectionEDE != edns0.EDESig0ManualBootstrapRequired {
		us.RejectionEDE = edns0.EDESig0ReBootstrapTooSoon
		us.RejectionEDEText = reBootstrapTooSoonText(signer.ReBootstrapTooSoon)
		why = us.RejectionEDEText
	}
	return fmt.Errorf("update is signed by %s (keyid %d) which is known but not trusted (%s)",
		signer.Name, signer.KeyId, why)
}

// knownUntrustedKeyEDE picks the draft-ietf-dnsop-delegation-mgmt-via-ddns-03
// §"Interpretation of the Response" EDE for an UPDATE signed by a key the
// receiver knows but does not trust,
// with the same precedence childKeyState gives the KeyState codes 10/8/9:
// under a manual policy the actionable state is "manual bootstrap required"
// whatever automatic verification did; otherwise a recorded verification
// failure says waiting will not help; otherwise bootstrap is still in
// progress ("known, but not yet trusted").
func knownUntrustedKeyEDE(key *Sig0Key, manual bool) uint16 {
	if manual {
		return edns0.EDESig0ManualBootstrapRequired
	}
	if key != nil && key.ValidationFailed {
		return edns0.EDESig0KeyValidationFailed
	}
	return edns0.EDESig0KeyKnownButNotTrusted
}
