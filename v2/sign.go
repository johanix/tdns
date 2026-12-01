/*
 * Copyright (c) 2024 Johan Stenstam, johani@johani.org
 */
package tdns

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	core "github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
)

// sig0TTL is the TTL used for SIG(0) records in signed messages.
const sig0TTL uint32 = 300

// cryptoRandIntn returns a random int in [0, n) using crypto/rand.
func cryptoRandIntn(n int) int {
	if n <= 0 {
		return 0
	}
	max := big.NewInt(int64(n))
	val, err := rand.Int(rand.Reader, max)
	if err != nil {
		return 0 // fallback to 0 on error
	}
	return int(val.Int64())
}

func sigLifetime(t time.Time, lifetime uint32) (uint32, uint32) {
	sigJitter := time.Duration(time.Duration(cryptoRandIntn(61)) * time.Second)
	sigValidity := time.Duration(lifetime) * time.Second
	if lifetime == 0 {
		sigValidity = time.Duration(5 * time.Minute)
	}
	incep := uint32(t.Add(-sigJitter).Add(-60 * time.Second).Unix()) // inception == now -60s -jitter to allow for 60s clock skew
	expir := uint32(t.Add(sigValidity).Add(sigJitter).Unix())
	return incep, expir
}

func SignMsg(m dns.Msg, signer string, sak *Sig0ActiveKeys) (*dns.Msg, error) {

	if sak == nil || len(sak.Keys) == 0 {
		return nil, fmt.Errorf("SignMsg: no active SIG(0) keys available")
	}

	lgSigner.Debug("SignMsg: message details before signing", "compress", m.Compress, "extra_count", len(m.Extra), "ns_count", len(m.Ns), "question_count", len(m.Question), "answer_count", len(m.Answer), "id", m.Id)
	preBuf, preErr := m.Pack()
	if preErr == nil {
		lgSigner.Debug("SignMsg: packed message before signing", "buflen", len(preBuf), "first32", fmt.Sprintf("%x", preBuf[:min(32, len(preBuf))]))
	}

	for _, key := range sak.Keys {
		sigrr := new(dns.SIG)
		sigrr.Hdr = dns.RR_Header{
			Name:   key.KeyRR.Header().Name,
			Rrtype: dns.TypeSIG,
			Class:  dns.ClassINET,
			Ttl:    sig0TTL,
		}
		sigrr.RRSIG.KeyTag = key.KeyRR.DNSKEY.KeyTag()
		sigrr.RRSIG.Algorithm = key.KeyRR.DNSKEY.Algorithm
		sigrr.RRSIG.Inception, sigrr.RRSIG.Expiration = sigLifetime(time.Now().UTC(), 60*5) // 5 minutes
		sigrr.RRSIG.SignerName = signer

		signedBuf, err := sigrr.Sign(key.CS, &m)
		if err != nil {
			lgSigner.Error("sig.Sign failed", "signer", signer, "err", err)
			return nil, err
		}
		lgSigner.Debug("SignMsg: sig.Sign returned", "signed_buflen", len(signedBuf), "keyid", sigrr.RRSIG.KeyTag, "first32", fmt.Sprintf("%x", signedBuf[:min(32, len(signedBuf))]))
		m.Extra = append(m.Extra, sigrr)
	}
	lgSigner.Debug("SignMsg: message details after signing", "extra_count", len(m.Extra))
	postBuf, postErr := m.Pack()
	if postErr == nil {
		lgSigner.Debug("SignMsg: packed message after signing (what will be sent)", "buflen", len(postBuf), "first32", fmt.Sprintf("%x", postBuf[:min(32, len(postBuf))]))
	} else {
		lgSigner.Error("SignMsg: failed to pack message after signing", "err", postErr)
	}
	lgSigner.Debug("signed message", "msg", m.String())

	return &m, nil
}

// sigValiditySeconds returns the policy's signature validity for rrtype, or 0
// when no policy is bound or it sets none for this type.
func sigValiditySeconds(pol *DnssecPolicy, rrtype uint16) uint32 {
	if pol == nil {
		return 0
	}
	switch rrtype {
	case dns.TypeDNSKEY:
		return pol.SigValidity.DNSKEY
	case dns.TypeDS:
		return pol.SigValidity.DS
	default:
		return pol.SigValidity.Default
	}
}

// SignRRset signs an RRset with the zone's active KSK or ZSK keys, regenerating
// any RRSIGs that NeedsResigning indicates are stale. When clamp != nil
// (zone has clamping.enabled and a rollover is scheduled, or the policy sets
// ttls.max-served), the RR header TTLs are first clamped to
// min(rrset.UnclampedTTL, K * margin, MaxServedTTL) and then signed — so the
// resulting RRSIG.OrigTtl matches the served TTL. See §5.2 of the automated
// KSK rollover design.
//
// clamp == nil disables clamping entirely (no behavior change from the
// pre-4D signature). Most callers pass nil; SignZone builds a *ClampParams
// once per pass for clamping zones and threads it down.
//
// Storage contract (#797). The caller passes a pointer to its OWN core.RRset
// struct -- GetOnlyRRSet already returns one by value -- but the RRs and RRSIGs
// slices in it, their backing arrays and the records they point at are
// BORROWED: on most paths they belong to the published snapshot. SignRRset
// reads them and may keep pointers to unchanged records in slices it allocates
// itself; it never writes an element of a borrowed slice, never appends into a
// borrowed slice's spare capacity, and never assigns a field of a borrowed
// record. It returns its result by assigning new slices to the fields of
// *rrset. Callers therefore need not copy before signing, and must read the
// result from *rrset rather than from a slice they held before the call.
//
// When nothing is re-signed and the clamp changes nothing, *rrset comes back
// with the very slices it went in with. On error *rrset is unchanged.
func (zd *ZoneData) SignRRset(rrset *core.RRset, name string, dak *DnssecKeys, force bool, clamp *ClampParams) (bool, error) {

	if !zd.Options[OptOnlineSigning] && !zd.Options[OptInlineSigning] {
		return false, fmt.Errorf("SignRRset: zone %s does not allow signing (neither online-signing nor inline-signing)", zd.ZoneName)
	}

	var err error

	if dak == nil {
		// Ensure active keys exist (will generate if needed). SignRRset is never
		// reached with dak==nil while zd.mu is held (the one such caller,
		// resignWorkingSetSOAIfSigned, resolves the dak first), so zdLocked=false.
		dak, err = zd.EnsureActiveDnssecKeys(zd.KeyDB, false)
		if err != nil {
			if !isNoKeysForRemovedZone(err) {
				lgSigner.Error("failed to ensure active DNSSEC keys", "zone", zd.ZoneName, "err", err)
			}
			return false, err
		}
	}

	if dak == nil || len(dak.KSKs) == 0 || len(dak.ZSKs) == 0 {
		return false, fmt.Errorf("SignRRset: no active DNSSEC keys available")
	}

	// Before anything reads RRs[0]. An empty RRset is a caller error, and this
	// used to be the first thing the function did; the validity warning below
	// was added above it and turned that error return into a panic in a server
	// goroutine, which takes the process down (#565).
	if len(rrset.RRs) == 0 {
		return false, fmt.Errorf("SignRRset: rrset has no RRs")
	}

	// A zero signature validity -- no policy bound, or a bound policy that does
	// not set one for this type -- is silently turned into FIVE MINUTES by
	// sigLifetime, and nothing on the normal path renews those. It is legal and
	// almost never intended, so say so rather than let a zone go bogus a few
	// minutes after it loads.
	if sigValiditySeconds(zd.DnssecPolicy, rrset.RRs[0].Header().Rrtype) == 0 {
		lgSigner.Warn("signing with no signature validity: these RRSIGs will last five minutes",
			"zone", zd.ZoneName, "name", name,
			"rrtype", dns.TypeToString[rrset.RRs[0].Header().Rrtype],
			"policy_bound", zd.DnssecPolicy != nil)
	}

	// Storage contract (#797): everything reachable from *rrset on entry is
	// BORROWED -- the RRs and RRSIGs backing arrays and the records they point
	// at are, on most paths, the published snapshot's own, and a published
	// snapshot is what downstreams hold for that serial. Nothing below writes
	// into them. The work is done on a copy of the caller's struct, new state
	// goes into slices allocated here, and *rrset is assigned once, at the
	// end, on success. A failure returns with *rrset exactly as it was.
	work := *rrset

	// 4D K-step clamp. Copy-on-write: a record whose TTL changes is replaced
	// by a copy in a new slice, so the RRSIG covers the clamped TTL without
	// touching the record the caller handed in. No-op when clamp == nil.
	applyClampToRRset(&work, clamp)

	var signingkeys []*PrivateKeyCache

	if work.RRs[0].Header().Rrtype == dns.TypeDNSKEY {
		signingkeys = dak.KSKs
	} else {
		signingkeys = dak.ZSKs
	}

	ttl := work.RRs[0].Header().Ttl
	resigned := false
	now := time.Now().UTC()

	// SignRRset is purely additive: it ensures every RRset has an RRSIG
	// by every currently-active signing key, and drops only RRSIGs that
	// are expired or near-expiry (via NeedsResigning, evaluated below).
	// RRSIGs by no-longer-active keys are left in place — replacing them
	// is a zone-level "replacement" operation that belongs to ResignZone,
	// not to individual RRset additions.
	//
	// A signature is by a key when both its key tag and its algorithm match:
	// keys of different algorithms can share a tag, and an algorithm roll
	// puts both in the zone at once. A key with several signatures here is
	// re-signed when forced or when any of them is due, and all of them are
	// then replaced by the one new signature.
	sigs := work.RRSIGs
	for _, key := range signingkeys {
		tag, alg := key.DnskeyRR.KeyTag(), key.DnskeyRR.Algorithm

		have, due := false, force
		for _, rr := range sigs {
			sig, ok := rr.(*dns.RRSIG)
			if !ok || sig.KeyTag != tag || sig.Algorithm != alg {
				continue
			}
			have = true
			// force first: a forced re-sign (resignNow / triggerResign) must
			// re-sign regardless, and short-circuiting skips NeedsResigning's
			// work entirely on that path.
			if !due && NeedsResigning(sig, ttl) {
				due = true
			}
		}
		if have && !due {
			continue
		}
		if have {
			lgSigner.Debug("replacing older RRSIG by same DNSKEY", "name", work.RRs[0].Header().Name,
				"rrtype", dns.TypeToString[work.RRs[0].Header().Rrtype], "keytag", tag)
		}

		rrsig := new(dns.RRSIG)
		rrsig.Hdr = dns.RR_Header{
			Name:   work.RRs[0].Header().Name, // key.DnskeyRR.Header().Name,
			Rrtype: dns.TypeRRSIG,
			Class:  dns.ClassINET,
			Ttl:    ttl,
		}
		rrsig.KeyTag = tag
		rrsig.Algorithm = alg
		lifetime := sigValiditySeconds(zd.DnssecPolicy, work.RRs[0].Header().Rrtype)
		rrsig.Inception, rrsig.Expiration = sigLifetime(now, lifetime)
		rrsig.SignerName = zd.ZoneName // name

		// Sign copies each record before canonicalising it, so signing over
		// borrowed records does not write into them.
		if err := rrsig.Sign(key.CS, work.RRs); err != nil {
			lgSigner.Error("rrsig.Sign failed", "name", name, "err", err)
			return false, err
		}

		// 4D clamp invariant: warn if validity would expire before the
		// retired-key hold window completes. Doesn't refuse to sign.
		checkValidityInvariant(zd.ZoneName, rrsig, clamp, now)

		// A new slice every time, never an in-place removal or an append
		// into capacity the caller's slice may share with the snapshot.
		next := make([]dns.RR, 0, len(sigs)+1)
		for _, rr := range sigs {
			if sig, ok := rr.(*dns.RRSIG); ok && sig.KeyTag == tag && sig.Algorithm == alg {
				continue
			}
			next = append(next, rr)
		}
		sigs = append(next, rrsig)
		resigned = true
	}

	work.RRSIGs = sigs
	*rrset = work
	return resigned, nil
}

// XXX: Perhaps a working algorithm woul be to test for the remaining signature lifetime to be something like
//
//	less than 3 x resigning interval?
func NeedsResigning(rrsig *dns.RRSIG, servedTTL uint32) bool {
	expirationTime := time.Unix(int64(rrsig.Expiration), 0)
	remaining := time.Until(expirationTime)

	threshold := time.Duration(servedTTL)*time.Second + Conf.KaspPropagationDelay() + resignScanInterval()
	if remaining < threshold {
		lgSigner.Info("RRSIG needs resigning, remaining validity below served TTL headroom",
			"name", rrsig.Header().Name,
			"type_covered", dns.TypeToString[uint16(rrsig.TypeCovered)],
			"remaining", remaining.String(),
			"threshold", threshold.String())
		return true
	}
	return false
}

// refreshActiveDnssecKeys rebuilds the per-zone signing-keys snapshot from the
// committed keystore and returns the active set. context is used in error
// messages to indicate when/why the refresh occurred.
func (zd *ZoneData) refreshActiveDnssecKeys(kdb *KeyDB, context string) (*DnssecKeys, error) {
	if err := zd.republishSigningKeys(kdb); err != nil {
		lgSigner.Error("failed to republish DNSSEC active keys", "zone", zd.ZoneName, "context", context, "err", err)
		return nil, err
	}
	return zd.ActiveDnssecKeys(), nil
}

// reconcileActiveKeyAlgorithms reconciles active keys against the zone's policy
// algorithm. For a SAME-algorithm policy (the common case) it is a no-op. For an
// algorithm MISMATCH the behavior is mode-aware (dnssec.completeness):
//
//   - ZSK mismatch, RELAXED mode: do NOT retire the wrong-alg active ZSK. The
//     gradual FIFO ZSK roll (change-policy binds the new alg → newly-generated
//     keys carry it → standbys drain in order, asap is the throttle) carries
//     the transition. Retiring here would be the unsafe synchronous swap.
//   - ZSK mismatch, STRICT mode: REFUSE. Strict-mode algorithm rollover
//     (maintained whole-zone double-signature) is not implemented; running the
//     legacy synchronous retire would produce an unsafe zone.
//   - KSK mismatch, EITHER mode: REFUSE. A KSK algorithm rollover must go
//     through the parent-coordinated engine (standby DS gate); the legacy
//     immediate retire here bypasses the gate and bogus-zones the parent DS
//     chain. Not yet built — refuse rather than run the unsafe swap.
//
// CSK mode (Mode==csk) early-returns: it never reaches the key loops, so a CSK
// algorithm change is refused at the ENTRY layer (change-policy/set-policy), not
// here. See the algorithm-rollover plan §8.3.
//
// It returns true if it retired/removed any key (the caller must then re-fetch
// the active set). Refusals are returned as errors so a background re-sign can
// never silently run the unsafe swap — the entry layer is the front door, this
// is the backstop.
func (zd *ZoneData) reconcileActiveKeyAlgorithms(kdb *KeyDB, dak *DnssecKeys) (bool, error) {
	if zd.DnssecPolicy == nil || zd.DnssecPolicy.Mode == DnssecPolicyModeCSK {
		return false, nil
	}

	relaxed := Conf.Internal.Completeness == CompletenessRelaxed

	rolloverInProgress := false
	var algRoll *KskAlgRollState
	if row, err := LoadRolloverZoneRow(kdb, zd.ZoneName); err != nil {
		return false, err
	} else if row != nil {
		rolloverInProgress = row.RolloverInProgress
		if algRoll, err = kskAlgRollFromRow(row); err != nil {
			return false, err
		}
	}

	// KSK algorithm mismatch: never the legacy synchronous retire, which
	// would bypass the parent DS and bogus the chain. A KSK algorithm
	// rollover is parent-coordinated engine work: with an auto-rollover
	// policy bound the engine spawns one on its next tick and this is a
	// no-op (mirroring the relaxed ZSK branch below); during the roll the
	// old-algorithm head is the engine's, still signing, and is skipped;
	// with no engine (rollover.method: none) nothing can carry the
	// transition and the mismatch is refused.
	for _, ksk := range dak.KSKs {
		if ksk.DnskeyRR.Algorithm == zd.DnssecPolicy.KSKAlgorithm {
			continue
		}
		if algRoll != nil && ksk.DnskeyRR.Algorithm == algRoll.FromAlg {
			continue
		}
		if zd.DnssecPolicy.Rollover.Method == RolloverMethodNone {
			return false, fmt.Errorf("KSK algorithm rollover requires an auto-rollover policy for zone %s (active KSK %d is %s, policy wants %s, rollover.method is none); bind a policy with rollover.method multi-ds or double-signature, or on a test zone run `zone dnssec policy-reset`",
				zd.ZoneName, ksk.KeyId, dns.AlgorithmToString[ksk.DnskeyRR.Algorithm], dns.AlgorithmToString[zd.DnssecPolicy.KSKAlgorithm])
		}
		lgSigner.Info("active KSK algorithm differs from policy; the rollover engine will spawn an algorithm roll on its next tick (not retiring)",
			"zone", zd.ZoneName, "keyid", ksk.KeyId,
			"have", dns.AlgorithmToString[ksk.DnskeyRR.Algorithm], "want", dns.AlgorithmToString[zd.DnssecPolicy.KSKAlgorithm])
	}

	// ZSK algorithm mismatch: refuse in strict mode; no-op in relaxed mode (the
	// gradual roll carries it). A matching ZSK falls through to the leftover
	// sweep below unchanged.
	for _, zsk := range dak.ZSKs {
		if zsk.DnskeyRR.Flags != 256 { // KSK-reused-as-CSK handled by the KSK loop
			continue
		}
		if zsk.DnskeyRR.Algorithm == zd.DnssecPolicy.ZSKAlgorithm {
			continue
		}
		if !relaxed {
			return false, fmt.Errorf("strict-mode ZSK algorithm rollover not implemented for zone %s (active ZSK %d is %s, policy wants %s); set dnssec.completeness: relaxed to roll the ZSK algorithm gradually",
				zd.ZoneName, zsk.KeyId, dns.AlgorithmToString[zsk.DnskeyRR.Algorithm], dns.AlgorithmToString[zd.DnssecPolicy.ZSKAlgorithm])
		}
		lgSigner.Info("relaxed mode: active ZSK algorithm differs from policy; leaving it for the gradual FIFO roll (not retiring)",
			"zone", zd.ZoneName, "keyid", zsk.KeyId,
			"have", dns.AlgorithmToString[zsk.DnskeyRR.Algorithm], "want", dns.AlgorithmToString[zd.DnssecPolicy.ZSKAlgorithm])
	}

	retiredAny := false

	// Standby and published keys of a wrong algorithm are normally leftovers
	// from a prior policy — they never signed, so removing them is safe and
	// drops them out of the DNSKEY RRset. BUT in relaxed mode an old-alg
	// standby/published ZSK during a roll is a legitimate FIFO member, not a
	// leftover: deleting it by algorithm would break the gradual drain. So in
	// relaxed mode SKIP the algorithm-based deletion for same-role ZSK keys
	// (the standby total-count cap in maintainStandbyKeys is the relaxed-mode
	// bloat valve instead). KSK leftovers are still removed (respecting the
	// rollover-in-progress guard); strict mode is unchanged.
	for _, state := range []string{DnskeyStateStandby, DnskeyStatePublished} {
		keys, err := GetDnssecKeysByState(kdb, zd.ZoneName, state)
		if err != nil {
			return retiredAny, fmt.Errorf("reconcile: list %s keys for zone %s: %w", state, zd.ZoneName, err)
		}
		for _, k := range keys {
			var want uint8
			role := "ZSK"
			if k.Flags&dns.SEP != 0 {
				want, role = zd.DnssecPolicy.KSKAlgorithm, "KSK"
			} else {
				want = zd.DnssecPolicy.ZSKAlgorithm
			}
			if k.Algorithm == want {
				continue
			}
			if role == "ZSK" && relaxed {
				// Legitimate old-alg FIFO member during a relaxed roll.
				continue
			}
			if role == "KSK" && (rolloverInProgress || (algRoll != nil && k.Algorithm == algRoll.FromAlg)) {
				// The engine owns every KSK while a rollover is in flight,
				// and the old-algorithm FIFO in particular during an
				// algorithm roll (its spawn already froze the pipeline).
				lgSigner.Warn("non-active KSK algorithm differs from policy but a rollover is in progress; deferring removal",
					"zone", zd.ZoneName, "keyid", k.KeyTag, "state", state)
				continue
			}
			lgSigner.Info("removing non-active DNSSEC key: algorithm no longer matches policy",
				"zone", zd.ZoneName, "keyid", k.KeyTag, "role", role, "state", state,
				"have", dns.AlgorithmToString[k.Algorithm], "want", dns.AlgorithmToString[want])
			if err := UpdateDnssecKeyState(kdb, zd.ZoneName, k.KeyTag, DnskeyStateRemoved); err != nil {
				return retiredAny, fmt.Errorf("reconcile: remove %s %d (%s) for zone %s: %w", role, k.KeyTag, state, zd.ZoneName, err)
			}
			retiredAny = true
		}
	}

	return retiredAny, nil
}

// EnsureActiveDnssecKeys ensures that a zone has active DNSSEC keys.
// If no active keys exist, it will:
// 1. Try to promote published keys to active (if available)
// 2. Generate new KSK and ZSK keys if needed
// Returns the active DNSSEC keys or an error if key generation fails.
//
// zdLocked signals that the caller already holds zd.mu. When true the final
// DNSKEY publish is routed through publishDnskeyRRsLocked (which does NOT take
// zd.mu) instead of PublishDnskeyRRs (which does) — otherwise the re-lock would
// self-deadlock (Go mutexes are not reentrant). The only zd.mu-holding caller is
// resignWorkingSetSOAIfSigned (via the publish path); every other caller resolves
// keys before taking zd.mu and passes false.
// ErrDnssecPolicyNotBound reports that a zone's active keys cannot be resolved
// because its DNSSEC policy has not been bound yet, and there are no keys to
// fall back on. Binding happens post-Ready, so this is the ordinary state of a
// brand-new zone's first publishes -- NOT a fault.
//
// It exists to be matched, so a caller can tell it apart from a real failure
// (an unreachable KeyDB, say): the first means "publish unsigned, stay not
// Ready, signing follows when the policy binds", the second means "refuse the
// publish and keep serving the last good snapshot".
//
// Note where it can actually be raised: only when zd.DnssecPolicy is nil (see
// the guard below). The publish path returns on that condition BEFORE it calls
// this function, so publishWorkingSetLocked's match on this sentinel is
// currently unreachable and is kept as a backstop rather than as the mechanism.
// That ordering is deliberate and was arrived at the hard way -- signing under a
// nil policy produces five-minute signatures -- and it is explained where the
// guard is. See docs/2026-09-05-signing-publish-notify-correctness.md §3.3.
var ErrDnssecPolicyNotBound = errors.New("no DNSSEC policy bound yet; cannot generate active keys")

func (zd *ZoneData) EnsureActiveDnssecKeys(kdb *KeyDB, zdLocked bool) (*DnssecKeys, error) {
	if !zd.Options[OptOnlineSigning] && !zd.Options[OptInlineSigning] {
		return nil, fmt.Errorf("EnsureActiveDnssecKeys: zone %s does not allow signing (neither online-signing nor inline-signing)", zd.ZoneName)
	}

	// A ZoneData that has left Zones (deleted, or replaced by a modify) gets
	// no keys, on every path, the one for complete active roles included:
	// the keys are looked up by the zone's name, and after a delete and a
	// re-add of the name they are the new zone's. Every write to the keys
	// below is made under the zone keys lock with the ZoneData checked
	// again under it (lockZoneKeys); this check keeps the common case quiet.
	if zd.removed.Load() {
		return nil, zd.noKeysForRemovedZone("EnsureActiveDnssecKeys")
	}

	if testHookEnsureKeys != nil {
		testHookEnsureKeys("lookup")
	}
	dak, err := kdb.GetDnssecKeys(zd.ZoneName, DnskeyStateActive)
	if err != nil {
		lgSigner.Error("failed to get DNSSEC active keys", "zone", zd.ZoneName, "err", err)
		return nil, err
	}
	// Checked again after the lookup, for every path after it, the owned
	// one included. Keys found by name are a zone's added after this
	// ZoneData's delete only if that delete was done before the lookup,
	// and the delete marks this ZoneData first: so the mark is seen here.
	if zd.removed.Load() {
		return nil, zd.noKeysForRemovedZone("EnsureActiveDnssecKeys")
	}

	// A zone whose key lifecycle is owned (KeyLifecycleOwner): the owner
	// promotes, mints and reconciles; this path only reads. A role without
	// an active key is one the owner has not released yet, which the
	// publish path reads as "not yet".
	if zoneOwned(zd) {
		if len(dak.KSKs) == 0 || len(dak.ZSKs) == 0 {
			return nil, fmt.Errorf("EnsureActiveDnssecKeys: zone %s: %w (its key lifecycle is owned)", zd.ZoneName, ErrKeyGenerationDeferred)
		}
		return dak, nil
	}

	// Reconcile the active key algorithms against the policy. An active-key
	// algorithm mismatch is REFUSED with an error (a KSK mismatch in either
	// mode, a ZSK mismatch under strict completeness) — never the legacy
	// synchronous retire, which is the unsafe path for an algorithm change. A
	// relaxed-mode ZSK mismatch is a no-op (the gradual roll carries it). The
	// boolean return reports only whether non-active leftover keys
	// (standby/published of a wrong algorithm) were removed, in which case we
	// re-fetch the active set. On a same-algorithm zone this is an idempotent
	// no-op, safe on every sign/re-sign. Under the zone keys lock, and only
	// for a ZoneData still in Zones: an old one's policy must not remove a
	// key of a zone added since under the same name.
	if testHookEnsureKeys != nil {
		testHookEnsureKeys("reconcile")
	}
	unlockKeys, err := zd.lockZoneKeys("EnsureActiveDnssecKeys")
	if err != nil {
		return nil, err
	}
	removed, err := zd.reconcileActiveKeyAlgorithms(kdb, dak)
	unlockKeys()
	if err != nil {
		return nil, err
	} else if removed {
		dak, err = zd.refreshActiveDnssecKeys(kdb, "after algorithm reconcile")
		if err != nil {
			return nil, err
		}
	}

	// If we already have active keys (including a real ZSK, not just KSK reused as CSK), return them
	if len(dak.KSKs) > 0 && len(dak.ZSKs) > 0 {
		// Check if we have a real ZSK (flags=256) or just KSK reused as CSK (flags=257)
		hasRealZSK := false
		for _, zsk := range dak.ZSKs {
			if zsk.DnskeyRR.Flags == 256 {
				hasRealZSK = true
				break
			}
		}
		if hasRealZSK {
			// Nothing written on this path, but the keys were read by name:
			// a ZoneData removed meanwhile does not sign with them.
			if zd.removed.Load() {
				return nil, zd.noKeysForRemovedZone("EnsureActiveDnssecKeys")
			}
			return dak, nil
		}
		if zd.DnssecPolicy != nil {
			for _, zsk := range dak.ZSKs {
				if zsk.DnskeyRR.Flags == 257 {
					WarnLargeAlgKskReusedAsZsk(zd, zsk.DnskeyRR.Algorithm, Conf.IsLargeAlgorithm, zdLocked)
					break
				}
			}
		}
		// If we only have KSK reused as CSK, we'll generate a real ZSK below
	}

	// A ZoneData that has left Zones gets no keys: a delete has taken, or
	// is about to take, the zone's keys, and keys made now would outlive
	// it. Checked again under the zone keys lock below; this check keeps
	// the common case quiet.
	if zd.removed.Load() {
		return nil, zd.noKeysForRemovedZone("EnsureActiveDnssecKeys")
	}

	lgSigner.Info("no active DNSSEC keys available, will generate new keys", "zone", zd.ZoneName)

	if testHookEnsureKeys != nil {
		testHookEnsureKeys("make")
	}
	// The policy binding, read once for the guard, the keys made and the
	// warning below: a policy apply or reset writes it under zd.mu, and a
	// failed one puts the old binding back, which may be none. Read before
	// the zone keys lock, under which zd.mu is never taken.
	var pol *DnssecPolicy
	if zdLocked {
		pol = zd.DnssecPolicy
	} else {
		zd.mu.Lock()
		pol = zd.DnssecPolicy
		zd.mu.Unlock()
	}
	// The promotion and the generation below write the zone's keys: under
	// the zone keys lock, held until the keys are made, and only for a
	// ZoneData still in Zones. A zone delete takes the lock to delete the
	// keys after it has marked the ZoneData, so keys are promoted or made
	// before the delete takes them, or not at all.
	unlockKeys, err = zd.lockZoneKeys("EnsureActiveDnssecKeys")
	if err != nil {
		return nil, err
	}
	defer unlockKeys()

	// Try to promote published keys to active first
	dpk, err := kdb.GetDnssecKeys(zd.ZoneName, DnskeyStatePublished)
	if err != nil {
		lgSigner.Error("failed to get DNSSEC published keys", "zone", zd.ZoneName, "err", err)
		return nil, err
	}

	if len(dpk.KSKs) > 0 || len(dpk.ZSKs) > 0 {
		lgSigner.Info("published DNSSEC keys available for promotion", "zone", zd.ZoneName)

		var promotedKskKeyId uint16
		promotedKsk := false

		// Promote the first published KSK to active
		for _, ksk := range dpk.KSKs {
			promotedKskKeyId = ksk.KeyId
			err = kdb.PromoteDnssecKey(zd.ZoneName, promotedKskKeyId, DnskeyStatePublished, DnskeyStateActive)
			if err != nil {
				lgSigner.Error("failed to promote published KSK to active", "zone", zd.ZoneName, "err", err)
				return nil, err
			}
			lgSigner.Info("promoted published KSK to active", "zone", zd.ZoneName, "keyid", promotedKskKeyId)
			promotedKsk = true
			break
		}

		// Promote the first published ZSK to active unless it has the same
		// keyid as the promoted KSK
		for _, zsk := range dpk.ZSKs {
			if promotedKsk && zsk.KeyId == promotedKskKeyId {
				continue
			}
			zskKeyId := zsk.KeyId
			err = kdb.PromoteDnssecKey(zd.ZoneName, zskKeyId, DnskeyStatePublished, DnskeyStateActive)
			if err != nil {
				lgSigner.Error("failed to promote published ZSK to active", "zone", zd.ZoneName, "err", err)
				return nil, err
			}
			lgSigner.Info("promoted published ZSK to active", "zone", zd.ZoneName, "keyid", zskKeyId)
			break
		}

		// Re-fetch active keys after promotion
		dak, err = kdb.GetDnssecKeys(zd.ZoneName, DnskeyStateActive)
		if err != nil {
			lgSigner.Error("failed to get DNSSEC active keys after promotion", "zone", zd.ZoneName, "err", err)
			return nil, err
		}
	}

	// PR-2 defers DNSSEC policy binding to the post-Ready sync, so a brand-new
	// zone can reach here mid-first-load with zd.DnssecPolicy still nil. Key
	// generation below reads pol.KSKAlgorithm / .ZSKAlgorithm — guard
	// the nil deref (was a SIGSEGV) and return ErrDnssecPolicyNotBound instead,
	// which the publish path reads as "not yet" rather than as a fault: the zone
	// publishes unsigned and stays not Ready, and the policy apply signs it once
	// syncZoneDnssecPolicyFromConfig binds. Note this fires only when keys are
	// MISSING -- a restart has keys and a nil policy, and must sign. Test for a
	// REAL ZSK (Flags 256), not just
	// a non-empty dak.ZSKs: a KSK reused as CSK (Flags 257) is counted in dak.ZSKs
	// but does NOT satisfy the ZSK-generate path below, which would still deref
	// the nil policy — the incomplete-guard SIGSEGV CodeRabbit caught.
	hasRealZSK := false
	for _, zsk := range dak.ZSKs {
		if zsk.DnskeyRR.Flags == 256 {
			hasRealZSK = true
			break
		}
	}
	if (len(dak.KSKs) == 0 || !hasRealZSK) && pol == nil {
		return nil, fmt.Errorf("EnsureActiveDnssecKeys: zone %s: %w", zd.ZoneName, ErrDnssecPolicyNotBound)
	}

	// Generate the KSK and the ZSK that are still missing, still under the
	// zone keys lock; released before anything takes zd.mu.
	_, madeZSK, err := zd.makeMissingDnssecKeys(kdb, pol)
	unlockKeys()
	if err != nil {
		return nil, err
	}
	if testHookEnsureKeys != nil {
		testHookEnsureKeys("made")
	}
	if madeZSK {
		WarnLargeAlgZoneSigningRole(zd, "ZSK", pol.ZSKAlgorithm, Conf.IsLargeAlgorithm, zdLocked)
	}
	// Invalidate cache and re-fetch active keys after key generation, or
	// after another caller made them while this one waited for the lock.
	dak, err = zd.refreshActiveDnssecKeys(kdb, "after key generation")
	if err != nil {
		return nil, err
	}

	if len(dak.KSKs) == 0 {
		return nil, fmt.Errorf("EnsureActiveDnssecKeys: failed to generate active KSK for zone %s", zd.ZoneName)
	}

	// Ensure we have fresh data before publishing (invalidate cache and re-fetch)
	dak, err = zd.refreshActiveDnssecKeys(kdb, "before publishing")
	if err != nil {
		return nil, err
	}
	// The keys were read by name again, after the zone keys lock was
	// released: a ZoneData removed meanwhile neither publishes nor signs
	// with them, as after the lookup above.
	if zd.removed.Load() {
		return nil, zd.noKeysForRemovedZone("EnsureActiveDnssecKeys")
	}

	// Publish DNSKEYs to the zone so they're available in queries and AXFR.
	// When the caller already holds zd.mu (zdLocked), use the *Locked variant so
	// we don't re-acquire zd.mu and self-deadlock.
	if zdLocked {
		err = zd.publishDnskeyRRsLocked(dak)
	} else {
		err = zd.PublishDnskeyRRs(dak)
	}
	if err != nil {
		lgSigner.Warn("failed to publish DNSKEY RRs", "zone", zd.ZoneName, "err", err)
		// Don't fail if publishing fails, keys are still usable for signing
	}

	return dak, nil
}

// errNoKeysForRemovedZone: nothing is done to the keys for a ZoneData that
// has left Zones (zd.removed), deleted or replaced: no key is made, promoted
// or removed for it, and no SIG(0) key is sent to the parent. The paths
// that meet it stay quiet: noKeysForRemovedZone has said so.
var errNoKeysForRemovedZone = errors.New("the zone was deleted or replaced; its keys are left alone")

// isNoKeysForRemovedZone reports whether err is errNoKeysForRemovedZone,
// which the paths that log a failed signing or policy apply do not log.
func isNoKeysForRemovedZone(err error) bool {
	return errors.Is(err, errNoKeysForRemovedZone)
}

// noKeysForRemovedZone says, in one Info line, that op leaves the keys of a
// zone that has gone alone, and returns errNoKeysForRemovedZone.
func (zd *ZoneData) noKeysForRemovedZone(op string) error {
	lgSigner.Info("keys left alone: the zone was deleted or replaced", "zone", zd.ZoneName, "op", op)
	return fmt.Errorf("%s: zone %s: %w", op, zd.ZoneName, errNoKeysForRemovedZone)
}

// testHookEnsureKeys, when set, runs in EnsureActiveDnssecKeys at each
// stage: "lookup" before it looks up the active keys, "reconcile" before
// it takes the zone keys lock for the algorithm reconcile, "make" once it
// has found keys missing, before it takes the lock to promote or make them,
// "made" once it has released that lock, before it reads the keys again.
var testHookEnsureKeys func(stage string)

// makeMissingDnssecKeys generates the zone's active KSK and real ZSK
// (Flags 256) when the keystore has none, and reports which it made. The
// caller holds the zone keys lock (lockZoneKeys), which a zone delete takes
// to delete the zone's keys after it has marked the ZoneData (zd.removed):
// the keys are either made before the delete takes the lock, and go with
// the zone, or not made at all. The active keys are read again under the
// lock, from the keystore: a ZoneData that waited for another caller to
// make them makes none of its own. Only KeyDB work runs here, with what a
// keystore commit does after it (the signing-keys republish, the DS
// engine's mark, a queued re-sign), none of which takes a ZoneData lock.
// The keys are made under pol, the caller's one read of the zone's policy
// binding, so that the KSK and the ZSK are made under the same policy.
func (zd *ZoneData) makeMissingDnssecKeys(kdb *KeyDB, pol *DnssecPolicy) (madeKSK, madeZSK bool, err error) {
	dak, err := loadSigningKeysFromDB(kdb, zd.ZoneName)
	if err != nil {
		return false, false, fmt.Errorf("EnsureActiveDnssecKeys: read active keys of zone %s: %w", zd.ZoneName, err)
	}
	// Counted before the KSK is made: a KSK alone is also listed among the
	// ZSKs (Flags 257, reused as a CSK) and is no ZSK.
	hasRealZSK := false
	for _, zsk := range dak.ZSKs {
		if zsk.DnskeyRR.Flags == 256 {
			hasRealZSK = true
			break
		}
	}
	// The keys read again may lack a role the caller found: none is made
	// without a policy.
	if (len(dak.KSKs) == 0 || !hasRealZSK) && pol == nil {
		return false, false, fmt.Errorf("EnsureActiveDnssecKeys: zone %s: %w", zd.ZoneName, ErrDnssecPolicyNotBound)
	}

	// The KSK is generated ACTIVE, as it always has been: a zone with no
	// active key cannot sign.
	if len(dak.KSKs) == 0 {
		pkc, msg, err := kdb.GenerateKeypair(zd.ZoneName, "ensure-active-keys", DnskeyStateActive, dns.TypeDNSKEY, pol.KSKAlgorithm, "KSK", nil)
		if err != nil {
			return false, false, fmt.Errorf("EnsureActiveDnssecKeys: failed to generate KSK for zone %s: %v", zd.ZoneName, err)
		}
		madeKSK = true
		lgSigner.Info("generated KSK", "msg", msg)
		// Bootstrap KSK landed straight in active. Register in
		// RolloverKeyState so rolloverDue and the K-step clamp scheduler
		// can find an active_at timestamp. No-op for non-rollover zones.
		if err := RegisterBootstrapActiveKSK(kdb, zd.ZoneName, pkc.KeyId, pol.Rollover.Method, pol.KSKAlgorithm); err != nil {
			return madeKSK, false, fmt.Errorf("EnsureActiveDnssecKeys: register bootstrap KSK for zone %s keyid %d: %w", zd.ZoneName, pkc.KeyId, err)
		}
	}

	// Generate ZSK only if we have zero real ZSKs.
	if !hasRealZSK {
		_, msg, err := kdb.GenerateKeypair(zd.ZoneName, "ensure-active-keys", DnskeyStateActive, dns.TypeDNSKEY, pol.ZSKAlgorithm, "ZSK", nil)
		if err != nil {
			return madeKSK, false, fmt.Errorf("EnsureActiveDnssecKeys: failed to generate ZSK for zone %s: %v", zd.ZoneName, err)
		}
		madeZSK = true
		lgSigner.Info("generated ZSK", "msg", msg)
	}
	return madeKSK, madeZSK, nil
}

// ResignZone re-signs every RRset in the zone from scratch with the
// currently-active keys. This is the "replacement" counterpart to
// SignZone's purely additive semantics: SignZone leaves existing
// RRSIGs alone (it only fills gaps and refreshes near-expiry ones);
// ResignZone discards each RRset's RRSIGs and rebuilds them by the
// active key set.
//
// Use after toggling key states (active → inactive, retired, removed)
// when you want the served zone's RRSIG set to match the new active
// set immediately, rather than waiting for natural expiry.
//
// Per-RRset publish atomicity: the strip-and-resign happens on a
// local copy of each RRset, and the result is published via a single
// RRtypes.Set call. Readers (queries, AXFR) therefore go from "old
// RRSIGs" directly to "new RRSIGs" with no observable intermediate
// state in which the RRset is unsigned. A bulk strip-then-SignZone
// would have left the entire zone partially unsigned during the
// sign pass — visible to any concurrent query or zone transfer.
//
// Delegations follow the same rules as SignZone: a delegation NS RRset
// is not signed, and nothing below a delegation is signed at all.
//
// Returns the count of RRSIGs written by the final pass.
func (zd *ZoneData) ResignZone(ctx context.Context, kdb *KeyDB) (int, error) {
	if !zd.Options[OptOnlineSigning] && !zd.Options[OptInlineSigning] {
		return 0, fmt.Errorf("ResignZone: zone %s should not be signed here (neither online-signing nor inline-signing)", zd.ZoneName)
	}
	if zd.HasError(DnssecError) {
		return 0, fmt.Errorf("ResignZone: zone %s has DNSSEC error: %s", zd.ZoneName, zd.ErrorMsg)
	}

	dak, err := zd.EnsureActiveDnssecKeys(kdb, false)
	if err != nil {
		if !isNoKeysForRemovedZone(err) {
			lgSigner.Error("ResignZone: failed to ensure active DNSSEC keys", "zone", zd.ZoneName, "err", err)
		}
		return 0, err
	}

	var clamp *ClampParams
	if zd.DnssecPolicy != nil {
		clamp, err = ClampParamsForZone(kdb, zd.ZoneName, zd.DnssecPolicy, time.Now())
		if err != nil {
			lgSigner.Error("ResignZone: ClampParamsForZone failed; refusing to sign", "zone", zd.ZoneName, "err", err)
			return 0, fmt.Errorf("ResignZone: ClampParamsForZone for zone %s: %w", zd.ZoneName, err)
		}
	}

	zd.mu.Lock()
	defer zd.mu.Unlock()
	newrrsigs, err := zd.resignWorkingSetLocked(ctx, dak, clamp)
	if err != nil {
		return newrrsigs, err
	}

	zd.publishOrQueueLocked(zd.generation.Load(), false) // the gate: a busy zone's pass goes out with the next publish

	lgSigner.Info("ResignZone completed",
		"zone", zd.ZoneName, "rrsigs_written", newrrsigs)
	return newrrsigs, nil
}

// resignWorkingSetLocked is ResignZone's pass, without its lock and its publish:
// it stages the zone with every RRset's RRSIGs replaced, the NSEC chain and the
// DNSKEY RRset built from dak. Caller holds zd.mu and publishes. On an error what
// it staged so far stays staged.
func (zd *ZoneData) resignWorkingSetLocked(ctx context.Context, dak *DnssecKeys, clamp *ClampParams) (int, error) {
	zd.ensureWorkingSet()

	if !zd.Options[OptBlackLies] {
		if err := zd.GenerateNsecChainWithDak(ctx, dak); err != nil {
			return 0, err
		}
	}

	if err := zd.publishDnskeyRRsLocked(dak); err != nil {
		return 0, err
	}

	names := zd.workingOwnerNamesLocked()
	var delegations []string
	for _, name := range names {
		if core.EqualNames(name, zd.ZoneName) {
			continue
		}
		owner := zd.stagedOwner(name)
		if owner == nil {
			continue
		}
		if _, exist := owner.RRtypes.Get(dns.TypeNS); exist {
			delegations = append(delegations, name)
		}
	}

	occluded := occludedNames(names, delegations)

	managesZonemd := zd.zoneManagesZonemd()

	newrrsigs := 0
	for _, name := range names {
		owner := zd.stagedOwner(name)
		if owner == nil {
			continue
		}
		// Below a delegation is the child's data; see SignZone (#546). This
		// path used to nil-and-resign these RRsets, so without the strip the
		// change would swap refreshed signatures for frozen ones.
		if occluded[name] {
			zd.stripOccludedRRSIGsLocked(name, owner)
			continue
		}
		_, hasNS := owner.RRtypes.Get(dns.TypeNS)
		isDelegation := hasNS && !core.EqualNames(name, zd.ZoneName)

		for _, rrt := range owner.RRtypes.Keys() {
			if rrt == dns.TypeRRSIG {
				continue
			}
			// The apex ZONEMD is signed by the publish that computes its
			// digest, which runs after this pass -- and after the NSEC
			// restitch, whose output the digest covers. A signature made here
			// would be over a value that is about to be replaced and never
			// reaches the wire. See zonemd_publish.go.
			if managesZonemd && rrt == dns.TypeZONEMD && core.EqualNames(name, zd.ZoneName) {
				continue
			}
			// Only the DS at a delegation point; see SignZone.
			if isDelegation && rrt != dns.TypeDS {
				if rrt == dns.TypeKEY {
					zd.deleteChildKeyAtCutLocked(name)
					continue
				}
				zd.stripRRSIGsLocked(name, rrt, owner.RRtypes.GetOnlyRRSet(rrt))
				continue
			}
			// Work on a local copy. The published RRset stays unchanged
			// until we Set the new one back in a single atomic store, so
			// readers never observe an unsigned intermediate state.
			//
			// The RRs in it are borrowed from the published snapshot (the
			// owner is at most a cloneOwner struct copy); SignRRset's storage
			// contract is what keeps the TTL clamp from writing into them
			// (#797).
			rrset := owner.RRtypes.GetOnlyRRSet(rrt)
			rrset.RRSIGs = nil
			resigned, err := zd.SignRRset(&rrset, zd.ZoneName, dak, true, clamp)
			if err != nil {
				lgSigner.Error("ResignZone: SignRRset failed",
					"zone", zd.ZoneName, "name", name,
					"rrtype", dns.TypeToString[rrt], "err", err)
				return newrrsigs, err
			}
			zd.stageRRsetLocked(name, rrset)
			if resigned {
				newrrsigs++
			}
		}

		// The NSEC property is signed like any other RRset. It is not in
		// RRtypes, so the loop above cannot reach it -- and an unsigned NSEC
		// makes the whole chain useless to the secondaries that depend on it,
		// which is not visible here because this server synthesises its own
		// denial and never consults the chain.
		if cur := zd.stagedOwner(name); cur != nil && len(cur.NSEC.RRs) > 0 {
			// A copy: these records are shared with the snapshot currently
			// being served. (Signing clamped TTLs in place until #797; the
			// copy predates SignRRset's storage contract and is kept.)
			nsec := cloneRRset(cur.NSEC)
			nsec.RRSIGs = nil
			resigned, err := zd.SignRRset(&nsec, zd.ZoneName, dak, true, clamp)
			if err != nil {
				lgSigner.Error("ResignZone: signing the NSEC failed",
					"zone", zd.ZoneName, "name", name, "err", err)
				return newrrsigs, err
			}
			zd.stageNsecLocked(name, nsec)
			if resigned {
				newrrsigs++
			}
		}
	}
	return newrrsigs, nil
}

// StripZoneRRSIGs removes, from every RRset in the served zone data, the RRSIGs
// for which remove(rrsig) returns true. It is purely subtractive — it does NOT
// re-sign. Used to drop orphan signatures left by a key that was removed (a key
// in "removed" state, or hard-deleted by `clear`): such a key is no longer in
// the DNSKEY RRset, so its RRSIGs are unvalidatable and must go. Re-signing
// (SignZone) is additive and never removes another key's RRSIGs, which is why
// this explicit strip is needed.
//
// Per-RRset atomicity matches ResignZone: each RRset is modified on a local
// copy and published via a single RRtypes.Set, so readers never see a partial
// state. Returns the number of RRSIGs removed. ctx lets a large-zone strip be
// cancelled (e.g. on shutdown); callers without a meaningful context may pass
// context.Background().
func (zd *ZoneData) StripZoneRRSIGs(ctx context.Context, remove func(*dns.RRSIG) bool) (int, error) {
	zd.mu.Lock()
	defer zd.mu.Unlock()
	removed, err := zd.stripZoneRRSIGsLocked(ctx, remove, nil)
	if err != nil {
		return removed, err
	}
	if removed > 0 {
		zd.publishOrQueueLocked(zd.generation.Load(), false) // the gate: a busy zone's pass goes out with the next publish
		lgSigner.Info("stripped orphan RRSIGs from zone", "zone", zd.ZoneName, "count", removed)
	}
	return removed, nil
}

// stripZoneRRSIGsLocked is StripZoneRRSIGs without the publish: it stages the
// stripped RRsets in the working set and returns the number of RRSIGs removed.
// took, when not nil, is told each RRset stripped: its owner, its type, its
// records and the RRSIGs removed from it. On a cancelled ctx what was stripped
// so far stays staged. Caller holds zd.mu.
func (zd *ZoneData) stripZoneRRSIGsLocked(ctx context.Context, remove func(*dns.RRSIG) bool, took func(name string, rrtype uint16, rrs, sigs []dns.RR)) (int, error) {
	zd.ensureWorkingSet()

	names := make([]string, 0, len(zd.workingSet))
	for name := range zd.workingSet {
		names = append(names, name)
	}
	sort.Strings(names)

	removed := 0
	for _, name := range names {
		if err := ctx.Err(); err != nil {
			return removed, err
		}
		owner := zd.workingSet[name]
		if owner == nil {
			continue
		}
		for _, rrt := range owner.RRtypes.Keys() {
			rrset := owner.RRtypes.GetOnlyRRSet(rrt)
			if len(rrset.RRSIGs) == 0 {
				continue
			}
			kept := rrset.RRSIGs[:0:0]
			var gone []dns.RR
			for _, sig := range rrset.RRSIGs {
				if rrsig, ok := sig.(*dns.RRSIG); ok && remove(rrsig) {
					gone = append(gone, sig)
					continue
				}
				kept = append(kept, sig)
			}
			if len(gone) > 0 {
				removed += len(gone)
				if took != nil {
					took(name, rrt, slices.Clone(rrset.RRs), gone)
				}
				// GetOnlyRRSet returns an RRset whose RRtype field is unset
				// (the store keys by type); set it to the actual type so
				// stageRRsetLocked keys the stripped RRset correctly rather
				// than under type 0.
				rrset.RRtype = rrt
				rrset.RRSIGs = kept
				zd.stageRRsetLocked(name, rrset)
			}
		}
	}
	return removed, nil
}

// XXX: MaybesignRRset should report on whether it actually signed anything
// At the end, is anything hass been signed, then we must end by bumping the
// SOA Serial and resigning the SOA.
func (zd *ZoneData) SignZone(ctx context.Context, kdb *KeyDB, force bool) (int, error) {
	if !zd.Options[OptOnlineSigning] && !zd.Options[OptInlineSigning] {
		return 0, fmt.Errorf("SignZone: zone %s should not be signed here (neither online-signing nor inline-signing)", zd.ZoneName)
	}
	if zd.HasError(DnssecError) {
		return 0, fmt.Errorf("SignZone: zone %s has DNSSEC error: %s", zd.ZoneName, zd.ErrorMsg)
	}

	// Before the setup, not only before the owner walk.
	//
	// EnsureActiveDnssecKeys can GENERATE keys and write them to the keystore,
	// and GenerateNsecChainWithDak traverses the whole zone under zd.mu. A
	// cancelled API request or a shutdown that arrived while this was queued
	// used to do both before reaching the first cancellation check, so the
	// caller had gone and the work happened anyway -- with a keypair persisted
	// as a side effect.
	if err := ctx.Err(); err != nil {
		return 0, fmt.Errorf("signing zone %s: %w", zd.ZoneName, err)
	}

	// Single-signer signing (mode 1). Multi-provider signing
	// (modes 2-4) is handled by mpzd.SignZone() in tdns-mp.

	// Ensure active DNSSEC keys exist (will generate if needed). SignZone takes
	// zd.mu below (line ~801), after this call, so zdLocked=false here.
	dak, err := zd.EnsureActiveDnssecKeys(kdb, false)
	if err != nil {
		if !isNoKeysForRemovedZone(err) {
			lgSigner.Error("failed to ensure active DNSSEC keys", "zone", zd.ZoneName, "err", err)
		}
		return 0, err
	}

	// 4D K-step TTL clamp: build ClampParams once per pass so every RRset
	// signed in this pass observes the same K. nil for non-clamping zones
	// (or zones with no scheduled rollover, mid-rollover, etc.).
	//
	// On error we refuse to sign rather than silently fall back to
	// unclamped signing — the whole point of the clamp is the rollover
	// safety window, and publishing TTLs outside it defeats the design.
	var clamp *ClampParams
	if zd.DnssecPolicy != nil {
		clamp, err = ClampParamsForZone(kdb, zd.ZoneName, zd.DnssecPolicy, time.Now())
		if err != nil {
			lgSigner.Error("SignZone: ClampParamsForZone failed; refusing to sign", "zone", zd.ZoneName, "err", err)
			return 0, fmt.Errorf("SignZone: ClampParamsForZone for zone %s: %w", zd.ZoneName, err)
		}
	}

	zd.mu.Lock()
	defer zd.mu.Unlock()
	zd.ensureWorkingSet()

	if !zd.Options[OptBlackLies] {
		if err = zd.GenerateNsecChainWithDak(ctx, dak); err != nil {
			return 0, err
		}
	}

	newrrsigs, maxObservedTTL, err := zd.signWorkingSetLocked(ctx, dak, clamp, force, true, nil)
	if err != nil {
		return 0, err
	}

	zd.publishOrQueueLocked(zd.generation.Load(), false) // the gate: a busy zone's pass goes out with the next publish

	if err := UpsertZoneSigningMaxTTL(kdb, zd.ZoneName, maxObservedTTL); err != nil {
		lgSigner.Warn("SignZone: persist max_observed_ttl", "zone", zd.ZoneName, "err", err)
	}
	if zd.DnssecPolicy != nil {
		UpdateSigValidityFloor(zd, zd.DnssecPolicy, Conf.KaspPropagationDelay(), maxObservedTTL, true, Conf.IsLargeAlgorithm, true)
	}

	return newrrsigs, nil
}

// signWorkingSetLocked signs the staged working set with the keys and the clamp
// the CALLER resolved, and stages the result. Returns the number of RRSIGs
// written and the largest TTL observed after clamping.
//
// Two hard requirements on the caller: it MUST hold zd.mu, and dak MUST be
// non-nil. Neither is decoration. This function deliberately does not lock, does
// not resolve keys and does not publish, because those are exactly the steps
// that re-enter zone locking -- EnsureActiveDnssecKeys reaches PublishDnskeyRRs,
// which takes zd.mu, and Go mutexes are not reentrant. A nil dak would send
// SignRRset into its own EnsureActiveDnssecKeys call and deadlock against the
// lock its caller is already holding; this tree has paid for that once already
// (the SignZone/UpdateSigValidityFloor deadlock in 6e090a9), and
// resignWorkingSetSOAIfSigned and restitchNsecLocked both pre-resolve for the
// same reason.
//
// Separating it from SignZone is what lets publishWorkingSetLocked sign a
// wholesale replacement before the swap, from inside the publish path where the
// lock is already held.
//
// signNsec says whether each owner's NSEC property is signed here. SignZone
// wants that. The publish path does not: restitchNsecLocked runs immediately
// after and regenerates and signs the chain itself, so doing it here would be a
// second full pass over the zone for a result that is about to be replaced.
// describeRRset names an RRset for a log line or an error, from whatever it
// actually has. It never indexes RRs: its callers are error paths, and an empty
// RRset is one of the things they report.
func describeRRset(rrset core.RRset) (owner, rrtype string) {
	if len(rrset.RRs) > 0 {
		h := rrset.RRs[0].Header()
		return h.Name, dns.TypeToString[h.Rrtype]
	}
	owner = rrset.Name
	if owner == "" {
		owner = "<unnamed>"
	}
	if rrtype = dns.TypeToString[rrset.RRtype]; rrtype == "" {
		rrtype = "<unknown type>"
	}
	return owner, rrtype
}

func (zd *ZoneData) signWorkingSetLocked(ctx context.Context, dak *DnssecKeys, clamp *ClampParams, force, signNsec bool, owners map[string]bool) (int, uint32, error) {
	if dak == nil {
		return 0, 0, fmt.Errorf("signWorkingSetLocked: zone %s: nil DnssecKeys; the caller must resolve them (see the note above)", zd.ZoneName)
	}

	newrrsigs := 0
	var maxObservedTTL uint32

	// The first signing failure, kept so the caller can refuse.
	//
	// This used to be logged and dropped. signWorkingSetLocked then returned
	// nil, signStagedScopeLocked returned nil, and publishWorkingSetLocked went
	// on to swap in a snapshot whose RRsets had NOT been signed -- publishing a
	// signing zone's content unsigned, which is the one outcome
	// refuseUnsignableWorkingSetLocked exists to prevent. That refusal only ever
	// fired when KEY RESOLUTION failed, never when signing itself did.
	//
	// The walk continues after a failure rather than stopping at the first one:
	// the log then names every RRset that could not be signed, which is what an
	// operator needs, and the publish is refused either way.
	var signErr error
	MaybeSignRRset := func(rrset core.RRset, zone string) (core.RRset, bool) {
		resigned, err := zd.SignRRset(&rrset, zone, dak, force, clamp)
		if err != nil {
			// Described WITHOUT reading RRs[0].
			//
			// This log line used to name the RRset by its first record, and one
			// of the errors it reports is "rrset has no RRs" -- so the
			// diagnostic panicked on precisely the case it exists to describe,
			// taking the process down from inside the signing walk. Exactly
			// #565, one layer further in: a dereference above the guard that
			// makes it safe.
			owner, rrtype := describeRRset(rrset)
			lgSigner.Error("failed to sign RRset", "name", owner, "rrtype", rrtype,
				"zone", zd.ZoneName, "err", err)
			if signErr == nil {
				signErr = fmt.Errorf("signing %s %s: %w", owner, rrtype, err)
			}
		}
		if resigned {
			newrrsigs++
		}
		return rrset, resigned
	}

	if err := zd.publishDnskeyRRsLocked(dak); err != nil {
		return 0, 0, err
	}

	names := zd.workingOwnerNamesLocked()
	// owners == nil signs every name; otherwise only the named set (an inbound
	// IXFR passes the owners its delta reached). The delegation survey below
	// still walks EVERY name: whether a name is glue depends on delegations
	// anywhere in the zone, not only on the ones we were asked to sign.
	inScope := func(name string) bool {
		return owners == nil || owners[core.CanonicalizeName(name)]
	}

	var delegations []string
	for _, name := range names {
		if core.EqualNames(name, zd.ZoneName) {
			continue
		}
		owner := zd.stagedOwner(name)
		if owner == nil {
			continue
		}
		if _, exist := owner.RRtypes.Get(dns.TypeNS); exist {
			delegations = append(delegations, name)
		}
	}

	occluded := occludedNames(names, delegations)

	lgSigner.Debug("zone delegations", "zone", zd.ZoneName, "delegations", delegations)

	managesZonemd := zd.zoneManagesZonemd()

	for _, name := range names {
		// Between owners, and an ERROR rather than a short walk.
		//
		// This loop holds zd.mu and, on a full pass, visits every owner in the
		// zone; on a large one that is unbounded work with no way to stop. But
		// stopping half way leaves the working set PARTIALLY signed, and the
		// one thing that must never happen is publishing that: the caller
		// refuses the swap on an error, so the zone goes on serving the
		// snapshot it already had. Returning success with a short walk would
		// swap in a snapshot whose remaining RRsets were never signed, which is
		// the same outcome refuseUnsignableWorkingSetLocked exists to prevent.
		if err := ctx.Err(); err != nil {
			return newrrsigs, maxObservedTTL,
				fmt.Errorf("signing zone %s: abandoned after %d RRsets: %w", zd.ZoneName, newrrsigs, err)
		}
		owner := zd.stagedOwner(name)
		if owner == nil {
			continue
		}
		// Occlusion is tested BEFORE the scope, and the order is load-bearing
		// where #546 and the scoped IXFR pass meet.
		//
		// A delegation that arrives in a delta occludes names the delta never
		// mentions -- add NS at sub.example. and deep.sub.example. becomes the
		// child's data without appearing in ixfrTouched. Scoping first would
		// skip exactly those names, and skipping is what the strip below exists
		// not to do: they would keep OUR signatures over data that is no longer
		// ours, on the wire, until the zone was next loaded from source. The
		// full-sign path strips them because it walks everything; the scoped
		// path has to reach them too.
		//
		// It costs nothing to hoist. stripRRSIGsLocked returns early when an
		// RRset has no signatures, so a name with nothing to strip is never
		// staged and never cloned, and the sharing the scoped pass exists to
		// preserve is untouched.
		//
		// A name below a delegation is the child zone's data, not ours: RFC
		// 4035 §2.2 excludes it from the authoritative data, so nothing at it
		// is signed -- not its NSEC either, which the chain generator drops
		// along with the name. The glue addresses the old per-type test singled
		// out are simply the occluded data it happened to look for; every other
		// type below a cut went on to be signed (#546).
		//
		// Strip rather than merely skip. A pass that only stopped signing would
		// leave whatever an older build wrote there on the wire until the zone
		// was next loaded from source -- and AXFR is exactly where #546 was
		// visible in the first place.
		if occluded[name] {
			zd.stripOccludedRRSIGsLocked(name, owner)
			continue
		}
		if !inScope(name) {
			continue
		}

		_, hasNS := owner.RRtypes.Get(dns.TypeNS)
		isDelegation := hasNS && !core.EqualNames(name, zd.ZoneName)

		for _, rrt := range owner.RRtypes.Keys() {
			rrset := owner.RRtypes.GetOnlyRRSet(rrt)
			if rrt == dns.TypeRRSIG {
				continue // should not happen
			}
			// The apex ZONEMD is signed by the publish that computes its
			// digest, which runs after this pass -- and after the NSEC
			// restitch, whose output the digest covers. A signature made here
			// would be over a value that is about to be replaced and never
			// reaches the wire. See zonemd_publish.go.
			if managesZonemd && rrt == dns.TypeZONEMD && core.EqualNames(name, zd.ZoneName) {
				continue
			}
			// At a delegation point the DS is the only thing that is ours.
			// This is signableLocked's third clause, inlined: the owner-level
			// occluded skip above has already settled the other two for this
			// name, and asking the predicate per RRtype would walk the labels
			// to the apex again for every type in the zone. The rule is stated
			// once, there.
			//
			// Strip rather than skip, so a zone an older build signed heals on
			// its next pass instead of carrying those signatures until it is
			// loaded from source again.
			if isDelegation && rrt != dns.TypeDS {
				if rrt == dns.TypeKEY {
					zd.deleteChildKeyAtCutLocked(name)
					continue
				}
				zd.stripRRSIGsLocked(name, rrt, rrset)
				continue
			}
			// rrset is this walk's own struct, but its RRs and RRSIGs are
			// borrowed from the published snapshot: ensureWorkingSet is
			// shallow and cloneOwner copies each RRset only as a struct.
			// Signing them without writing into the served version is
			// SignRRset's storage contract (#797) -- a forced pass used to
			// overwrite the snapshot's signatures in place, and every IXFR
			// link computed after it was wrong.
			rrset, _ = MaybeSignRRset(rrset, zd.ZoneName)
			zd.stageRRsetLocked(name, rrset)

			// Record TTL after clamping. applyClampToRRset (called from
			// SignRRset) brings the returned RRs to min(UnclampedTTL,
			// K*margin, MaxServedTTL); capturing here makes max_observed_ttl reflect
			// what's actually served, so effective_margin converges on the
			// first sign pass after a policy change instead of the second.
			if len(rrset.RRs) > 0 {
				if t := rrset.RRs[0].Header().Ttl; t > maxObservedTTL {
					maxObservedTTL = t
				}
			}
		}

		// The NSEC property, for the same reason as in ResignZone: it is not
		// an RRtypes entry, so nothing above signs it.
		if signNsec {
			if cur := zd.stagedOwner(name); cur != nil && len(cur.NSEC.RRs) > 0 {
				nsec := cloneRRset(cur.NSEC)
				nsec.RRSIGs = nil
				nsec, _ = MaybeSignRRset(nsec, zd.ZoneName)
				zd.stageNsecLocked(name, nsec)
			}
		}
	}

	// A failure anywhere in the walk refuses the whole pass. The caller on the
	// publish path turns this into refuseUnsignableWorkingSetLocked: the
	// previous snapshot goes on being served and the change stays staged,
	// which is the right answer to "some of this zone would go out unsigned".
	if signErr != nil {
		return newrrsigs, maxObservedTTL, signErr
	}
	return newrrsigs, maxObservedTTL, nil
}

// chainNamesLocked reduces the owner names to those the NSEC chain covers:
// the zone's own authoritative names, plus its delegation points, and nothing
// underneath them.
//
// A delegation point itself DOES get an NSEC (bitmap NS, and DS where the
// delegation is signed); the glue and any other name below it does not, being
// the child zone's data rather than this zone's.
func (zd *ZoneData) chainNamesLocked(names []string) []string {
	var delegations []string
	for _, name := range names {
		if core.EqualNames(name, zd.ZoneName) {
			continue
		}
		od := zd.stagedOwner(name)
		if od == nil {
			continue
		}
		if _, isDelegation := od.RRtypes.Get(dns.TypeNS); isDelegation {
			delegations = append(delegations, name)
		}
	}
	// No early return when there are no delegations: the occlusion test is only
	// one of the two filters here, and skipping both would leave data-less
	// names in the chain of every zone that has no delegation at all -- which
	// is most of them.

	occluded := occludedNames(names, delegations)

	out := make([]string, 0, len(names))
	for _, name := range names {
		// A name that owns no RRsets is not in the zone, whatever the working
		// set still has an entry for. Giving it an NSEC is what turns a deleted
		// name into a ghost that proves its own existence for ever.
		if !ownerHasData(zd.stagedOwner(name)) {
			continue
		}
		if occluded[name] {
			continue
		}
		out = append(out, name)
	}
	return out
}

// occludedNames returns the subset of names that lie strictly below one of the
// delegation points: the child zones' data, which RFC 4035 §2.2 leaves out of
// this zone's authoritative data. A delegation point itself is NOT occluded --
// its DS and its NSEC are ours, and only its NS RRset and its glue are not.
//
// The signer and chainNamesLocked share this so the RRSIGs and the NSEC chain
// cannot disagree about where the zone ends. They did (#546): the chain was
// right, and the signer recognised occlusion only for the glue address types,
// so every other type below a cut was signed.
//
// A nil map is a usable result -- reading a nil map yields false -- so a zone
// with no delegation costs nothing.
func occludedNames(names, delegations []string) map[string]bool {
	if len(delegations) == 0 {
		return nil
	}
	occluded := make(map[string]bool)
	for _, name := range names {
		for _, del := range delegations {
			// Label-aware: a plain suffix test also matches
			// "notexample.com." against "example.com.".
			if !core.EqualNames(name, del) && dns.IsSubDomain(del, name) {
				occluded[name] = true
				break
			}
		}
	}
	return occluded
}

// parentName returns name's parent, or "" when there is none. No allocation:
// the parent is a suffix of the name.
func parentName(name string) string {
	i, end := dns.NextLabel(name, 0)
	if end {
		return ""
	}
	return name[i:]
}

// nameOccludedLocked reports whether name lies strictly below a delegation:
// walk from its parent up to the apex, stopping at the first owner with an NS
// RRset.
//
// The bulk signing passes ask occludedNames() instead. One survey of the zone
// beats a walk per owner when every owner is being visited anyway; this is for
// the paths that touch a handful of names, where the survey is the expensive
// half. Both answer the same question.
func (zd *ZoneData) nameOccludedLocked(name string) bool {
	for p := parentName(name); p != "" && !core.EqualNames(p, zd.ZoneName); p = parentName(p) {
		if zd.ownerIsDelegationLocked(p) {
			return true
		}
	}
	return false
}

// ownerIsDelegationLocked reports whether name is a delegation point of this
// zone: a non-apex owner carrying an NS RRset.
func (zd *ZoneData) ownerIsDelegationLocked(name string) bool {
	if core.EqualNames(name, zd.ZoneName) {
		return false
	}
	od := zd.stagedOwner(name)
	if od == nil {
		return false
	}
	_, isDelegation := od.RRtypes.Get(dns.TypeNS)
	return isDelegation
}

// signableLocked reports whether (name, rrtype) is this zone's own
// authoritative data -- whether it gets an RRSIG at all (RFC 4035 §2.2).
//
// Three rules, and the bulk signing passes apply the same three:
//
//	the apex                  -> ours, every type
//	below a delegation        -> the child's, every type
//	AT a delegation point     -> the DS, and nothing else
//
// The third is why the test is on the type and not on the name alone. A cut
// is where one zone ends and another begins, so the name at it is the child's
// apex: its NS RRset is the child's own, and an address there is glue. Both
// are signed in the child, by the child's keys, and a parent's signature over
// them is one no resolver asks for. The DS is the exception that the whole
// chain of trust runs through -- it exists only in the parent, and only the
// parent can sign it. The delegation point's NSEC is ours too; it is not an
// RRtypes entry and the chain path signs it.
//
// The apex ZONEMD is a separate matter, and not one for this predicate: the
// publish that computes its digest signs it afterwards. See zonemd_publish.go.
func (zd *ZoneData) signableLocked(name string, rrtype uint16) bool {
	if core.EqualNames(name, zd.ZoneName) {
		return true
	}
	if zd.nameOccludedLocked(name) {
		return false
	}
	// A non-apex NS is never ours, and this must not be routed through
	// ownerIsDelegationLocked: an update ADDING that NS asks before it is
	// staged, so the owner is not a delegation point yet and the answer would
	// come back "sign it" for the very record that makes the cut.
	if rrtype == dns.TypeNS {
		return false
	}
	if zd.ownerIsDelegationLocked(name) {
		return rrtype == dns.TypeDS
	}
	return true
}

// stripOccludedRRSIGsLocked removes every RRSIG at one owner and stages the
// result, returning how many went. Called on a name below a delegation, where
// no RRSIG belongs at all, so it does not ask which key wrote them -- unlike
// StripZoneRRSIGs, whose whole job is to remove one key's and keep the rest.
//
// Cheap on the steady state: once an owner is clean there is nothing to stage,
// and a zone with no occluded data never reaches here.
func (zd *ZoneData) stripOccludedRRSIGsLocked(name string, owner *OwnerData) int {
	removed := 0
	for _, rrt := range owner.RRtypes.Keys() {
		removed += zd.stripRRSIGsLocked(name, rrt, owner.RRtypes.GetOnlyRRSet(rrt))
	}
	if removed > 0 {
		lgSigner.Info("stripped RRSIGs from a name below a delegation",
			"zone", zd.ZoneName, "name", name, "count", removed)
	}
	return removed
}

// deleteChildKeyAtCutLocked removes a KEY RRset from a delegation point.
//
// Every other kind of data that is not ours is KEPT and left unsigned -- an
// occluded name is still carried in a transfer (#549), and glue at a cut keeps
// its records and loses only its signature. Key material is the one exception,
// and deliberately so: a child's SIG(0) KEY belongs in the truststore, its home
// in the parent is a database table and never the zone, and "published but
// unsigned" is not an acceptable resting state for it. So it goes, wherever it
// came from -- an older build, a leaked write, or an update that added the KEY
// before the NS that turned the name into a cut.
//
// Only AT the cut, which is the child's apex and where a child's SIG(0) key
// would land. A KEY deeper inside the child's namespace is ordinary occluded
// data and is left alone, unsigned, like everything else down there.
func (zd *ZoneData) deleteChildKeyAtCutLocked(name string) {
	if od := zd.stagedOwner(name); od == nil {
		return
	} else if _, has := od.RRtypes.Get(dns.TypeKEY); !has {
		return
	}
	lgSigner.Warn("removing a KEY published at a delegation point; a child's key material belongs in the truststore, not in this zone",
		"zone", zd.ZoneName, "name", name)
	zd.stageDeleteLocked(name, dns.TypeKEY)
}

// stripRRSIGsLocked drops the RRSIGs from one RRset and stages it, returning
// how many went. Staging nothing when there were none is what keeps the signing
// passes from touching every delegation on every run.
func (zd *ZoneData) stripRRSIGsLocked(name string, rrt uint16, rrset core.RRset) int {
	if len(rrset.RRSIGs) == 0 {
		return 0
	}
	removed := len(rrset.RRSIGs)
	// GetOnlyRRSet returns an RRset whose RRtype field is unset (the store keys
	// by type); set it so the RRset is staged under its own type rather than
	// under type 0. Same trap as StripZoneRRSIGs.
	rrset.RRtype = rrt
	rrset.RRSIGs = nil
	zd.stageRRsetLocked(name, rrset)
	return removed
}

// nsecTTLLocked returns the TTL an NSEC record should carry: the zone's
// negative TTL, the smaller of the SOA minimum and the SOA's own TTL (RFC 9077,
// updating RFC 4034 §4), which is the right lifetime for a record that proves
// absence. Falls back to the apex SOA's own header TTL if the zone has no
// readable SOA, which should not happen on a path that is about to sign.
func (zd *ZoneData) nsecTTLLocked() uint32 {
	od := zd.stagedOwner(zd.ZoneName)
	if od == nil {
		return 3600
	}
	soa := od.RRtypes.GetOnlyRRSet(dns.TypeSOA)
	if len(soa.RRs) == 0 {
		return 3600
	}
	if s, ok := soa.RRs[0].(*dns.SOA); ok {
		return negativeTTL(s)
	}
	return soa.RRs[0].Header().Ttl
}

// nsecRRForLocked builds the NSEC record for one name, pointing at next.
//
// Shared by the full generator and the incremental restitch so the two cannot
// disagree about what an NSEC looks like -- a chain half-built by one and half
// by the other is exactly the kind of drift that does not show up in a query.
//
// Returns nil when the name owns nothing (it is not in the chain).
func (zd *ZoneData) nsecRRForLocked(name, next string, ttl uint32, dak *DnssecKeys) (dns.RR, error) {
	owner := zd.stagedOwner(name)
	if owner == nil {
		return nil, nil
	}

	tmap := []int{int(dns.TypeNSEC)}
	for _, rrt := range owner.RRtypes.Keys() {
		if rrt == dns.TypeRRSIG {
			// Unreachable: SortFunc routes RRSIGs into the .RRSIGs field of the
			// RRset they cover, never into an RRtypes key. Kept as a guard in
			// case that ever changes.
			continue
		}
		if rrt == dns.TypeNSEC {
			continue
		}
		if rrt == 0 {
			lgSigner.Warn("NSEC chain: unexpected zero rrtype", "name", name, "rrtype", rrt)
			continue
		}
		// Deleting the last RR of an RRset can leave the type entry behind
		// holding nothing. The bitmap must describe the records that exist,
		// not the entries that remain -- the same distinction ownerHasData
		// draws for the name as a whole.
		if len(owner.RRtypes.GetOnlyRRSet(rrt).RRs) == 0 {
			continue
		}
		tmap = append(tmap, int(rrt))
	}
	// Every authoritative name in a signed zone carries at least the RRSIG over
	// its own NSEC, so the zone-level condition is the whole answer.
	if dak != nil && (zd.Options[OptOnlineSigning] || zd.Options[OptInlineSigning]) && len(dak.KSKs) > 0 {
		tmap = append(tmap, int(dns.TypeRRSIG))
	}

	sort.Ints(tmap) // the NSEC type bitmap must be in order
	rrts := make([]string, len(tmap))
	for i, t := range tmap {
		rrts[i] = dns.TypeToString[uint16(t)]
	}

	items := append([]string{name, strconv.FormatUint(uint64(ttl), 10), "IN", "NSEC", next}, rrts...)
	return dns.NewRR(strings.Join(items, " "))
}

// GenerateNsecChainWithDak builds or refreshes the NSEC chain using the given active DNSSEC keys.
func (zd *ZoneData) GenerateNsecChainWithDak(ctx context.Context, dak *DnssecKeys) error {
	if !zd.Options[OptAllowUpdates] && !zd.Options[OptOnlineSigning] && !zd.Options[OptInlineSigning] {
		return fmt.Errorf("GenerateNsecChainWithDak: zone %s is not allowed to be updated or signed", zd.ZoneName)
	}

	// The chain covers authoritative names only. Anything below a delegation
	// is the child's data, not this zone's, and must not appear: verified
	// against BIND, which emits an NSEC at the delegation point and none for
	// the glue beneath it.
	//
	// It also covers OWNERS only, so an empty non-terminal gets no NSEC and the
	// one covering the gap denies a name that exists. Denial is answered by
	// compact denial rather than from the chain (see entNamesFrom and
	// sendENTNodata), so this is about the data a zone publishes; closing it
	// means giving an ENT a real owner carrying NSEC and RRSIG, which changes
	// what the deltas and pendingChanges see. Not done here.
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("generating the NSEC chain for %s: %w", zd.ZoneName, err)
	}

	all := zd.workingOwnerNamesLocked()
	names := zd.chainNamesLocked(all)

	// Names that used to be in the chain and are not any more must lose the
	// NSEC they were given, or they keep asserting their own existence.
	inChain := make(map[string]bool, len(names))
	for _, n := range names {
		inChain[n] = true
	}
	for _, n := range all {
		if !inChain[n] {
			zd.stageNsecDeleteLocked(n)
		}
	}

	// RFC 4034 §4: the NSEC RR SHOULD carry the SOA minimum. Built into the
	// record explicitly -- assembling it without a TTL leaves dns.NewRR's
	// default, which is unrelated to the zone's negative-caching TTL.
	ttl := zd.nsecTTLLocked()

	for idx, name := range names {
		next := names[(idx+1)%len(names)]
		nsecrr, err := zd.nsecRRForLocked(name, next, ttl, dak)
		if err != nil {
			return err
		}
		if nsecrr == nil {
			continue
		}
		zd.stageNsecLocked(name, core.RRset{RRs: []dns.RR{nsecrr}})
	}

	return nil
}

func (zd *ZoneData) ShowNsecChain() ([]string, error) {
	var nsecrrs []string
	names, err := zd.GetOwnerNames()
	if err != nil {
		return nsecrrs, err
	}
	sort.Strings(names)

	for _, name := range names {
		owner, err := zd.GetOwner(name)
		if err != nil {
			return nsecrrs, err
		}
		if owner == nil {
			continue
		}
		if !core.EqualNames(name, zd.ZoneName) {
			if rrs := owner.NSEC.RRs; len(rrs) == 1 {
				nsecrrs = append(nsecrrs, rrs[0].String())
			}
		}
	}

	return nsecrrs, nil
}
