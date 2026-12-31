/*
 * Copyright (c) 2024 Johan Stenstam, johani@johani.org
 */
package cache

import (
	"log"
	"sync"
	"sync/atomic"
	"time"

	core "github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
)

// type TAStore map[string]map[uint16]TrustAnchor
type DnskeyCacheT struct {
	Map *core.ConcurrentMap[string, CachedDnskeyRRset]
}

type CachedDnskeyRRset struct {
	Name  string
	Keyid uint16
	State ValidationState
	// Trusted     bool
	TrustAnchor bool
	Dnskey      dns.DNSKEY  // just this key
	RRset       *core.RRset // complete RRset
	Expiration  time.Time
}

type CachedRRset struct {
	Name         string
	RRtype       uint16
	Rcode        uint8
	RRset        *core.RRset
	NegAuthority []*core.RRset
	// CompactDenial marks a negative entry that arrived as an RFC 9824
	// compact denial of existence: an NSEC owned by the qname itself, with
	// NXNAME in its bitmap, proving that the name does not exist. The entry
	// is cached as NXDOMAIN, which is what the proof means. But read by a
	// validator that does not know NXNAME, that same NSEC says the name
	// EXISTS, so the rcode a client is shown depends on the client: see
	// negativeRcode in the resolver.
	CompactDenial bool
	Ttl           uint32
	Context       CacheContext
	// OBE Validated    bool
	// OBE Bogus        bool
	State      ValidationState
	Expiration time.Time
	EDECode    uint16
	EDEText    string
	// SignerKeysBogus is set on an entry held Bogus because the keys of the
	// zone that signed it do not validate beneath its DS or trust anchor, not
	// because of its own signatures (AnswerVerdict.SignerKeysBogus). A
	// validation that reuses the verdict (reusableVerdict) needs it as much
	// as the EDE: a denial whose records fail through their signer's keys is
	// taken, and one whose own records fail is not (DenialVerdict).
	SignerKeysBogus bool
	Transport       core.Transport // Transport used to receive this data (for privacy tracking)
	// SynthesizedFrom is set on a CNAME synthesized from a DNAME (RFC 6672):
	// the owner of that DNAME. The CNAME itself is unsigned. The DNAME's own
	// entry carries the signature and the verdict, and is served beside it.
	SynthesizedFrom string
	// WildcardProof is set on an answer whose RRSIGs include one made over a
	// wildcard (RFC 4035 section 5.3.2): the NSEC or NSEC3 RRsets, with their
	// RRSIGs, that the zone sent in the authority section to prove that the
	// name does not exist (wildcard_answer.go). Served beside the answer to DO
	// clients, and read when the answer is validated again. The entry lives
	// no longer than the proof's lowest TTL (Set).
	WildcardProof []*core.RRset
	// slot is the entry's place in the eviction queue (rrset_evict.go), set
	// when it is stored.
	slot slotRef
}

type RRsetCacheT struct {
	// RRsets is keyed by "<name>::<qtype>", so it stays a plain map; the name
	// half is folded where the key is built (Get/Set/Has/Remove below).
	// The rest are keyed by a bare DNS name and so are NameMaps, which fold for
	// themselves -- a resolver takes these names off the wire, where 0x20
	// randomisation means the same name arrives spelled differently every time.
	//
	// An entry is stored and removed through the methods, which keep queue in
	// step.
	RRsets *core.ConcurrentMap[string, CachedRRset]
	queue  evictQueue // what is evicted, and when (rrset_evict.go)
	// ServerMap is map[zone]map[nsname]*AuthServer.
	//
	// INVARIANT: the inner map stored under a zone is IMMUTABLE once
	// published. Changing a zone's servers means building a new map (or
	// copying the stored one) and Set-ing it — never writing into the map a
	// Get handed back. AddStub, AddServers, matchServerMap and seeding the
	// root from the hints are the writers; all do so holding serverMapMu:
	// AddServers copies, adds and stores, and two writers for one zone
	// interleaving those steps would each store a map without the other's
	// servers (#682). They store, and the expiry, eviction, flushes and
	// RemoveStub remove, through storeServerMapLocked and
	// removeServerMapLocked, which count the servers a zone's map lets go
	// toward the auth-server slots' next sweep; each then runs that sweep
	// once it has let go of serverMapMu (authserver_slots.go).
	//
	// The invariant exists because IterativeDNSQuery writes into the server
	// map it is given (adding servers resolved from glue, pruning expired
	// ones). So a map that reaches a query MUST be a copy: use
	// ServerMapCopy, or FindClosestKnownZone, both of which copy for this
	// reason. A bare ServerMap.Get is for read-only inspection that stays
	// local (a status dump, a membership test) and must not escape into a
	// query — that asymmetry between the accessors, undocumented, is #345.
	ServerMap *core.NameMap[map[string]*AuthServer]
	// stubZones names the zones whose server map AddStub stored. That map is
	// configuration, where every other zone's is learned from referrals: a
	// flush, the expiry of the zone's NS RRset and, for ".", seeding from the
	// root hints leave it in place (keepsServerMap). Dropping it lost the stub
	// for good, while the stub still kept its names from any forward above it
	// (#832). AddStub records a
	// zone here in the same step as it stores the map, and RemoveStub forgets
	// both, holding serverMapMu. The flushes check and delete under it too, so
	// none of them can delete a stub stored after its check.
	stubZones *core.NameMap[struct{}]
	// anchors holds the configured trust anchors by canonical zone name, DS
	// and DNSKEY (AddTrustAnchorDS, AddTrustAnchorKey). Every question about
	// anchors is answered from here: a DS anchor puts no key in the DnskeyCache
	// until its zone's DNSKEY RRset has matched it, and the DS RRset seeded in
	// the cache from it expires and is flushed like any other.
	anchorMu sync.RWMutex
	anchors  map[string]trustAnchor
	// families is which address families the resolver uses (SetAddressFamilies).
	// Every AuthServer the cache creates shares it.
	families *familyPolicy
	// AuthServerMap is nsname -> *AuthServer: one instance per nameserver
	// name, shared by every zone it serves (GetOrCreateAuthServer). The
	// instances no zone's ServerMap lists are held to the auth-server slots
	// (authserver_slots.go): once there are more of them than that, the
	// least recently used are evicted.
	AuthServerMap *core.NameMap[*AuthServer]
	ZoneMap       *core.NameMap[*Zone]              // map[zone]*Zone
	ServerTLSA    *core.NameMap[*ServerTLSARecords] // nsname -> validated TLSA cache, decoupled from AuthServer instances
	DnskeyCache   *DnskeyCacheT
	DNSClient     map[core.Transport]core.DNSClienter
	// Resolver is the resolver the cache is attached to: the validator asks
	// it for the records it lacks, and what it needs to know of its zones.
	// Nil in a cache that no resolver is attached to.
	Resolver Resolver
	//Options                map[ImrOption]string
	// Primed is set and read through SetPrimed and IsPrimed, under primedMu:
	// a resolver re-primes while its status is read.
	Primed bool
	Logger *log.Logger
	// DebugLogger takes the per-RRset lines, which a resolver logs at level
	// Debug (imr.New). Nil is Logger.
	DebugLogger          *log.Logger
	LineWidth            int
	Verbose              bool
	Debug                bool
	nsRevalidateMu       sync.Mutex
	nsRevalidateInFlight map[string]struct{}
	serverMapMu          sync.Mutex // serializes the ServerMap writers; see ServerMap and stubZones
	statsMu              sync.Mutex // serializes AuthServerStats, so two resets cannot interleave, and folding an evicted instance in with them
	statsSince           time.Time  // start of the auth-server counting period: creation or the last reset
	primedMu             sync.Mutex // guards Primed: a resolver re-primes while its status is read

	// The auth-server slots (authserver_slots.go). authServerSlots is the
	// configured number, 0 for DefaultAuthServerSlots. authServerHold is
	// how long after it was last handed out an instance is kept whatever
	// the slots say, in nanoseconds (SetAuthServerHold). authServerUse is
	// the clock an instance's last use is read on. authServerSweepAt is
	// what the map's size and authServerReleased together must exceed
	// before the next sweep, 0 before the first (sweepDue).
	// authServerReleased counts the servers that zones' maps let go since
	// the last sweep (releaseListingsLocked). Both are written under
	// serverMapMu. authServerSweeps counts the sweeps that read the zones'
	// maps. evicted holds what the evicted instances counted and
	// evictedServers how many there were, both since statsSince; guarded by
	// statsMu (evicted's counters by its own lock as well).
	authServerSlots    atomic.Int64
	authServerHold     atomic.Int64
	authServerUse      atomic.Uint64
	authServerSweepAt  atomic.Int64
	authServerReleased atomic.Int64
	authServerSweeps   atomic.Uint64
	evicted            *AuthServer
	evictedServers     uint64
}

// ServerTLSARecords is the validated TLSA cache for one nameserver, keyed by
// owner (_port._proto.name.). It lives at cache level (RRsetCacheT.ServerTLSA,
// keyed by the server's base name) rather than on the AuthServer instance, so a
// stub's private AuthServer and a discovery-shared instance for the same name
// share the TLSA cache WITHOUT sharing — and clobbering — address/transport
// state. Guarded by its own mutex.
type ServerTLSARecords struct {
	mu   sync.RWMutex
	recs map[string]*CachedRRset // keyed by owner
}

type Zone struct {
	ZoneName string
	State    ValidationState
	// Zone-specific address backoffs keyed by (address, transport).
	// Tracks per-zone, per-(address,transport) failures (e.g., REFUSED for
	// this zone from this address over a specific transport).
	AddressBackoffs map[AddrXport]*AddressBackoff
	mu              sync.Mutex // Protects State, stateSince, bogusUntil, dsExpires, secureGen and AddressBackoffs

	// stateSince is when State was last set, or, for a state written by a
	// struct literal, when it was first read. Indeterminate and Insecure use
	// it (see ZoneStateRecheck), and Bogus (see BogusTTL).
	stateSince time.Time
	// bogusUntil is when a Bogus state set by holdBogus lapses, at most
	// BogusTTL after it was set; zero for a state set otherwise.
	bogusUntil time.Time
	// dsExpires is the expiry, in data time, of the DS entry a Bogus state
	// set by holdBogus mirrors: the state lapses when that entry does. Zero
	// for a hold of BogusTTL, and for a state set otherwise.
	dsExpires time.Time
	// secureGen advances on each SetState(Secure), so a Bogus hold from a
	// DNSKEY fetch can tell a later activation from the Secure state that
	// was already there when the fetch began.
	secureGen uint64
}

// GetState returns the current validation state of the zone. An Indeterminate
// state older than ZoneStateRecheck reads as ValidationStateNone ("not known"),
// which sends every reader back to following the chain. An Insecure state reads
// as Insecure however old it is; recheckInsecureZone is what revisits it. A
// state written by a struct literal starts its clock when first read.
//
// A Bogus state older than BogusTTL reads as ValidationStateNone too. The
// validator gives a zone the state of a DS that is not Secure
// (validateDNSKEYs), and a Bogus DS is cached for BogusTTL; the zone's state
// outlived it, as nothing else ended it. A signed answer from the zone looks
// up the DS again once that entry has expired, and validates if the DS has
// been fixed; unsigned data does not, and was Bogus for as long as the
// process ran: after the DS had been removed, making the zone an insecure
// delegation, its data was SERVFAIL. Once the state lapses, data from the
// zone is judged from the zone above (unsignedRRsetState), with a question
// about the DS where nothing cached answers it.
//
// A Bogus state set by holdBogus reads as ValidationStateNone once its hold
// has run out, which may be before BogusTTL.
//
// The clocks are elapsed time, not data time (clock.go): they pace how often
// the resolver looks at a zone again. A hold that mirrors a DS entry also
// lapses once that entry has expired in data time, the clock its expiry is
// read in: a test clock moved past it ends the hold, as it ends the entry.
// The hold ran on, Bogus, for the elapsed time it had left, up to BogusTTL,
// and unsigned data from the zone was SERVFAIL with no question to the zone
// above about the DS.
// Thread-safe: acquires mu lock.
func (z *Zone) GetState() ValidationState {
	if z == nil {
		return ValidationStateNone
	}
	z.mu.Lock()
	defer z.mu.Unlock()
	switch z.State {
	case ValidationStateIndeterminate, ValidationStateInsecure, ValidationStateBogus:
		if z.stateSince.IsZero() {
			z.stateSince = time.Now()
			break
		}
		now := time.Now()
		switch age := now.Sub(z.stateSince); {
		case z.State == ValidationStateIndeterminate && age > ZoneStateRecheck():
			return ValidationStateNone
		case z.State == ValidationStateBogus && age > bogusLifetime():
			return ValidationStateNone
		case z.State == ValidationStateBogus && !z.bogusUntil.IsZero() && now.After(z.bogusUntil):
			return ValidationStateNone
		case z.State == ValidationStateBogus && z.dsLapsed():
			return ValidationStateNone
		}
	}
	return z.State
}

// dsLapsed reports whether the DS entry a Bogus hold mirrors has expired, in
// data time (dsExpires). A hold that mirrors none has not. The caller holds
// mu.
func (z *Zone) dsLapsed() bool {
	return !z.dsExpires.IsZero() && !Now().Before(z.dsExpires)
}

// SetState sets the validation state of the zone.
// Thread-safe: acquires mu lock.
func (z *Zone) SetState(state ValidationState) {
	if z == nil {
		return
	}
	z.mu.Lock()
	defer z.mu.Unlock()
	z.State = state
	z.stateSince = time.Now()
	z.bogusUntil = time.Time{}
	z.dsExpires = time.Time{}
	if state == ValidationStateSecure {
		z.secureGen++
	}
}

func (z *Zone) secureGeneration() uint64 {
	if z == nil {
		return 0
	}
	z.mu.Lock()
	defer z.mu.Unlock()
	return z.secureGen
}

// holdBogus sets the zone's state to Bogus, held for BogusTTL (GetState), or
// until dsExpires when that is sooner: the expiry, in data time, of the DS
// entry the zone takes the state from (dsBogusDeadline). The zero dsExpires
// holds the zone for BogusTTL. Its clock starts now. A deadline that has
// passed holds nothing, and the zone keeps the state it had. A Bogus hold
// still running that ends later is kept as it is: a DS entry read from the
// cache holds the zone only as long as the entry has left, and that cut
// short the full hold a DS fetched a moment before had started. Its end is
// the sooner of its elapsed-time end and what its DS entry has left in data
// time, read now, as the new hold's is: a hold whose entry expires first
// gives way, and one whose entry has expired, which is not running
// (GetState), has no time left. Judged on elapsed time alone, such a hold
// was kept, for a test clock moved part way or past the entry's expiry,
// and the hold for the newer entry was not made: the zone read as none
// while that entry was live.
//
// The time the entry has left is read here, under mu, with the clock the
// hold starts from: read by the caller and handed over, any delay before
// mu was taken was added to the hold, past the entry's expiry. It is data
// time, and the hold runs on elapsed time (clock.go); dsExpires is kept
// with it, and GetState lets the hold lapse at whichever comes first, so a
// test clock moved past the entry's expiry ends it too. Data time is read
// once, for both entries: read again for the running hold's, a clock
// moved between the reads judged that hold at a later time than the new
// one, and a hold still live gave way to one whose entry had expired.
// Thread-safe: acquires mu lock.
func (z *Zone) holdBogus(dsExpires time.Time) {
	z.holdBogusUnlessGen(dsExpires, nil)
}

func (z *Zone) holdBogusUnlessGen(dsExpires time.Time, gen *uint64) {
	if z == nil {
		return
	}
	z.mu.Lock()
	defer z.mu.Unlock()
	if gen != nil && z.secureGen != *gen {
		return
	}
	now, dataNow := time.Now(), Now()
	hold := bogusLifetime()
	if !dsExpires.IsZero() {
		left := dsExpires.Sub(dataNow)
		if left <= 0 {
			return
		}
		hold = min(hold, left)
	}
	until := now.Add(hold)
	if testHookHoldBogusRead != nil {
		testHookHoldBogusRead()
	}
	if z.State == ValidationStateBogus && !z.stateSince.IsZero() {
		end := z.stateSince.Add(bogusLifetime())
		if !z.bogusUntil.IsZero() && z.bogusUntil.Before(end) {
			end = z.bogusUntil
		}
		if !z.dsExpires.IsZero() {
			if e := now.Add(z.dsExpires.Sub(dataNow)); e.Before(end) {
				end = e
			}
		}
		if end.After(until) {
			return
		}
	}
	z.State = ValidationStateBogus
	z.stateSince = now
	z.bogusUntil = until
	z.dsExpires = dsExpires
}

// testHookHoldBogusRead, when set, runs in holdBogus once the new hold's
// end is set and before a running hold's is: where a test moves the data
// clock.
var testHookHoldBogusRead func()

type CacheContext uint8

const (
	ContextAnswer CacheContext = iota + 1
	ContextHint
	ContextPriming
	ContextReferral
	ContextNXDOMAIN
	ContextNoErrNoAns
	ContextGlue    // from additional section
	ContextFailure // some sort of general failure that we cannot sort out
)

var CacheContextToString = map[CacheContext]string{
	ContextAnswer:     "answer",
	ContextHint:       "hint",
	ContextPriming:    "priming",
	ContextReferral:   "referral",
	ContextNXDOMAIN:   "NXDOMAIN (negative response type 3)",
	ContextNoErrNoAns: "NOERROR, NODATA (negative response type 0)",
	ContextGlue:       "glue",
	ContextFailure:    "failure",
}

type ValidationState uint8

const (
	ValidationStateNone ValidationState = iota + 1
	ValidationStateInsecure
	ValidationStateSecure
	ValidationStateBogus
	ValidationStateIndeterminate
)

// Reusable reports whether a cached verdict can be served as it stands:
// Secure, Insecure or Bogus. Indeterminate and no verdict (None, or the zero
// value of an entry written without one) cannot: they mean the chain was not
// available when the entry was made, a DNSKEY fetch that timed out or an
// anchor not loaded yet, and only validating again finds out whether it is
// now.
func (s ValidationState) Reusable() bool {
	switch s {
	case ValidationStateSecure, ValidationStateInsecure, ValidationStateBogus:
		return true
	}
	return false
}

var ValidationStateToString = map[ValidationState]string{
	ValidationStateNone:          "none",
	ValidationStateInsecure:      "insecure",
	ValidationStateSecure:        "secure",
	ValidationStateBogus:         "bogus",
	ValidationStateIndeterminate: "indeterminate",
}
