package tdns

import (
	"fmt"
	"strings"
	"sync"
	"time"

	core "github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
)

// DefaultPublishCadence is what publishCadenceForZone returns for a zone with
// no publish-cadence of its own. A variable, not a constant, so that a test
// package that reads a zone back right after a change can set it to zero (no
// zone is ever busy then, and the gate publishes in the caller), as this
// package's TestMain does and tdns-mp's may.
var DefaultPublishCadence = 5 * time.Second

// zoneSnapshot is the immutable reader-facing view of a zone at one serial
// boundary. Published snapshots are never mutated in place. The type is
// unexported so callers cannot mutate served data without going through publish.
type zoneSnapshot struct {
	Serial uint32
	SOA    *dns.SOA
	Apex   *OwnerData
	Data   map[string]*OwnerData
	// signalSynth holds synthesized transport-signal RRsets for owner names
	// that have no authoritative home on this server (Case A: an out-of-bailiwick
	// identity nameserver whose own zone we do not host). Keyed by "_dns.<ns>".
	// Normally empty: in-bailiwick and co-hosted signals are served from their
	// real, resigner-maintained owner RRsets in Data (or another zone's Data),
	// not from here. Injection prefers an authoritative copy over a synth entry.
	// The SVCB start-up pass no longer fills it: a server synthesizes a signal
	// only into an identity's home zone, where it signs (the maintainer's
	// ruling on plan step S2, 2026-11-15). The TSYNC path still may.
	signalSynth map[string]*core.RRset
	IxfrChain   []Ixfr
	// records is the record count of this version (zone_sizes.go), beside the
	// serial it belongs to: set by the publish of a replacement (a transfer, a
	// zone file) and carried unchanged by every other publish. Like the rest of
	// the snapshot, never changed once published.
	records recordCount
	// signed: every owner of this snapshot carries signatures of ours. Set by
	// publishWorkingSetLocked before the snapshot is stored, and never changed:
	// a reader that has the snapshot has this beside it, with no lock. False
	// for a snapshot published unsigned, and for one nobody has marked. The
	// scoped signing pass of an IXFR refresh signs only what the delta touched
	// and shares the rest with the snapshot the delta was built on, so what it
	// may assume is this flag of THAT snapshot; see applyRefreshReplacementLocked.
	signed bool
	// ents holds the zone's empty non-terminals: names that own no records
	// but have descendants that do. They are NOT owners -- putting synthetic
	// entries in Data would make every path that diffs a published snapshot
	// against the working set (pendingChanges, changedChainNames, the IXFR
	// deltas) see phantom additions and deletions. A separate set costs one
	// map lookup on the denial path and perturbs nothing else.
	ents map[string]struct{}

	// nsecIndex lists the owners that carry a stored NSEC, in the order the
	// chain was built in, for finding the chain record that proves a denial
	// or a wildcard answer (nsecCoveringFrom). Built before the snapshot is
	// published when its apex holds an NSEC (prepareDenialIndex), and on
	// first use for any other; a snapshot does not change once published, so
	// neither does its index.
	nsecOnce  sync.Once
	nsecIndex []nsecIndexEntry

	// denialWarn keeps warnDenial to one warning per snapshot about negative
	// answers it cannot fully prove.
	denialWarn sync.Once
}

// entNamesFrom collects the zone's empty non-terminals from its owner map: for
// every owner, each ancestor between it and the apex that owns nothing.
//
// An ENT exists. RFC 1034 section 4.3.2 resolves against the label tree, and
// RFC 4592 section 2.2.2 defines the ENT as "a domain name that owns no
// resource records but has subdomains that do". Names below a zone cut are
// included and never consulted: the responder answers a referral before it
// reaches the ENT check.
func entNamesFrom(apexName string, data map[string]*OwnerData) map[string]struct{} {
	apex := core.CanonicalizeName(apexName)
	ents := map[string]struct{}{}
	for name := range data {
		n := name
		for {
			idx := strings.Index(n, ".")
			if idx < 0 {
				break
			}
			n = n[idx+1:]
			if n == "" || n == apex {
				break
			}
			// "Owns nothing" is about RECORDS, not about having a node.
			// An owner can exist in Data with an empty RRtypes -- an UPDATE
			// that deleted its last RRset without deleting the node -- and if
			// it has descendants it is an empty non-terminal like any other.
			// Reading the map key alone would call it owned, leave it out of
			// this set, and send it down the Count() == 0 branch in
			// QueryResponder, which denies the name.
			if od, owned := data[n]; owned && od != nil && od.RRtypes != nil && od.RRtypes.Count() > 0 {
				continue
			}
			ents[n] = struct{}{}
		}
	}
	if len(ents) == 0 {
		return nil
	}
	return ents
}

// isEmptyNonTerminal reports whether qname is a name in snap that owns no
// records but has descendants that do.
func isEmptyNonTerminal(snap *zoneSnapshot, qname string) bool {
	if snap == nil || snap.ents == nil {
		return false
	}
	_, ok := snap.ents[core.CanonicalizeName(qname)]
	return ok
}

// wildcardSourceFrom returns the wildcard that may answer for qname, a name
// that does not exist in snap: the one at qname's closest encloser, its
// nearest ancestor that does (RFC 4592 section 3.3.1). A name exists if it
// owns records or is an empty non-terminal, the same test entNamesFrom
// applies, so an ENT stops the walk: only a wildcard directly beneath it may
// answer, never one further up. The apex always exists, which bounds the walk
// for any name in the zone.
func wildcardSourceFrom(snap *zoneSnapshot, zoneName, qname string) string {
	labels := dns.SplitDomainName(qname)
	for i := 1; i < len(labels); i++ {
		ce := strings.Join(labels[i:], ".") + "."
		if core.EqualNames(ce, zoneName) || isEmptyNonTerminal(snap, ce) {
			return "*." + ce
		}
		if od := getOwnerFrom(snap, ce); od != nil && od.RRtypes != nil && od.RRtypes.Count() > 0 {
			return "*." + ce
		}
	}
	return "*." // the root zone, whose apex is above every label
}

// PendingChanges describes staged-but-unpublished zone deltas (B2 observability).
type PendingChanges struct {
	PublishedSerial uint32
	PublishQueued   bool
	// The gate: when the queued publish is due, the zone's cadence, and what
	// that publish will answer (Resps) and run (follow-ups).
	NextPublishAt time.Time
	Cadence       time.Duration
	Waiters       int
	FollowUps     int
	// The hold: its start and cap, the publishes it has stopped, and the open
	// transactions, oldest first.
	Held         bool
	HoldSince    time.Time
	HoldCap      time.Duration
	HoldStopped  uint64
	Transactions []pendingTx
	Added        []string
	Replaced     []pendingOwnerChange
	Deleted      []pendingOwnerChange
}

// pendingTx is one open transaction as pendingChanges reports it.
type pendingTx struct {
	ID      TxID
	Started time.Time
	Limit   time.Duration
	Overdue bool
}

// PendingTxJSON is pendingTx for the API.
type PendingTxJSON struct {
	ID           string    `json:"id"`
	Started      time.Time `json:"started"`
	AgeSeconds   float64   `json:"age_seconds"`
	LimitSeconds float64   `json:"limit_seconds"`
	Overdue      bool      `json:"overdue,omitempty"`
}

// PendingChangesView is the JSON/API representation of pendingChanges().
type PendingChangesView struct {
	PublishedSerial      uint32                   `json:"published_serial"`
	PublishQueued        bool                     `json:"publish_queued"`
	NextPublishAt        *time.Time               `json:"next_publish_at,omitempty"`
	CadenceSeconds       float64                  `json:"cadence_seconds"`
	Waiters              int                      `json:"waiters"`
	FollowUps            int                      `json:"follow_ups"`
	Held                 bool                     `json:"held"`
	HoldSince            *time.Time               `json:"hold_since,omitempty"`
	HoldAgeSeconds       float64                  `json:"hold_age_seconds,omitempty"`
	HoldCapSeconds       float64                  `json:"hold_cap_seconds,omitempty"`
	HoldStoppedPublishes uint64                   `json:"hold_stopped_publishes,omitempty"`
	Transactions         []PendingTxJSON          `json:"transactions,omitempty"`
	Added                []string                 `json:"added,omitempty"`
	Replaced             []PendingOwnerChangeJSON `json:"replaced,omitempty"`
	Deleted              []PendingOwnerChangeJSON `json:"deleted,omitempty"`
}

func pendingChangesView(pc *PendingChanges) *PendingChangesView {
	if pc == nil {
		return nil
	}
	v := &PendingChangesView{
		PublishedSerial:      pc.PublishedSerial,
		PublishQueued:        pc.PublishQueued,
		CadenceSeconds:       pc.Cadence.Seconds(),
		Waiters:              pc.Waiters,
		FollowUps:            pc.FollowUps,
		Held:                 pc.Held,
		HoldStoppedPublishes: pc.HoldStopped,
		Added:                append([]string(nil), pc.Added...),
	}
	if !pc.NextPublishAt.IsZero() {
		at := pc.NextPublishAt
		v.NextPublishAt = &at
	}
	if pc.Held {
		since := pc.HoldSince
		v.HoldSince = &since
		v.HoldAgeSeconds = time.Since(pc.HoldSince).Seconds()
		v.HoldCapSeconds = pc.HoldCap.Seconds()
	}
	for _, tx := range pc.Transactions {
		v.Transactions = append(v.Transactions, PendingTxJSON{
			ID: string(tx.ID), Started: tx.Started,
			AgeSeconds: time.Since(tx.Started).Seconds(), LimitSeconds: tx.Limit.Seconds(), Overdue: tx.Overdue,
		})
	}
	for _, ch := range pc.Replaced {
		v.Replaced = append(v.Replaced, pendingOwnerChangeJSON(ch))
	}
	for _, ch := range pc.Deleted {
		v.Deleted = append(v.Deleted, pendingOwnerChangeJSON(ch))
	}
	return v
}

func pendingOwnerChangeJSON(ch pendingOwnerChange) PendingOwnerChangeJSON {
	out := PendingOwnerChangeJSON{
		Owner:   ch.Owner,
		RRtypes: append([]uint16(nil), ch.RRtypes...),
	}
	for _, t := range ch.RRtypes {
		out.TypeNames = append(out.TypeNames, dns.TypeToString[t])
	}
	return out
}

// FormatPendingChanges returns a human-readable summary for CLI output.
func FormatPendingChanges(pc *PendingChanges) string {
	if pc == nil {
		return "no pending changes"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "published serial: %d\n", pc.PublishedSerial)
	if pc.PublishQueued {
		fmt.Fprintf(&b, "publish queued: true (due in %s, cadence %s)\n",
			time.Until(pc.NextPublishAt).Round(time.Millisecond), pc.Cadence)
	} else {
		fmt.Fprintf(&b, "publish queued: false\n")
	}
	if pc.Waiters > 0 || pc.FollowUps > 0 {
		fmt.Fprintf(&b, "waiting for the publish: %d waiter(s), %d follow-up(s)\n", pc.Waiters, pc.FollowUps)
	}
	if pc.Held {
		fmt.Fprintf(&b, "held: since %s ago (cap %s), %d publish(es) stopped\n",
			time.Since(pc.HoldSince).Round(time.Millisecond), pc.HoldCap, pc.HoldStopped)
		for _, tx := range pc.Transactions {
			overdue := ""
			if tx.Overdue {
				overdue = ", overdue"
			}
			fmt.Fprintf(&b, "transaction %s: age %s, limit %s%s\n", tx.ID,
				time.Since(tx.Started).Round(time.Millisecond), tx.Limit, overdue)
		}
	}
	for _, name := range pc.Added {
		fmt.Fprintf(&b, "added owner: %s\n", name)
	}
	for _, ch := range pc.Replaced {
		fmt.Fprintf(&b, "replaced owner: %s types: %s\n", ch.Owner, rrtypesString(ch.RRtypes))
	}
	for _, ch := range pc.Deleted {
		fmt.Fprintf(&b, "deleted owner: %s types: %s\n", ch.Owner, rrtypesString(ch.RRtypes))
	}
	return strings.TrimRight(b.String(), "\n")
}

func rrtypesString(types []uint16) string {
	if len(types) == 0 {
		return "-"
	}
	names := make([]string, len(types))
	for i, t := range types {
		names[i] = dns.TypeToString[t]
	}
	return strings.Join(names, ",")
}

type pendingOwnerChange struct {
	Owner   string
	RRtypes []uint16
}

// PendingOwnerChangeJSON is the API/CLI view of a pending owner delta.
type PendingOwnerChangeJSON struct {
	Owner     string   `json:"owner"`
	RRtypes   []uint16 `json:"rrtypes"`
	TypeNames []string `json:"type_names,omitempty"`
}

func parsePublishCadence(s string) (time.Duration, error) {
	if s == "" {
		return DefaultPublishCadence, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil {
		return 0, err
	}
	if d < time.Second {
		return 0, errPublishCadenceTooShort
	}
	return d, nil
}

var errPublishCadenceTooShort = &publishCadenceError{"publish-cadence must be at least 1s"}

type publishCadenceError struct{ msg string }

func (e *publishCadenceError) Error() string { return e.msg }

// cloneRRset returns a fresh RRset with copied RRs and RRSIGs. Whole-RRset
// replace and append paths must use this when rs may alias published snapshot
// memory (e.g. built from a GetOwner handle).
func cloneRRset(rs core.RRset) core.RRset {
	out := rs
	if len(rs.RRs) > 0 {
		out.RRs = make([]dns.RR, len(rs.RRs))
		for i, rr := range rs.RRs {
			out.RRs[i] = dns.Copy(rr)
		}
	} else {
		out.RRs = nil
	}
	if len(rs.RRSIGs) > 0 {
		out.RRSIGs = make([]dns.RR, len(rs.RRSIGs))
		for i, rr := range rs.RRSIGs {
			out.RRSIGs[i] = dns.Copy(rr)
		}
	} else {
		out.RRSIGs = nil
	}
	return out
}

func cloneSignalSynth(m map[string]*core.RRset) map[string]*core.RRset {
	if len(m) == 0 {
		return nil
	}
	out := make(map[string]*core.RRset, len(m))
	for k, v := range m {
		if v == nil {
			continue
		}
		cloned := cloneRRset(*v)
		out[k] = &cloned
	}
	return out
}

// snapshotMapFromData builds the snapshot's owner map from a source store.
//
// IMMUTABILITY INVARIANT (copy-strategy-A, per the snapshot-correctness design):
// each entry is a FRESH *OwnerData, but its RRtypes (*RRTypeStore) pointer is
// SHARED with the source by design — deliberately, so large PQ signature bytes
// are not re-copied on every publish. The immutability guarantee therefore rests
// on the source store being FROZEN once snapshotted: callers must never mutate
// `data` (zd.Data, or a discarded new_zd.Data) in place afterwards. Post-B3 all
// writers stage into a fresh workingSet and publish; the CI grep gate forbids
// direct RRtypes.Set/Data.Set on the live path. A future direct writer to a
// snapshotted store would silently reintroduce the serial-tearing bug — keep
// this invariant loud.
func snapshotMapFromData(data *core.NameMap[OwnerData]) map[string]*OwnerData {
	if data == nil || data.IsEmpty() {
		return map[string]*OwnerData{}
	}
	out := make(map[string]*OwnerData, data.Count())
	for _, name := range data.Keys() {
		if od, ok := data.Get(name); ok {
			odCopy := od
			out[name] = &odCopy
		}
	}
	return out
}

func apexFromSnapshotData(zd *ZoneData, data map[string]*OwnerData) *OwnerData {
	if zd == nil || data == nil {
		return nil
	}
	return data[zd.ZoneName]
}

func soaFromApex(serial uint32, apex *OwnerData) *dns.SOA {
	if apex == nil {
		return nil
	}
	rs := apex.RRtypes.GetOnlyRRSet(dns.TypeSOA)
	if len(rs.RRs) == 0 {
		return nil
	}
	soa, ok := rs.RRs[0].(*dns.SOA)
	if !ok {
		return nil
	}
	copy := dns.Copy(soa).(*dns.SOA)
	copy.Serial = serial
	return copy
}

func copyIxfrChain(chain []Ixfr) []Ixfr {
	if len(chain) == 0 {
		return nil
	}
	out := make([]Ixfr, len(chain))
	copy(out, chain)
	return out
}

func publishCadenceForZone(zd *ZoneData) time.Duration {
	if zd == nil || zd.publishCadence == 0 {
		return DefaultPublishCadence
	}
	return zd.publishCadence
}

func (zd *ZoneData) publishedSnapshot() *zoneSnapshot {
	if zd == nil {
		return nil
	}
	return zd.snapshot.Load()
}

// HasPublishedData reports whether the zone holds content it can answer from,
// i.e. whether a snapshot has been published. This is the "do we have data"
// test the query and UPDATE paths need.
//
// It replaces zd.RefreshCount, which could not answer the question. That
// counter is incremented in exactly one place -- initialLoadZone, inside its
// `if updated` -- so a zone provisioned through the API in the process that
// added it never reached 1 and answered nothing below its own apex, with no
// error set anywhere (tdns#413).
//
// Do NOT substitute GetSOA(). It synthesizes an SOA for
// !Ready && Secondary && IncomingSerial == 0 so the refresh engine has
// something to probe with, which is exactly the never-transferred case that
// must keep SERVFAILing.
//
// NOTE: holding data is not the same as being entitled to serve it. RFC 1034
// section 4.3.5 says a secondary stops answering once SOA EXPIRE has elapsed
// since its last successful refresh; that is a separate question, asked
// separately by HasExpired(). Every call site that consults this predicate
// consults that one too.
func (zd *ZoneData) HasPublishedData() bool {
	return zd.publishedSnapshot() != nil
}

// snapshotContentIsServable is the test a snapshot must pass before anything is
// answered from it or handed on: a zone that signs its own content must not
// offer a snapshot whose apex SOA carries no RRSIG, and a snapshot that does not
// exist is not servable. It is the content half of snapshotIsServableLocked,
// which is what the publish applies before it marks the zone Ready, notifies a
// downstream and ZoneTransferOut hands the zone over, and it reads no lock, so
// the query path can ask it of the snapshot it has pinned. A zone that does not
// sign its own content is servable as it is. Whether the zone is withheld is a
// different question, asked on its own (Withheld).
//
// A zone is published before it can be signed -- a first load before its policy
// binds, a refresh it cannot sign yet, a zone switched to signing -- and until
// the signing pass publishes, this is false: the zone answers nothing, with or
// without DO, rather than unsigned data from a zone that signs (#1108).
func (zd *ZoneData) snapshotContentIsServable(snap *zoneSnapshot) bool {
	if snap == nil {
		return false
	}
	return !zd.signsItsOwnContent() || snapshotApexIsSigned(snap)
}

// servableSnapshot is the published snapshot, if this zone may answer a query
// from it, and nil if there is none or it is not servable
// (snapshotContentIsServable). The query path pins what it returns once and
// answers from that, so the check is on the snapshot the answer comes from.
func (zd *ZoneData) servableSnapshot() *zoneSnapshot {
	snap := zd.publishedSnapshot()
	if !zd.snapshotContentIsServable(snap) {
		return nil
	}
	return snap
}

// hasServableData is HasPublishedData for the query path: the zone holds a
// snapshot, and it is one a query may be answered from. UPDATE and the other
// users of HasPublishedData still ask only whether there is a snapshot.
func (zd *ZoneData) hasServableData() bool {
	return zd.servableSnapshot() != nil
}

// soaForResponse returns a response-only SOA RRset from the published snapshot.
func (zd *ZoneData) soaForResponse(apex *OwnerData) core.RRset {
	return zd.soaForResponseFrom(zd.publishedSnapshot(), apex)
}

// soaForResponseFrom builds the response SOA from an ALREADY-PINNED snapshot so
// the SOA serial matches the rest of the response (no intra-response tearing).
func (zd *ZoneData) soaForResponseFrom(snap *zoneSnapshot, apex *OwnerData) core.RRset {
	if snap != nil && snap.SOA != nil {
		rs := core.RRset{
			Name:   snap.SOA.Hdr.Name,
			Class:  snap.SOA.Hdr.Class,
			RRtype: dns.TypeSOA,
			RRs:    []dns.RR{dns.Copy(snap.SOA)},
		}
		if apex != nil {
			rs.RRSIGs = cloneRRset(apex.RRtypes.GetOnlyRRSet(dns.TypeSOA)).RRSIGs
		}
		return rs
	}
	// Fallback (no published snapshot yet): guard a nil apex so a query racing
	// zone initialization cannot panic here. Hot-path callers also SERVFAIL
	// when publishedSnapshot()==nil (see QueryResponder).
	if apex == nil {
		return core.RRset{}
	}
	rs := cloneRRset(apex.RRtypes.GetOnlyRRSet(dns.TypeSOA))
	if len(rs.RRs) > 0 {
		if soa, ok := rs.RRs[0].(*dns.SOA); ok {
			soa.Serial = zd.CurrentSerial
		}
	}
	return rs
}

// soaForDenialFrom is soaForResponseFrom for a negative answer: the SOA goes
// out with the zone's negative TTL, the smaller of its own TTL and its MINIMUM
// field, which is what RFC 2308 section 3 asks of a server. A resolver holds a
// denial for the TTL of the SOA it arrived with, so serving the record's own
// TTL let a long-lived SOA stretch a short MINIMUM (#699). A positive answer
// to an SOA query keeps the record's own TTL.
//
// The signatures are lowered with it, since an RRSIG carries the TTL of the
// RRset it covers (RFC 4034 section 3). They stay valid: a validator checks
// them against their Original TTL (RFC 4035 section 5.3.3). Both are copies;
// the stored records are not touched.
func (zd *ZoneData) soaForDenialFrom(snap *zoneSnapshot, apex *OwnerData) core.RRset {
	rs := zd.soaForResponseFrom(snap, apex)
	if len(rs.RRs) == 0 {
		return rs
	}
	soa, ok := rs.RRs[0].(*dns.SOA)
	if !ok {
		return rs
	}
	ttl := negativeTTL(soa)
	soa.Hdr.Ttl = ttl
	for _, sig := range rs.RRSIGs {
		sig.Header().Ttl = ttl
	}
	return rs
}

// denialSOASigs returns copies of the signatures over the apex SOA, with the
// TTL the SOA has in a negative answer (soaForDenialFrom). It is what the proof
// of a denial carries beside the SOA.
func denialSOASigs(apex *OwnerData) []dns.RR {
	if apex == nil || apex.RRtypes == nil {
		return nil
	}
	rs := apex.RRtypes.GetOnlyRRSet(dns.TypeSOA)
	if len(rs.RRSIGs) == 0 {
		return nil
	}
	out := make([]dns.RR, 0, len(rs.RRSIGs))
	for _, sig := range rs.RRSIGs {
		out = append(out, dns.Copy(sig))
	}
	if len(rs.RRs) == 0 {
		return out
	}
	soa, ok := rs.RRs[0].(*dns.SOA)
	if !ok {
		return out
	}
	ttl := negativeTTL(soa)
	for _, sig := range out {
		sig.Header().Ttl = ttl
	}
	return out
}

// ownerForAnalysis returns the owner data for qname in a zone that may not have
// published a snapshot yet.
//
// GetOwner serves from the PUBLISHED snapshot. That is right for a live zone,
// and wrong for the scratch ZoneData that FetchFromUpstream and FetchFromFile
// hand to the OnZonePreRefresh callbacks: it holds the freshly parsed zone in
// zd.Data and publishes nothing until the hard flip afterwards. Every callback
// reading the incoming zone through GetOwner therefore saw an EMPTY zone --
// which is how the delegation diff came to dereference a nil apex.
//
// Reading zd.Data in place costs nothing. Building a snapshot just so GetOwner
// can serve it would copy every OwnerData in the zone, on a refresh path that is
// already the subject of open scaling work.
//
// Order matters: the published snapshot wins where it exists, because after a
// flip the load path may leave zd.Data empty while the snapshot holds the truth.
// The fallback is only for the not-yet-published case.
func (zd *ZoneData) ownerForAnalysis(qname string) (*OwnerData, error) {
	if zd == nil {
		return nil, fmt.Errorf("ownerForAnalysis: zone data is nil")
	}
	if zd.ZoneStore != MapZone {
		return nil, fmt.Errorf("ownerForAnalysis: only supported for MapZone, not %s",
			ZoneStoreToString[zd.ZoneStore])
	}
	if snap := zd.publishedSnapshot(); snap != nil {
		return getOwnerFrom(snap, qname), nil
	}
	if zd.Data == nil {
		return nil, nil
	}
	od, ok := zd.Data.Get(qname)
	if !ok {
		return nil, nil
	}
	odCopy := od
	return &odCopy, nil
}

// rrsetForAnalysis is ownerForAnalysis's RRset counterpart. Unlike GetRRset it
// does not panic when the apex owner is absent: on the pre-refresh path that is
// a reachable state, not a can't-happen.
func (zd *ZoneData) rrsetForAnalysis(qname string, rrtype uint16) (*core.RRset, error) {
	owner, err := zd.ownerForAnalysis(qname)
	if err != nil {
		return nil, err
	}
	if owner == nil {
		return nil, nil
	}
	if rrset, exists := owner.RRtypes.Get(rrtype); exists {
		return &rrset, nil
	}
	return nil, nil
}

// OwnerForAnalysis is the exported ownerForAnalysis: the owner data for qname
// from the published snapshot where one exists, from Data otherwise, and never
// a panic at a missing apex.
//
// This is the reader for anything that runs on both a live zone and a draft --
// the incoming zone the OnZonePreRefresh callbacks receive, which holds its
// content in Data and has published nothing. GetOwner reads the published
// snapshot only, and gates on Ready, so it sees an empty zone there. Not a
// serve-path reader: queries and transfers stay on GetOwner and its Ready gate,
// which is what keeps an unsigned first snapshot off the wire.
//
// What it returns shares storage with the zone: the published snapshot's
// RRsets on a live zone, Data's on a draft. Read it, never modify it; build
// anything that is to be staged from CloneRRset.
func (zd *ZoneData) OwnerForAnalysis(qname string) (*OwnerData, error) {
	return zd.ownerForAnalysis(qname)
}

// RRsetForAnalysis is OwnerForAnalysis's RRset counterpart, and the exported
// rrsetForAnalysis. (nil, nil) for an absent owner or type. The RRset is a
// copy of the header only: its RR and RRSIG slices are the zone's, so the same
// rule holds -- read it, and CloneRRset before changing it.
func (zd *ZoneData) RRsetForAnalysis(qname string, rrtype uint16) (*core.RRset, error) {
	return zd.rrsetForAnalysis(qname, rrtype)
}

// CloneRRset returns a fresh RRset with copied RRs and RRSIGs: the one-line way
// to build a new RRset from a served one before appending to it. An RRset read
// from a served owner shares its slices with the published snapshot, and
// appending onto those is the aliasing the snapshot model forbids.
func CloneRRset(rs core.RRset) core.RRset {
	return cloneRRset(rs)
}
