/*
 * Copyright (c) 2024 Johan Stenstam, johani@johani.org
 */
package tdns

import (
	"crypto"
	"database/sql"
	"log"
	"sync"
	"sync/atomic"
	"time"

	core "github.com/johanix/tdns/v2/core"
	edns0 "github.com/johanix/tdns/v2/edns0"
	"github.com/miekg/dns"
)

type ZoneStore uint8

const (
	XfrZone ZoneStore = iota + 1
	MapZone
)

var ZoneStoreToString = map[ZoneStore]string{
	XfrZone: "XfrZone",
	MapZone: "MapZone",
}

// zoneStoreToConfigToken maps a ZoneStore to its CANONICAL config-file token
// ("map"/"slice"/"xfr") — the form parseZoneStore reads. This is deliberately
// distinct from ZoneStoreToString, which is the human/display form ("MapZone")
// used in API responses and logs. Persisting config must use the token, not the
// display string, or the daemon writes a value its own reader rejects.
var zoneStoreToConfigToken = map[ZoneStore]string{
	XfrZone: "xfr",
	MapZone: "map",
}

// zoneStoreConfigToken returns the canonical config token for s, defaulting to
// "map" for any unmapped value (matching parseZoneStore's default).
func zoneStoreConfigToken(s ZoneStore) string {
	if tok, ok := zoneStoreToConfigToken[s]; ok {
		return tok
	}
	return "map"
}

type ZoneType uint8

const (
	Primary ZoneType = iota + 1
	Secondary
)

var ZoneTypeToString = map[ZoneType]string{
	Primary:   "primary",
	Secondary: "secondary",
}

const (
	Sig0StateCreated       string = "created"
	Sig0StatePublished     string = "published"
	Sig0StateActive        string = "active"
	Sig0StateRetired       string = "retired"
	DnskeyStateCreated     string = "created"
	DnskeyStatePublished   string = "published"
	DnskeyStateDsPublished string = "ds-published"
	DnskeyStateStandby     string = "standby"
	DnskeyStateActive      string = "active"
	DnskeyStateRetired     string = "retired"
	DnskeyStateRemoved     string = "removed"
)

// MPdata caches multi-provider membership and signing state for a zone.
// nil means the zone is not confirmed as a multi-provider zone (either OptMultiProvider
// is not set, or the zone owner hasn't declared it via HSYNC3+HSYNCPARAM, or we are
// not a listed provider). Populated during zone refresh by populateMPdata().
//
// NOTE: This is an MP type that lives in tdns (not tdns-mp) because it is
// a field of ZoneMPExtension, which is a field of ZoneData.
/*
type MPdata struct {
       WeAreProvider bool                // At least one of our agent identities matches an HSYNC3 Identity
       OurLabel      string              // Our provider label from the matching HSYNC3 record
       WeAreSigner   bool                // Our label appears in HSYNCPARAM signers (or zone is unsigned)
       OtherSigners  int                 // Count of other signers in HSYNCPARAM
       ZoneSigned    bool                // HSYNCPARAM signers= is non-empty (zone uses multi-signer)
       Options       map[ZoneOption]bool // MP-specific options (future: migrate from zd.Options)
}
*/

// ZoneRefreshAnalysis carries analysis results from OnZonePreRefresh
// to OnZonePostRefresh. Set before the hard flip, consumed after.
type ZoneRefreshAnalysis struct {
	DelegationChanged bool
	DelegationStatus  DelegationSyncStatus
	//	HsyncChanged      bool
	//	HsyncStatus       *HsyncStatus
	DnskeyChanged bool
	DnskeyStatus  *DnskeyStatus
}

type ZoneData struct {
	mu sync.Mutex
	// policyApplyMu serializes a full DNSSEC-policy apply (rebind → re-sign →
	// persist → revert) for this zone. It is the OUTERMOST lock of that
	// operation and is distinct from mu: SignZone takes mu internally, so the
	// apply cannot hold mu across the sign; without a separate lock two
	// concurrent applies could interleave and a failed revert could clobber a
	// newer binding. Acquired by applyZonePolicyTransactional; policy-reset
	// holds it across its clear+re-sign via the *Locked variant. Never held
	// while mu is held, so there is no lock-order inversion with SignZone.
	policyApplyMu sync.Mutex
	// tlsaPublishMu serializes PublishTlsaRR from noting the record asked
	// for to queuing its update, so the queue holds publications in the
	// order they were asked for. tlsaRequested, guarded by it, holds the
	// record last asked for per canonical TLSA name. Taken before mu, never
	// while mu is held.
	tlsaPublishMu sync.Mutex
	tlsaRequested map[string]dns.RR
	// generation is bumped on every removal/replacement of this zone
	// (RemoveDynamicZone, ModifyDynamicZone, config-reload Zones.Remove). A
	// refresh goroutine snapshots it at dispatch; the pre-persist guard (B5b)
	// drops the persist if the live generation no longer matches — closing the
	// resurrection race where a mid-flight refresh re-writes a deleted zone.
	generation atomic.Uint64
	ZoneName   string
	ZoneStore  ZoneStore // 1 = "xfr", 2 = "map". An xfr zone only supports xfr related ops
	ZoneType   ZoneType
	ApexLen    int
	//	RRs            RRArray
	Data *core.NameMap[OwnerData]
	// 20260415 johani: MP    *ZoneMPExtension // Multi-provider state; nil for non-MP zones
	Ready bool // true if zd.Data has been populated (from file or upstream)
	// Status is the positive-lifecycle state (pending -> loading -> ready),
	// orthogonal to the error registry. Use SetStatus/GetStatus to mutate/read.
	// Surfaced to the API as ZoneConf.Provisioning. Added alongside Ready/
	// FirstZoneLoad without rewriting their consumers.
	Status ZoneStatus

	Logger *log.Logger
	// ZoneFile           string // TODO: Remove this
	IncomingSerial uint32 // SOA serial that we got from upstream
	CurrentSerial  uint32 // SOA serial after local bumping
	// OutboundSoaSerial is the PER-ZONE outbound serial mode (keep | unixtime
	// | persist), sourced from the zone's config (possibly via its template).
	// Empty means "inherit the server-global authengine.outbound-soa-serial".
	// Never read directly — call zd.EffectiveOutboundSoaSerial(), which
	// resolves the zone/global tiers.
	OutboundSoaSerial string
	// TransferSrc is the per-zone source address for OUTBOUND transfers and
	// NOTIFYs, i.e. what the upstream's allow-transfer ACL and a downstream's
	// allow-notify see. Never read directly — call zd.EffectiveTransferSrc(),
	// which falls back to authengine.transfer-src.
	TransferSrc []string
	// TransferSrcTier records which tier TransferSrc was resolved FROM, and is
	// set only when TransferSrc was populated by resolution rather than by
	// configuration -- i.e. on the scratch zone an inbound AXFR is received
	// into, which is handed an already-resolved list. Empty on a normal zone,
	// where EffectiveTransferSrcWithSource derives the tier itself. Without it
	// a globally-configured source is reported as coming from the zone.
	TransferSrcTier string
	FirstZoneLoad   bool // true until first zone data has been loaded
	Verbose         bool
	Debug           bool
	IxfrChain       []Ixfr
	PrimariesConf   []PeerConf // as-written primaries; persisted; re-resolved each load (P3)
	Upstreams       []PeerConf // resolved addr:port tuples; runtime-only; used for transfer
	Notify          []PeerConf // downstream secondaries that we notify (addr + key)
	AllowNotify     []AclEntry // secondary: who may NOTIFY us; empty => accept from resolved primaries
	Downstreams     []AclEntry // primary: who may AXFR from us (provide-xfr ACL); empty => deny
	DownstreamAuth  []string   // acceptable transfer-auth mechanism classes (empty => unrestricted); see authorizeTransfer
	Zonefile        string
	// Template names the config template an API-provisioned zone was expanded
	// from (zone add --template). Persisted in the dynamic config entry so a
	// restart re-expands it; the update policy is deliberately NOT persisted —
	// it re-derives from the template at boot (one source of truth).
	//
	// For an API zone the template owns the zone's outbound settings
	// (Notify, AllowNotify, Downstreams, DownstreamAuth and the NOTIFY resend
	// settings): they are not persisted, and are re-expanded from the
	// template at boot and on every config reload, so a template change
	// reaches every zone stamped from it (dynamic_template.go).
	Template string
	// InlineTsigKey is the inline TSIG key a template-driven dynamic PRIMARY
	// was added with. Keyless (""/NOKEY) downstreams entries of the template
	// are bound to it after every expansion. Persisted, because the
	// downstreams themselves are not. Empty for secondaries, whose inline key
	// lives in their (persisted) primaries.
	InlineTsigKey string
	// keepPersistedOutbound marks the error-state shell of a template-driven
	// dynamic primary whose persisted entry still carries materialized
	// outbound settings (written before the template owned them) that could
	// not be replaced by an expansion. The shell holds them as persisted, and
	// the next rewrite of the dynamic config writes them back unchanged
	// instead of dropping them: they are the only record of which TSIG key
	// the zone's downstreams were bound to.
	keepPersistedOutbound bool
	// AllowNotifyOverride is the allow-notify an API client gave this zone
	// (zone add/modify allow_notify). When set it REPLACES AllowNotify --
	// the template's or the zone's own -- for this zone
	// (allowNotifyACLLocked). It lives beside AllowNotify rather than in it
	// so that a template re-expansion, which replaces AllowNotify, leaves it
	// alone, and so that clearing it brings back the default the zone would
	// have had.
	// Persisted in the dynamic config. Read and written under mu once the
	// zone is in Zones.
	AllowNotifyOverride []AclEntry
	// fromStaticConfig marks a zone the configuration file defines (set where
	// ParseZones creates it). Such a zone is never written into the dynamic
	// config file, and a catalog among them writes its changes back to its
	// own zone file (regenerateCatalogZone). Atomic: ParseZones sets it on a
	// live zone when the config takes one over, and readers hold no lock.
	fromStaticConfig atomic.Bool
	// apiOwner is the API owner the zone records (api_owner.go): set where
	// the zone is created, by ParseZones on every parse, and by `zone
	// setowner` on a live zone. Readers hold no lock, so it is atomic. Nil
	// or empty for a catalog member, which follows its catalog zone.
	apiOwner atomic.Pointer[string]
	// catalogWriteMu serializes a configured catalog's write-backs to its own
	// zone file (writeBackCatalogZone). Never taken with zd.mu held: WriteZone
	// takes zd.mu itself.
	catalogWriteMu  sync.Mutex
	DelegationSyncQ chan DelegationSyncRequest
	// parent is the zone's parent name, resolved lazily on first use and
	// cached. UNEXPORTED ON PURPOSE: parentMu owns it, and going through
	// ResolveParent/GetParent/SetParent is what makes that ownership
	// enforceable rather than a comment. Seven code paths used to open-code
	// the same read-check/lookup/write, none of them synchronised.
	parent            string
	parentMu          sync.Mutex
	ParentNS          []string // names of parent nameservers
	ParentServers     []string // addresses of parent nameservers
	Children          map[string]*ChildDelegationData
	DelegationBackend DelegationBackend // parent-side: backend for storing child delegation data
	Options           map[ZoneOption]bool
	optionsMu         sync.RWMutex        // see Option, in zone_option_runtime.go: orders the replacement of Options against a reader holding no lock
	runtimeOptions    map[ZoneOption]bool // set by the daemon itself, kept across a config update (SetRuntimeOption); guarded by mu
	// SuppressedOptions records the origination options that were configured
	// for this zone but stripped by normalizeOptionsForRole (a tdns-auth
	// secondary may not originate content). Options above is the EFFECTIVE
	// set; Options ∪ SuppressedOptions is the AS-CONFIGURED set, which is what
	// must be re-serialized when a dynamic zone's config file is regenerated —
	// otherwise the operator's stated intent is silently deleted from their own
	// config. Use asConfiguredOptions(). nil when nothing was suppressed.
	SuppressedOptions map[ZoneOption]bool
	UpdatePolicy      UpdatePolicy
	DelegationPolicy  *DelegationPolicy
	DnssecPolicy      *DnssecPolicy
	DnssecPolicyName  string // name of currently-applied policy; used to detect config-reload-driven changes
	MultiSigner       *MultiSignerConf
	KeyDB             *KeyDB
	// proxySig0ParentBootstrapped is set after the parent accepted the
	// self-signed SIG(0) ceremony (rcode NOERROR) for the KEY currently
	// at the apex. Cleared when the KEY leaves the apex so a later
	// WAITING→READY transition runs the ceremony again.
	proxySig0ParentBootstrapped bool
	// delegationLastSyncOK is when a delegation sync of this zone last
	// succeeded: a parentsync-proxy sync, or a parentsync child's refresh sync
	// or explicit sync, both compares with the parent (a zone is a proxy's or a
	// child's). A retry of a sync that failed before it is dropped
	// (delegationSyncRetrySuperseded). Guarded by mu.
	delegationLastSyncOK time.Time
	// delegationOutOfStep is set when a change of the zone may not have reached
	// the parent -- its sync failed, the parent offered no usable scheme, or it
	// went by NOTIFY, which the parent has yet to act on -- and
	// no compare has found the parent in step since: the parent may lack
	// changes the zone has made. A stored change is then queued as a compare
	// instead of being sent as a difference (delegationSyncLanes.startsAtOnce).
	// Cleared only by what covers all a stored difference assumes
	// (noteDelegationSyncInStep): a compare that found the parent in step, or a
	// send of the whole delegation that the parent said it applied (UPDATE or
	// API). That is an explicit sync's compare of NS, glue and DS, complete,
	// in step or followed by such a send of its difference; a proxy compare
	// the same way; or a proxy sync by UPDATE or API, which sends the whole
	// delegation (replace form) or the difference from a complete compare
	// (delta form). Not by a stored change's or a refresh sync's send, which
	// carry a part, nor by a refresh's compare, which reads no DS, nor by a
	// compare while a rollover owns the DS, nor by a NOTIFY, which the parent
	// has yet to act on.
	delegationOutOfStep atomic.Bool
	// childRefreshNSGlueChanged is what the child-mode pre-refresh hook saw:
	// the incoming zone's NS or glue differs from the served zone's. Consumed
	// and cleared by the post-refresh hook (delsync_refresh.go). Guarded by mu.
	childRefreshNSGlueChanged bool
	// parentFirstMu serialises the updates to a zone that syncs its own
	// delegation (lockDelegationChanges, delegation_parent_first.go). Between
	// computing a removal's transaction for the parent and applying it here,
	// no other update may reshape the delegation it was computed from.
	parentFirstMu sync.Mutex
	AppType       AppType
	// Errors holds all active error conditions on this zone. Use SetError /
	// ClearError to mutate; HasError / ErrorList to inspect.
	// The fields below (Error, ErrorType, ErrorMsg) are derived from
	// Errors and kept in sync by SetError / ClearError. Existing call
	// sites that read those single-error fields continue to work; new
	// code can iterate ErrorList() for the full set.
	Errors      map[ErrorType]ZoneError
	Error       bool      // derived: len(Errors) > 0
	ErrorType   ErrorType // derived: highest-priority error type, see errorTypeReportOrder
	ErrorMsg    string    // derived: msg of the type reported in ErrorType
	LatestError time.Time // time of latest error
	// RefreshCount is NOT a have-data test, whatever its name suggests: it is
	// incremented only by initialLoadZone, so it reaches 1 at most once and
	// stays there however many refreshes follow -- and never leaves 0 at all
	// for a zone provisioned through the API in this process. The query and
	// UPDATE paths use zd.HasPublishedData() instead. Fix this to count
	// refreshes or retire it; see §6 of
	// docs/2026-08-28-secondary-serve-until-expire.md.
	RefreshCount  int       // times initialLoadZone loaded the zone (0 or 1), reported over the API
	LatestRefresh time.Time // when a usable SOA was last seen; what SOA EXPIRE is measured from
	// refreshRun counts the zone's failed and deferred refreshes in a row, for
	// the one line each logs (refresh_failure.go).
	refreshRun refreshRunState
	// expireClampLoggedSerial is the serial the EXPIRE-clamp warning was last
	// emitted for, so a primary publishing a nonsensical EXPIRE is reported
	// once per copy rather than once per query. See effectiveExpire.
	expireClampLoggedSerial uint32
	SourceCatalog           string // if auto-configured, which catalog zone created this zone
	// ParentDSTTLObserved is the most recent TTL observed on the parent's
	// DS RRset (seconds). Refreshed by every successful QueryParentAgentDS
	// call. Zero means "not yet observed" — the E10 cache-flush invariant
	// check defers until either this value or DnssecPolicy.TTLS.ParentDS is set.
	ParentDSTTLObserved uint32

	// Zone snapshot publish path (Project B).
	snapshot atomic.Pointer[zoneSnapshot]
	// nextResign caches when this zone's earliest-expiring signature crosses
	// the renewal threshold, so the resigner can sleep until then instead of
	// walking every zone every minute to find out that nothing is due. Written
	// by RenewZoneSignatures, read without zd.mu by the resigner. Nil means
	// unknown, which means the coarse tick -- so a restart, or any path that
	// signs without updating it, degrades to today's behaviour rather than to a
	// missed renewal. In memory only: persisting it would add a value that can
	// be wrong across a version change, to buy nothing a first pass does not.
	nextResign atomic.Pointer[resignSchedule]
	// resignPending records that this zone's signatures must be REPLACED --
	// a key became active, inactive or retired -- and that it has not happened
	// yet. The renewal ticker cannot discover this on its own: after a
	// rollover the published RRSIGs are perfectly valid and merely made by the
	// wrong key, so NeedsResigning short-circuits and renewal finds nothing
	// due. Set by triggerResign, cleared only by a replace that succeeded.
	resignPending atomic.Bool
	// resignQueued records that triggerResign has a request for this zone in
	// the ResignQ that the resigner has not taken yet. The resigner reads the
	// keystore when it takes it, so a second request would only replace every
	// signature again. Cleared when the resigner takes it, or when the send
	// is dropped.
	resignQueued atomic.Bool
	// keepSigned records that this zone signs here and is on the resigner's
	// renewal watchlist (KeepRenewed). The resigner's pass walks Zones and
	// renews the zones that carry it, so a zone removed from Zones, or replaced
	// by a new ZoneData, leaves the watchlist with it. Never cleared: a zone
	// that stops signing is skipped by its options, as before.
	keepSigned atomic.Bool
	// signalSkipLogged records that RepublishAtSignalNames has said, once,
	// that it publishes nothing for this zone because its copy carries HSYNC3
	// (leavesSignalsToItsAgents). Cleared when the copy no longer does. Per
	// ZoneData, so a zone that is removed takes it with it.
	signalSkipLogged atomic.Bool
	// dsFirstRunDone records that the DS engine has had its first run for this
	// ZoneData, the one that compares the parent's DS with the keys once per
	// zone load (followKeysWithCDS). Per ZoneData, not per process: a zone
	// added or first signed after the server started gets its compare too.
	dsFirstRunDone atomic.Bool
	// signingKeys is the per-zone copy-on-write active DNSSEC key set (G3).
	// Lock-free reads via SigningKeys() / ActiveDnssecKeys(); writers republish
	// post-commit via republishSigningKeys. Separate from the zone-data snapshot.
	signingKeys atomic.Pointer[signingKeysSnapshot]
	// signingKeysGen is bumped at the start of each republishSigningKeys call.
	// A build may Store only if it still owns the latest generation, so an
	// older overlapping republish cannot overwrite a newer snapshot.
	signingKeysGen atomic.Uint64
	workingSet     map[string]*OwnerData
	// postRefreshOwed records that a FIRST load deferred its OnZonePostRefresh
	// callbacks. A first load publishes before the zone is Ready -- and for a
	// zone that signs its own content Ready arrives only with the publish that
	// signs it, after the policy binds -- so running the callbacks there, as
	// every later refresh does after its publish, would have them read a zone
	// whose GetOwner refuses. They run instead from the first-load completion
	// once the zone is Ready (runOwedPostRefreshCallbacks), and the flag clears
	// only when they run. Guarded by mu.
	postRefreshOwed bool
	// withheld keeps the zone from answering and from going Ready until its
	// daemon knows what the zone is to it (Withhold, signing_role.go). Guarded
	// by mu.
	withheld bool
	// wsSignalSynth stages the synthesized-transport-signal fallback map for the
	// next publish (see zoneSnapshot.signalSynth). Seeded from the published
	// snapshot in ensureWorkingSet so unrelated publishes preserve it.
	wsSignalSynth map[string]*core.RRset
	// signalStored is what the transport-signal pass itself stored as zone
	// content: canonical "_dns.<ns>" owner -> signalDigest of the SVCB
	// records it staged, the last first, then those it staged there before
	// (transport_signal_stored.go). A stored signal is zone content like any other, so
	// this is how a later run of the pass tells its own output from an
	// operator's RRset, which it leaves alone. Written through to the KeyDB
	// (TransportSignalStored), so a stored signal that comes back as content
	// after a restart is still known as the pass's own. Guarded by
	// signalStoredMu, not mu: a refresh reads it without mu
	// (CollectDynamicRRs).
	signalStoredMu sync.Mutex
	signalStored   map[string][]string
	// signalUnrecorded holds, per owner, the digests of signals the pass
	// stored that the KeyDB did not take: the record could not be read, and
	// the prepend that stands in for the write failed too. They are the
	// pass's own in this process (signalStoredByPass), and the next store
	// that reads the KeyDB's record puts them ahead of it. Guarded by
	// signalStoredMu.
	signalUnrecorded map[string][]string
	// signalOnDisk holds, per owner the pass stored at in this process or
	// the record held when the zone file was last adopted, the digest of the
	// pass's signal the zone file holds there, "" for none
	// (signalOnDiskDigest, noteZoneFileAdopted, noteZoneFileWritten). Every
	// store keeps it in the record. Guarded by signalStoredMu.
	signalOnDisk map[string]string
	// signalOnDiskPrev holds, per owner, the digests of the pass's signals
	// that zone files held which writes replaced with a rename not yet on
	// disk: a crash can bring one back. Every store keeps them in the
	// record until a write whose rename is on disk (noteZoneFileWritten).
	// Guarded by signalStoredMu.
	signalOnDiskPrev map[string][]string
	// zoneFileMu is held across each rename of the zone's file into place
	// and noteZoneFileWritten for it, so that what the record keeps for the
	// zone file follows the renames in their order.
	zoneFileMu sync.Mutex
	// signalWriting holds, per write of the zone's own file in progress,
	// the digest of the pass's signal at each owner of signalOnDisk in the
	// snapshot being written (holdSignalsWritten). Every store keeps them
	// in the record until the write ends, so that the record still knows
	// the signal the file comes to hold when noteZoneFileWritten looks.
	// Guarded by signalStoredMu.
	signalWriting    map[uint64]map[string]string
	signalWritingSeq uint64
	// signalJournaled holds, per owner, the pass's signals a replay of the
	// zone's journal can yield there, each with the serial of the newest
	// journal delta that set it (noteSignalsJournaled). Every store keeps
	// them in the record until a zone write drops those deltas
	// (noteJournalDropped). Guarded by signalStoredMu.
	signalJournaled map[string][]signalJournalPin
	// signalPassRetired is set when the zone is being removed
	// (RemoveDynamicZone): the transport-signal pass then stores nothing and
	// records nothing, so that no record of a removed zone outlives the
	// delete of its records, and a release is refused (releaseSignal).
	// Guarded by mu, which the pass and a release hold for their whole run.
	signalPassRetired bool
	publishCadence    time.Duration
	publishQueued     bool
	publishUrgent     bool
	// tx is the zone's transactions: the publish hold, and what a zone created
	// held remembers about its first content. See zone_tx.go. Guarded by mu.
	tx zoneTxState
	// waiters are the Resp channels of the changes staged on this zone and
	// not yet published: updates whose publish the gate deferred or a hold
	// stopped, and commits waiting for their transaction (zone_tx.go).
	// Answered by the publish that carries them, with the journal's error if
	// it refused, or by whatever drops the working set.
	waiters []chan ZoneUpdateResult
	// afterPublish is what the updater does after an update once its publish
	// has happened (the API-managed zone's file, the delegation sync), for an
	// update whose publish the gate deferred. The publish that carries the
	// change moves them to afterPublishReady; the publisher's goroutine runs
	// those outside zd.mu. A publish that refuses drops them with the change.
	afterPublish      []func()
	afterPublishReady []func()
	// ixfrDerived marks a transfer scratch zone whose contents were produced by
	// applying an inbound difference sequence to the copy we already served,
	// rather than by receiving a whole zone. Set on the scratch zone by the
	// IXFR apply and read once, by applyRefreshReplacementLocked, to decide
	// whether the replacement really is a new IXFR epoch. See §5 of
	// docs/2026-07-25-inbound-ixfr-plan.md.
	ixfrDerived bool

	// ixfrTouched is the owner set that delta reached, carried from the IXFR
	// apply to applyRefreshReplacementLocked as the start of what it stages in
	// wsSignOwners (ixfrChangedOwners adds every owner of the content that is not
	// the base's own, so this is a hint and not the truth). Set only alongside
	// ixfrDerived. A pre-refresh write into the draft adds the owner it writes
	// (ownDraftOwnerLocked).
	ixfrTouched map[string]bool
	// ixfrBase is the snapshot the delta was built on, kept by the IXFR apply
	// for applyRefreshReplacementLocked (ixfrScopedPassHolds). Never written.
	ixfrBase *zoneSnapshot

	// wsIxfrEpochReset marks the next publish as a new IXFR epoch (wholesale
	// zone replacement): updateIxfrChainLocked clears the delta history
	// instead of diffing. Set under zd.mu by applyRefreshReplacementLocked,
	// unless the zone has ixfr-from-differences.
	wsIxfrEpochReset bool
	// wsSkipIfUnchanged marks the next publish as a reload of the zone's file
	// that must not publish at all when the content it carries is what the
	// zone already serves (#1006): no new serial, no NOTIFY. Consumed at the
	// top of publishWorkingSetLocked. Guarded by mu.
	wsSkipIfUnchanged bool
	// wsRecordContentDigest asks the next publish to store a digest of the
	// content it publishes beside its serial, so a restart that loads the same
	// content can serve that serial again instead of the next one (#1006).
	// Set only where the digest is worth its cost: a file-backed zone that
	// originates its content and does not sign it. Guarded by mu.
	wsRecordContentDigest bool
	// wsNeedsFullSign marks a working set as carrying WHOLESALE-REPLACEMENT
	// content that this server has not signed yet -- an AXFR, or a file reload
	// of a zone that signs its own content. publishWorkingSetLocked signs it
	// before the swap, so no version a validator or a downstream can see is
	// ever published unsigned.
	//
	// Deliberately NOT set by the incremental paths: ApplyZoneUpdateToZoneData
	// signs each RRset as it stages it, so a full pass there would walk the
	// whole zone on every DDNS update to re-confirm signatures that already
	// exist.
	wsNeedsFullSign bool

	// wsSignOwners is the same instruction scoped to a set: sign THESE owners
	// and no others. Staged for an inbound IXFR, where the delta names what
	// changed and materializeForIxfr has already deep-copied exactly that set
	// while SHARING every other owner with the published snapshot.
	//
	// A full pass on an IXFR would undo that sharing. The cost is not the
	// signatures -- SignRRset short-circuits on NeedsResigning, and the
	// untouched owners arrive carrying valid RRSIGs -- it is that the pass
	// stages every RRset it visits, and stageRRsetLocked goes through
	// cloneOwner, which allocates a fresh OwnerData and RRTypeStore per owner.
	// A two-record delta into a 100k-RRset zone would re-materialise the whole
	// zone, which is the work materializeForIxfr exists to avoid.
	//
	// nil, with wsNeedsFullSign false, means there is nothing to sign.
	wsSignOwners map[string]bool
	// wsPersistDelta marks the next publish as a real content change whose
	// delta belongs in the ZoneDelta table (Phase 2). Only the applier sets
	// it. Every other publish -- refresh, reload, signalSynth-only, and above
	// all the replay of persisted deltas during load -- leaves it clear. A
	// replay that re-persisted what it just replayed would double the stored
	// history on every restart.
	wsPersistDelta bool
	// serialRecordFailed is set while the last attempt to record the published
	// serial failed and its ConfigWarning is raised; serialRecordPrevWarning is
	// the ConfigWarning that warning displaced, put back once a record lands.
	// See recordPublishedSerialLocked. Guarded by mu.
	serialRecordFailed      bool
	serialRecordPrevWarning map[ErrorType]ZoneError
	// wsFromReplacement marks a working set built from a replacement -- a
	// transfer, or a reload of the zone's file -- that has not been published
	// yet: its publish was refused (it could not be signed, or its chain could
	// not be repaired) and it stays staged for a later publish. A replacement
	// is not a local change, so a zone-updater change must not be applied on
	// top of it: the journal records a change as the difference from the
	// published snapshot, and would record the replacement with it (#748).
	// See flushStagedReplacementLocked. Guarded by mu.
	wsFromReplacement bool
	// fileSerial is the SOA serial of the zone FILE as last read from or
	// written to disk. It is NOT CurrentSerial: a zone that re-signs or
	// republishes during load advances CurrentSerial well past what the file
	// says, and the delta journal has to be anchored to the file, because the
	// file is what the next load starts from. Guarded by zd.mu.
	fileSerial uint32
	// deltasReplayed records that the persisted deltas have already been
	// applied on top of the zone file CURRENTLY loaded. Set by
	// ReplayPersistedDeltas on success and cleared by
	// applyRefreshReplacementLocked whenever the zone is re-read from file, so
	// a genuine reload replays again while a repeated completion attempt for
	// the same load does not. Guarded by zd.mu.
	deltasReplayed bool
	// fileDigest is the ZONEMD digest of the zone FILE as last read from or
	// written to disk, the companion to fileSerial. The serial says which
	// version the file claims to be; the digest says whether it is actually
	// that version -- a file can be regenerated, restored or reformatted
	// without the serial moving. Empty when the zone did not come from a file.
	// Guarded by zd.mu.
	fileDigest string
	// fileStatPath, fileModTime and fileSize are the stat of the zone file as
	// tdns last LOOKED at it -- the cheap gate in front of the digest, so a
	// refresh of an untouched file does not parse and digest a zone to learn
	// that nothing happened. In memory only and deliberately not persisted: a
	// zero value means "not looked at in this process", which is exactly right
	// for a first load, and a restart re-establishes them by parsing once.
	//
	// Unlike fileDigest, these are recorded whether or not the file was
	// ADOPTED, because they answer a different question -- "have we already
	// looked at this exact file?" rather than "which file is the zone
	// serving?". Guarded by zd.mu.
	fileStatPath string
	fileModTime  time.Time
	fileSize     int64
	// wsPersistErr carries a failed delta write from publishWorkingSetLocked
	// back to the applier. A publish whose delta could not be persisted is
	// refused outright -- serving a change that is certain to vanish at the
	// next restart is worse than not serving it -- and this is how the applier
	// learns to report that rather than claim success.
	wsPersistErr error
	// ixfrChainMaxBytes bounds the retained IXFR delta history (estimated
	// wire bytes). 0 => DefaultIxfrChainMaxBytes; negative => retention
	// disabled (IXFR queries are answered with full transfers). From zone
	// config ixfr-chain-max-bytes; written at parse time under zd.mu.
	ixfrChainMaxBytes int
	// notifyRetries and notifyRetryInterval are the zone's own NOTIFY resend
	// settings (#1007): nil and 0 inherit authengine's, then the defaults
	// (notifier_tracker.go). From zone config notify-retries and
	// notify-retry-interval; written at parse time under zd.mu, like
	// ixfrChainMaxBytes above.
	notifyRetries       *int
	notifyRetryInterval time.Duration
	// zonemdAlgs and zonemdScheme are the resolved RFC 8976 parameters for
	// this zone's published ZONEMD, from the zone config's `zonemd` block.
	// Meaningful only when OptPublishZonemd is set. Written at parse time
	// under zd.mu, like ixfrChainMaxBytes above.
	zonemdAlgs   []uint8
	zonemdScheme uint8
	// zonemdOnVerifyFailure is the resolved ZonemdConf.OnVerifyFailure,
	// meaningful only when OptVerifyZonemd is set. Written at parse time under
	// zd.mu, like the two fields above.
	zonemdOnVerifyFailure string
	// zonemdWireCacheMaxBytes bounds the canonical-wire cache the publish path
	// keeps so it re-renders only what changed. 0/unset =>
	// DefaultZonemdWireCacheBytes; negative => caching disabled. Same sentinel
	// convention as ixfrChainMaxBytes above, deliberately.
	zonemdWireCacheMaxBytes int
	// zonemdCache holds one rendered block per owner name, tagged with the
	// *OwnerData it came from -- pointer identity is the validity check. Read
	// and written ONLY by the publish path under zd.mu; see zonemd_cache.go.
	zonemdCache      map[string]zonemdCacheEntry
	zonemdCacheStats ZonemdCacheStats
	// zonemdManaged records that the apex ZONEMD RRset now in this zone was
	// put there by us rather than by the operator. It is what makes turning
	// the option OFF remove our record while leaving a hand-authored one
	// alone. In memory only: after a restart with the option off, a ZONEMD in
	// the zone file is indistinguishable from operator data and is treated as
	// such. Guarded by zd.mu.
	zonemdManaged bool
	// zonemdDigests caches the digests computed by the last publish, keyed by
	// RFC 8976 hash algorithm, and zonemdDigestSerial is the serial they
	// describe.
	//
	// The point is the SHA-384 entry: ZoneDigest excludes the apex ZONEMD and
	// its RRSIG, so the value published in the ZONEMD RR is bit-for-bit the
	// value ZoneFileState wants, and a zone write can record its file identity
	// without digesting the whole zone a second time. Guarded by zd.mu.
	zonemdDigests      map[uint8]string
	zonemdDigestSerial uint32
	// zonemdLastErr is the last reason this zone could not publish a ZONEMD,
	// empty when it can. Held only so the failure is logged on transition
	// rather than on every publish. Guarded by zd.mu.
	zonemdLastErr   string
	lastPublish     time.Time
	publishWake     chan struct{}
	publisherOnce   sync.Once
	publishStop     chan struct{}
	publishStopOnce sync.Once
	publishDone     chan struct{} // closed when runPublisher returns
	// RemoteDNSKEYs holds DNSKEY RRs from other signers (multi-signer mode 4).
	// These are DNSKEYs found in the incoming zone that do not match keys in our
	// local keystore. They are preserved across resignings and merged into the
	// DNSKEY RRset during PublishDnskeyRRs().
	// RemoteDNSKEYs []dns.RR

	// OnFirstLoad holds one-shot callbacks executed after the zone's first successful load.
	// Apps register these before RefreshEngine starts, and RefreshEngine clears the slice
	// after executing them. Protected by zd.mu.
	OnFirstLoad []func(*ZoneData)

	// zoneSyncSetup is the delegation sync setup that a zone created at run
	// time owes after its first load (registerZoneSyncSetup), or nil. Set once,
	// while the ZoneData is still private; its done flag is atomic.
	zoneSyncSetup *owedZoneSyncSetup

	// OnZonePreRefresh callbacks run BEFORE the hard flip in FetchFromFile/FetchFromUpstream.
	// They receive both old (zd, current, still served) and new (new_zd, incoming, not yet served)
	// zone data. Used for: analysis (compare old vs new for HSYNC/DNSKEY/delegation changes),
	// modification of new_zd (combiner contributions, signature TXT, MP data population),
	// and agent RFIs (RequestAndWaitForKeyInventory). new_zd's Options are a copy of zd's as of
	// the start of the refresh and are discarded with new_zd: an option a callback writes there
	// does not reach zd. An option to decide for good is set with zd.SetRuntimeOption on the
	// served zone (the first argument): at once, and it survives a config update.
	OnZonePreRefresh []func(zd, new_zd *ZoneData)

	// OnZonePostRefresh callbacks run AFTER the hard flip (and after RepopulateDynamicRRs).
	// They receive zd which now serves the new data. Used for: queue sends (SyncQ,
	// DelegationSyncQ) that need the live zone pointer, and any post-flip notifications.
	OnZonePostRefresh []func(zd *ZoneData)

	// ProxyRefreshAnalysis carries the parentsync-proxy change-detection
	// result from the PreRefresh hook (which sees old+new zone data) to the
	// PostRefresh hook (which acts). nil when no proxy analysis is pending.
	// Set/consumed only on the OnZonePreRefresh/PostRefresh path for zones with
	// OptParentSyncProxy; protected by zd.mu.
	ProxyRefreshAnalysis *ProxyDelegationAnalysis

	// pushState is the childsync-proxy's outbound bookkeeping: pending
	// pushes to the parent primary and their failures. Lazily created;
	// see parent_push_engine.go. Its own mutex, not zd.mu.
	pushState *parentPushState
	// childSyncProxy is the last advertisement reconcile's outcome
	// (childsync_proxy.go); protected by zd.mu.
	childSyncProxy *ChildSyncProxyStatus
	// relayCopyUnconfirmed: a tdns-agent relay serves a copy no installed
	// transfer has replaced yet (relayCopyNeedsTransfer): the one it adopted
	// at first bind, or the one it wrote itself before an options change ended
	// its origination. Atomic: the refresh engine sets it on that change
	// while a refresh of the zone may be reading it.
	relayCopyUnconfirmed atomic.Bool
	// relayCopyMarks counts the marks markRelayCopyUnconfirmedLocked made. A
	// refresh clears relayCopyUnconfirmed only if the count has not moved
	// since it began: one that began before a mark can still carry what the
	// zone wrote itself (an IXFR applied to its own copy, dynamic records
	// collected under the old options).
	relayCopyMarks atomic.Uint64
}

// Lock and Unlock expose the mutex for code that moves to
// tdns-mp and can no longer access the unexported zd.mu.
func (zd *ZoneData) Lock()   { zd.mu.Lock() }
func (zd *ZoneData) Unlock() { zd.mu.Unlock() }

// NOKEY is the built-in sentinel key name meaning "no TSIG, unauthenticated".
// Every PeerConf carries a key name; NOKEY makes the no-TSIG choice explicit.
// It is a reserved name: a keys.tsig[] entry named NOKEY is rejected at parse.
const NOKEY = "NOKEY"

// PeerConf is a replication peer reference: an address plus a TSIG key name.
// Used for the upstream primary (secondary zones) and downstream notify peers
// (primary zones). Key is mandatory and explicit; NOKEY means unauthenticated.
// The Legacy field is set by stringToPeerConfHook when a bare-string value is
// found in config (pre-migration shape); a non-empty Legacy quarantines the
// zone to ERROR at validation rather than aborting the whole-file decode.
type PeerConf struct {
	Addr   string `yaml:"addr" mapstructure:"addr"`
	Key    string `yaml:"key" mapstructure:"key"`
	Legacy string `yaml:"-" mapstructure:"-"` // bare-string marker; not config

	// PeersRef holds the ids of a `- peers: [ id, ... ]` reference entry
	// (see the peers: block, v2/peers.go). Consumed (and cleared) by
	// expandPeerList at parse time; post-expansion lists never contain
	// reference entries.
	PeersRef []string `yaml:"peers" mapstructure:"peers"`

	// XoT (XFR-over-TLS, RFC 9103) fields. All optional; an empty Transport
	// means Do53 and preserves pre-XoT behavior exactly. TSIG (Key) remains
	// orthogonal: RFC 9103 allows TSIG and TLS together, so a peer may have
	// both a TLS auth mode and a TSIG key. Validated by validatePeerXoT.
	Transport string   `yaml:"transport" mapstructure:"transport"` // "" | do53 | dot
	TLSAuth   string   `yaml:"tls-auth" mapstructure:"tls-auth"`   // pin | dane | pkix (required for dot)
	TLSName   string   `yaml:"tls-name" mapstructure:"tls-name"`   // SNI + DANE base name; defaults to the Addr hostname
	Pins      []string `yaml:"pins" mapstructure:"pins"`           // base64 SPKI SHA-256 pins (tls-auth: pin)
	CAFile    string   `yaml:"ca-file" mapstructure:"ca-file"`     // PEM bundle (tls-auth: pkix); empty = system roots
}

// ZoneConf represents the external config for a zone; it contains no zone data
type ZoneConf struct {
	Name              string `validate:"required"`
	Zonefile          string
	Type              string     `validate:"required"`
	Store             string     // xfr | map | slice | reg (defaults to "map" if not specified)
	Primaries         []PeerConf `yaml:"primaries" mapstructure:"primaries"` // upstream set, for secondary zones
	Notify            []PeerConf
	AllowNotify       []AclEntry   `yaml:"allow-notify" mapstructure:"allow-notify"`       // secondary: who may NOTIFY us (ip-spec + key｜NOKEY｜BLOCKED)
	Downstreams       []AclEntry   `yaml:"downstreams" mapstructure:"downstreams"`         // primary: who may AXFR from us (provide-xfr ACL)
	DownstreamAuth    []string     `yaml:"downstream-auth" mapstructure:"downstream-auth"` // acceptable transfer-auth mechanisms: prefix|tsig|tls-pin|tls-pkix|tls-dane|any
	OptionsStrs       []string     `yaml:"options" mapstructure:"options"`
	Options           []ZoneOption `yaml:"-" mapstructure:"-"` // Ignore during both yaml and mapstructure decoding
	Frozen            bool         // true if zone is frozen; not a config param
	Dirty             bool         // true if zone has been modified; not a config param
	UpdatePolicy      UpdatePolicyConf
	DelegationBackend string `yaml:"delegationbackend" mapstructure:"delegationbackend"` // named backend for child delegation data
	DnssecPolicy      string `yaml:"dnssecpolicy" mapstructure:"dnssecpolicy"`
	DelegationPolicy  string `yaml:"delegationpolicy" mapstructure:"delegationpolicy"`
	// OutboundSoaSerial is the per-zone override of the server-global
	// authengine.outbound-soa-serial. Empty (the default) inherits the global.
	// Set it on a TEMPLATE to give a whole class of zones a serial policy —
	// that is the intended granularity; a zone that sets it explicitly wins
	// over its template (ExpandTemplate gap-fills only unset fields, and a
	// non-empty string counts as set, so an explicit "keep" beats a template
	// "persist").
	OutboundSoaSerial string `yaml:"outbound-soa-serial,omitempty" mapstructure:"outbound-soa-serial" validate:"omitempty,oneof=keep unixtime persist"`
	// TransferSrc is the per-zone override of the server-global
	// authengine.transfer-src: the local address to bind when dialling this
	// zone's upstreams, which is what the primary's allow-transfer ACL sees,
	// and when sending its NOTIFYs, which is what a downstream's allow-notify
	// sees. Empty (the default) inherits the global. Set it on a TEMPLATE to give a
	// whole class of zones one source address -- the same granularity argument
	// as OutboundSoaSerial above, and the reason a dynamically-provisioned
	// secondary can get a source address without the API having to carry one.
	TransferSrc []string `yaml:"transfer-src,omitempty" mapstructure:"transfer-src"`
	// EffectiveDnssecPolicy / DnssecPolicyOverridden / DnssecPolicyConfigBase
	// are display-only fields populated by the list-zones handler: the policy
	// actually bound to the running zone; whether it came from a dynamic
	// `set-policy` override (rather than the config base); and, when
	// overridden, the config-base policy it overrides. Not config; not
	// serialized to YAML.
	EffectiveDnssecPolicy  string `yaml:"-"`
	DnssecPolicyOverridden bool   `yaml:"-"`
	DnssecPolicyConfigBase string `yaml:"-"`
	// AppliedPolicy / AppliedSource / AppliedAt and PolicyDetail are display-only
	// fields populated ONLY by the single-zone `zone desc` path (list-zones scoped
	// to one zone): the last-applied DNSSEC-policy record from the keystore
	// (policy name; source config|command; the applied_at timestamp) and a
	// projection of the zone's currently-bound policy's algorithm/lifetime/
	// sig-validity detail. The bulk `list-zones` path (backing `zone list`) never
	// sets these, so its output is unchanged. Not config; not serialized to YAML.
	AppliedPolicy string `yaml:"-"`
	AppliedSource string `yaml:"-"`
	AppliedAt     string `yaml:"-"`
	// AppliedError is set (to the error text) when the keystore read for the
	// applied-policy record failed, so `zone desc` can distinguish a backend
	// failure from a genuinely absent record rather than showing both as
	// "(not recorded)".
	AppliedError string            `yaml:"-"`
	PolicyDetail *DnssecPolicyView `yaml:"-"`
	// Serial visibility (display-only; not config). CurrentSerial is what we
	// advertise to our downstreams, IncomingSerial what we last received from
	// upstream. Both are free to populate — they are already on ZoneData — and
	// `zone list -v` shows them side by side.
	//
	// UpstreamSerials is populated ONLY by the single-zone `zone desc` path: it
	// costs a live SOA probe per configured primary, which is fine for one zone
	// and not for a bulk listing. Per-primary rather than one aggregate value
	// is the point — "this master says 42, that one says 5000" is the direct
	// diagnostic for the split-brain that motivated the MUST-NOT-MODIFY work,
	// and there is currently no way to see it from tdns at all.
	CurrentSerial   uint32           `yaml:"-"`
	IncomingSerial  uint32           `yaml:"-"`
	UpstreamSerials []UpstreamSerial `yaml:"-"`
	// DownstreamNotifies is the per-target NOTIFY delivery state (#528, #1007),
	// populated by the single-zone `zone desc` path from the NotifyTracker.
	DownstreamNotifies []NotifyTargetStatus `yaml:"-"`
	// EffectiveOutboundSoaSerial is the resolved outbound serial mode and where
	// it came from ("zone", "global" or "default"), so an operator can see both
	// the value and why it applies.
	EffectiveOutboundSoaSerial string `yaml:"-"`
	OutboundSoaSerialSource    string `yaml:"-"`
	// AddTransportSignalSource is where the zone's add-transport-signal comes
	// from: "zone", "global" (authengine.options), or "" when it is off. Only
	// "zone" appears in Options; "global" is never written into a zone's
	// options, so this is how a listing shows it.
	AddTransportSignalSource string `yaml:"-"`
	Template                 string `yaml:"template" mapstructure:"template"`
	// InlineTsigKey is written by the daemon in the dynamic config file only:
	// the inline TSIG key a template-driven dynamic primary was added with,
	// re-applied to the template's keyless downstreams at every expansion
	// (see ZoneData.InlineTsigKey). Never copied from a template, and
	// meaningless in the static config.
	InlineTsigKey string `yaml:"inline-tsig-key,omitempty" mapstructure:"inline-tsig-key"`
	// AllowNotifyOverride is written by the daemon in the dynamic config
	// only: the allow-notify an API client gave an API zone (zone
	// add/modify allow_notify), which replaces the template's or the zone's
	// own allow-notify (ZoneData.AllowNotifyOverride). Not read from the
	// static config, where a zone says allow-notify itself, and never copied
	// from a template. In list-dynamic, what the API client set.
	AllowNotifyOverride []AclEntry `yaml:"allow-notify-override,omitempty" mapstructure:"-"`
	// DynamicZones marks a TEMPLATE as instantiable via the dynamic-zones API
	// (zone add --type primary --template <name>). It is the per-template
	// opt-in gate: an API client can only pick among operator-blessed
	// configurations, never author one. Meaningful on templates only; never
	// copied to zones by ExpandTemplate.
	DynamicZones  bool      `yaml:"dynamiczones" mapstructure:"dynamiczones"`
	MultiSigner   string    `yaml:"multisigner" mapstructure:"multisigner"`
	Error         bool      // zone is broken and cannot be used
	ErrorType     ErrorType // "config" | "refresh" | "agent" | "DNSSEC"
	ErrorMsg      string    // reason for the error (if known)
	RefreshCount  int       // times initialLoadZone loaded the zone (0 or 1); NOT a have-data test, see ZoneData.RefreshCount
	SourceCatalog string    // if auto-configured, which catalog zone created this zone
	// ApiOwner is the zone's API owner: who may manage it over the
	// management API (api_owner.go). In the config file, a zone's own
	// setting: unset is "config", and "cert:<name>" hands the zone to that
	// certificate client; never copied from a template. In the dynamic
	// config, written by the daemon: the caller that created the zone, and
	// unset reads as "api". A catalog member records none and follows its
	// catalog zone. In listings, the zone's effective API owner.
	ApiOwner string `yaml:"api-owner,omitempty" mapstructure:"api-owner"`
	// ApiManaged marks a zone created/managed via the dynamic-zones API (zone
	// add/delete/modify). Persisted so OptApiManagedZone can be re-derived on
	// reload — a dedicated bool, not a SourceCatalog="api" sentinel.
	ApiManaged bool `yaml:"apimanaged" mapstructure:"apimanaged"`
	// PublishCadence is the minimum interval between the gate's publishes of a
	// busy zone: a change staged within it waits for the next publish, which
	// carries everything staged by then. Unset means the package default
	// (DefaultPublishCadence, 5s); a configured value below one second is
	// rejected at config load. An idle zone, a zone that is not Ready, a
	// replay, the operator's bump and an urgent transaction commit publish
	// regardless (docs/2026-09-17-publish-gate-and-transactions.md).
	PublishCadence string `yaml:"publish-cadence" mapstructure:"publish-cadence"`
	// IxfrChainMaxBytes bounds the retained outbound-IXFR delta history for
	// this zone (estimated wire bytes). 0/unset => 1 MiB default; negative =>
	// disable retention (IXFR clients always get a full transfer).
	IxfrChainMaxBytes int `yaml:"ixfr-chain-max-bytes" mapstructure:"ixfr-chain-max-bytes"`
	// NotifyRetries is how many times an unanswered NOTIFY is sent again
	// (#1007, RFC 1996 §3.6). Unset inherits authengine.notify-retries, then 5;
	// 0 sends once.
	NotifyRetries *int `yaml:"notify-retries,omitempty" mapstructure:"notify-retries"`
	// NotifyRetryInterval is the wait before the first resend, as a duration
	// ("10s"); each later resend waits twice as long. Unset inherits
	// authengine.notify-retry-interval, then 10s.
	NotifyRetryInterval string `yaml:"notify-retry-interval,omitempty" mapstructure:"notify-retry-interval"`
	// Provisioning is a display-only derived lifecycle string
	// ("pending"|"loading"|"ready"|"error") populated by the list handlers from
	// ZoneStatus + the error registry. Not config; not serialized to YAML.
	Provisioning string `yaml:"-" mapstructure:"-"`
	// Zonemd parameterises the `publish-zonemd` option. Separate from the
	// option because Options is a map[ZoneOption]bool by construction and
	// cannot carry a value; separate from the DNSSEC policy because ZONEMD is
	// not DNSSEC — an unsigned zone may publish one, and binding the
	// parameters to a policy would make it need one first.
	Zonemd ZonemdConf `yaml:"zonemd" mapstructure:"zonemd"`
}

// ZonemdConf is the per-zone ZONEMD parameter block:
//
//	zones:
//	  example.com:
//	    options: [ publish-zonemd ]
//	    zonemd:
//	      algorithms: [ 1 ]   # 1 = SHA-384 (default), 2 = SHA-512
//	      scheme: 1           # SIMPLE; the only scheme RFC 8976 defines
//
// Both fields are optional; an empty block means SIMPLE/SHA-384. Ignored
// entirely unless the zone carries the publish-zonemd option, so a leftover
// block on a zone whose option was removed is inert rather than an error.
type ZonemdConf struct {
	// Algorithms are the RFC 8976 hash algorithm codepoints to publish, one
	// apex ZONEMD RR each. Empty => [1] (SHA-384), the mandatory-to-implement
	// algorithm and the one every published ZONEMD in the wild uses.
	Algorithms []uint8 `yaml:"algorithms" mapstructure:"algorithms"`
	// Scheme is the RFC 8976 collation scheme. 0 (unset) => 1 (SIMPLE). Only
	// SIMPLE is defined, so this exists to reject a config that asks for
	// something else rather than to offer a choice.
	Scheme uint8 `yaml:"scheme" mapstructure:"scheme"`
	// WireCacheMaxBytes bounds the canonical-wire cache that lets a publish
	// re-render only the owners it changed. 0/unset =>
	// DefaultZonemdWireCacheBytes (64 MiB); negative => caching disabled.
	//
	// The budget matters because the saving and the cost both scale with zone
	// size: the zones that gain most from the cache are the ones that can least
	// afford it, and on a PQ-signed zone an RRSIG's RDATA is kilobytes rather
	// than a hundred bytes. A byte budget is self-selecting -- a small zone
	// never reaches it -- and degrades in proportion rather than at a cliff.
	//
	// PER ZONE. A server with many large zones multiplies it; this does not
	// bound the host's memory across a fleet.
	WireCacheMaxBytes int `yaml:"wire-cache-max-bytes" mapstructure:"wire-cache-max-bytes"`
	// OnVerifyFailure decides what a failed `verify-zonemd` check does:
	// "refuse" (the default) declines the zone and keeps serving what the
	// server already had, "warn" adopts it and logs.
	//
	// Refuse is the default because the point of asking for verification is to
	// find out that a zone is not what its publisher says it is, and adopting
	// it anyway answers the question without acting on it. Warn exists for the
	// rollout, where the first thing an operator needs to know is whether
	// their own primaries would have passed.
	OnVerifyFailure string `yaml:"on-verify-failure" mapstructure:"on-verify-failure"`
}

// ZONEMD verification failure modes (ZonemdConf.OnVerifyFailure).
const (
	ZonemdOnFailureRefuse = "refuse"
	ZonemdOnFailureWarn   = "warn"
)

// DnssecPolicyView is a display-only projection of the DnssecPolicy bound to a
// zone, carried in ZoneConf.PolicyDetail and populated only by the `zone desc`
// path. It holds the operator-relevant algorithm/lifetime/sig-validity fields as
// raw values (algorithm numbers, lifetimes and sig-validity in seconds); the CLI
// renderer turns them into algorithm names and human durations. Error mirrors
// DnssecPolicy.Error: non-empty means the policy failed to parse and the other
// fields may be incomplete. Not config; not serialized to YAML.
type DnssecPolicyView struct {
	Name               string
	Error              string
	Mode               string // ksk-zsk | csk
	Algorithm          uint8  // default / CSK algorithm
	KSKAlgorithm       uint8
	ZSKAlgorithm       uint8
	KSKLifetime        uint32 // seconds
	ZSKLifetime        uint32 // seconds
	CSKLifetime        uint32 // seconds
	SigValidityDefault uint32 // seconds
	SigValidityDNSKEY  uint32 // seconds
	SigValidityDS      uint32 // seconds
	// StandbyZSKs and StandbyKSKs are the policy's own standby counts; nil
	// means the global kasp count applies.
	StandbyZSKs *int
	StandbyKSKs *int
}

type TemplateConf struct {
	Name           string `validate:"required"`
	Zonefile       string
	Type           string
	Store          string
	Primary        string // upstream, for secondary zones
	Notify         []string
	OptionsStrs    []string `yaml:"options" mapstructure:"options"`
	UpdatePolicy   UpdatePolicyConf
	DnssecPolicy   string `yaml:"dnssecpolicy" mapstructure:"dnssecpolicy"`
	MultiSigner    string `yaml:"multisigner" mapstructure:"multisigner"`
	PublishCadence string `yaml:"publish-cadence" mapstructure:"publish-cadence"`
}

type UpdatePolicyConf struct {
	Child struct {
		Type    string // selfsub | self | sub | none
		RRtypes []string
		TTL     uint32 `yaml:"ttl"`
	}
	Zone struct {
		Type    string // "selfsub" | "self" | "none" (SIG(0) principals)
		RRtypes []string
		TTL     uint32 `yaml:"ttl"`
		// Tsig is the zone's TSIG grants: what each TSIG key may change in
		// this zone over RFC 2136 UPDATE. See tsig_update_policy.go.
		Tsig []TsigGrantConf `yaml:"tsig" mapstructure:"tsig"`
	}
	Validate bool
}
type UpdatePolicy struct {
	Child    UpdatePolicyDetail
	Zone     UpdatePolicyDetail
	Validate bool
	// TsigGrants is updatepolicy.zone.tsig, parsed. Empty means no TSIG key
	// may change the zone.
	TsigGrants []TsigGrant
}

type UpdatePolicyDetail struct {
	Type    string // "selfsub" | "self"
	RRtypes map[uint16]bool
	TTL     uint32
}

// DnssecPolicyRolloverConf is the YAML `rollover:` subtree (KSK automated rollover; Phase 1+).
type DnssecPolicyRolloverConf struct {
	Method             string `yaml:"method" mapstructure:"method"`
	NumDS              int    `yaml:"num-ds" mapstructure:"num-ds"`
	ParentAgent        string `yaml:"parent-agent" mapstructure:"parent-agent"`
	ConfirmInitialWait string `yaml:"confirm-initial-wait" mapstructure:"confirm-initial-wait"`
	ConfirmPollMax     string `yaml:"confirm-poll-max" mapstructure:"confirm-poll-max"`
	ConfirmTimeout     string `yaml:"confirm-timeout" mapstructure:"confirm-timeout"`
	DsyncRequired      *bool  `yaml:"dsync-required" mapstructure:"dsync-required"`

	// Softfail state machine (rollover-overhaul). DsPublishDelay is
	// the primary new timing knob: parent's expected publication
	// cadence between "we sent UPDATE, got NOERROR" and "DS RRset
	// observable on the parent." Defaults derive from this for
	// healthy direct-publish parents (5m) up to batched registries
	// (1h, 24h). MaxAttemptsBeforeBackoff is the size of the initial
	// flurry; SoftfailDelay is the long-term-mode probe interval.
	DsPublishDelay           string `yaml:"ds-publish-delay" mapstructure:"ds-publish-delay"`
	MaxAttemptsBeforeBackoff int    `yaml:"max-attempts-before-backoff" mapstructure:"max-attempts-before-backoff"`
	SoftfailDelay            string `yaml:"softfail-delay" mapstructure:"softfail-delay"`

	// DsyncSchemePreference controls which DSYNC scheme(s) the rollover
	// engine attempts when pushing DS to the parent. Values:
	//   - "auto" (default): single advertised scheme is used; if the
	//     parent advertises both UPDATE and NOTIFY for CDS, both are
	//     dispatched in parallel and any wire-level NOERROR wins.
	//   - "prefer-update", "prefer-notify": single-scheme behavior on
	//     a both-advertising parent, falling through to the only
	//     advertised scheme on a one-advertising parent.
	//   - "force-update", "force-notify": only the named scheme is
	//     attempted; if the parent does not advertise it, the engine
	//     halts in child-config:waiting-for-parent until the parent
	//     starts advertising it.
	DsyncSchemePreference string `yaml:"dsync-scheme-preference" mapstructure:"dsync-scheme-preference"`

	// ParentCdsPollEstimate is an operator estimate of how long the
	// parent waits between "child published CDS at apex" and "parent's
	// DS RRset reflects the new CDS." Used by the E10 cache-flush
	// invariant check when NOTIFY is the only viable scheme: in that
	// case, parent_prop bundles a child-NOTIFY-to-parent-fetch hop on
	// top of the standard DS UPDATE timeline, so ds-publish-delay alone
	// understates the lead-time budget.
	//
	// Default 1m. Generalized NOTIFY exists to make parent CDS fetches
	// near-instant; parents that batch CDS polls should set a larger
	// value here.
	ParentCdsPollEstimate string `yaml:"parent-cds-poll-estimate" mapstructure:"parent-cds-poll-estimate"`

	// StandbyTime is the operator-configured pause between when a key
	// reaches the genuine "standby" state (propagation complete, ready
	// for AtomicRollover) and when the engine actually fires the
	// rollover. Default 1m. Production deployments may want 15m or
	// longer for operator observability — gives the operator a window
	// to abort the natural-cadence rollover if something looks wrong
	// post-publish.
	//
	// auto-rollover asap explicitly bypasses this pause: an operator
	// running asap is overriding the natural cadence, and the pause
	// is part of that natural cadence. asap fires AtomicRollover at
	// max(standby_at, now), not at standby_at + standby_time.
	StandbyTime string `yaml:"standby-time" mapstructure:"standby-time"`
}

// DnssecPolicyTtlsConf is the YAML `ttls:` subtree under a DNSSEC policy.
type DnssecPolicyTtlsConf struct {
	DNSKEY    string `yaml:"dnskey" mapstructure:"dnskey"`
	MaxServed string `yaml:"max-served" mapstructure:"max-served"`
	// ParentDS is an optional override for the parent's DS RRset TTL when
	// the engine cannot observe it (parent unreachable at zone init,
	// testbed determinism, registries that gate DS queries). Used by the
	// E10 cache-flush invariant check: (N − 1) × KSK.Lifetime ≥
	// retirement_period + parent_prop + DS_TTL. When unset, the engine
	// defers E10 validation until the first successful
	// QueryParentAgentDS observation supplies the live TTL.
	ParentDS string `yaml:"parent-ds" mapstructure:"parent-ds"`
	// DS is the fallback TTL for DS RRsets this zone publishes at its
	// children's secure delegations when the child has not expressed a
	// TTL (CDS / DNS UPDATE). Child-driven TTLs are never overridden.
	DS string `yaml:"ds" mapstructure:"ds"`
}

// DnssecPolicySigValidityConf is the YAML `sigvalidity:` subtree.
type DnssecPolicySigValidityConf struct {
	Default string `yaml:"default" mapstructure:"default"`
	Dnskey  string `yaml:"dnskey" mapstructure:"dnskey"`
	Ds      string `yaml:"ds" mapstructure:"ds"`
}

// DnssecPolicyClampingConf is the YAML `clamping:` subtree under a DNSSEC policy.
type DnssecPolicyClampingConf struct {
	Enabled bool   `yaml:"enabled" mapstructure:"enabled"`
	Margin  string `yaml:"margin" mapstructure:"margin"`
}

// DnssecPolicyConf should match the configuration
type DnssecPolicyConf struct {
	Name string
	// Template, if set, names an entry in dnssec.templates: whose fields are
	// deep-merged into this policy to fill any gaps (this policy's own values
	// win). Never copied from the template itself.
	Template  string `yaml:"template" mapstructure:"template"`
	Algorithm string
	Mode      string `yaml:"mode" mapstructure:"mode"`

	KSK struct {
		Lifetime  string
		Algorithm string `yaml:"algorithm" mapstructure:"algorithm"`
	}
	ZSK struct {
		Lifetime  string
		Algorithm string `yaml:"algorithm" mapstructure:"algorithm"`
	}
	CSK struct {
		Lifetime string
	}

	SigValidity DnssecPolicySigValidityConf `yaml:"sigvalidity" mapstructure:"sigvalidity"`

	Rollover DnssecPolicyRolloverConf `yaml:"rollover" mapstructure:"rollover"`
	Ttls     DnssecPolicyTtlsConf     `yaml:"ttls" mapstructure:"ttls"`
	Clamping DnssecPolicyClampingConf `yaml:"clamping" mapstructure:"clamping"`

	// Cds: false stops the DS engine publishing a CDS the zone does not serve
	// yet. Unset means true. A pointer so a template can fill it and an
	// explicit false survives the merge.
	Cds *bool `yaml:"cds" mapstructure:"cds"`

	// Cdnskey: false publishes the CDS alone, without the CDNSKEY that goes
	// with it (#753). Unset means true. A pointer for the same reason as Cds.
	Cdnskey *bool `yaml:"cdnskey" mapstructure:"cdnskey"`

	// StandbyZSKs and StandbyKSKs are how many standby keys of each role a
	// zone bound to this policy keeps. Unset leaves the global count to
	// apply (dnssec.kasp standby-zsk-count and standby-ksk-count, with
	// their defaults); 0 keeps none. Pointers for the same reason as Cds:
	// a template can fill one, and an explicit 0 survives the merge.
	StandbyZSKs *int `yaml:"standby-zsks" mapstructure:"standby-zsks"`
	StandbyKSKs *int `yaml:"standby-ksks" mapstructure:"standby-ksks"`
}

type KeyLifetime struct {
	Lifetime uint32
}

// PolicySigValidity holds resolved RRSIG validity periods (seconds).
type PolicySigValidity struct {
	Default uint32
	DNSKEY  uint32
	DS      uint32
}

// DnssecPolicy is what is actually used; it is created from the corresponding DnssecPolicyConf
type DnssecPolicy struct {
	Name string

	// Error is empty for a healthy policy. When non-empty, the policy was
	// defined in config but rejected during parse (unknown algorithm, bad
	// lifetime, disallowed KSK/ZSK split, etc.) — the remaining fields may
	// be incomplete and the policy must not be used for signing. A broken
	// policy is still kept in Internal.DnssecPolicies (with Name + Error set)
	// so it is visible to the operator and so zones referencing it can be
	// quarantined with a clear reason.
	Error string

	Algorithm    uint8 // default / CSK algorithm
	KSKAlgorithm uint8
	ZSKAlgorithm uint8
	Mode         string

	KSK KeyLifetime
	ZSK KeyLifetime
	CSK KeyLifetime

	SigValidity PolicySigValidity

	Rollover RolloverPolicy
	TTLS     DnssecPolicyTTLS
	Clamping ClampingPolicy

	// SuppressCDS is `cds: false`. It suppresses only the DS engine's own
	// publishing of a CDS the zone does not serve; a CDS the zone serves is
	// still followed, and a parentsync zone publishes regardless
	// (cdsAlwaysPublishedLocked).
	SuppressCDS bool

	// SuppressCDNSKEY is `cdnskey: false`: every CDS the DS engine publishes
	// goes out alone, for a parent known to read only CDS (RFC 7344 §4).
	SuppressCDNSKEY bool

	// StandbyZSKs and StandbyKSKs are the policy's own standby counts per
	// role (standby-zsks, standby-ksks); nil means the global kasp count
	// applies. Read through StandbyCount, or Config.StandbyKeyCount for the
	// count with the fallback applied.
	StandbyZSKs *int
	StandbyKSKs *int

	// suppressLoadWarnings is set by ParseDnssecPolicyConfQuiet so
	// CLI tools that re-parse a daemon's policy don't duplicate the
	// daemon's startup log lines. Internal flag — not serialized,
	// not part of the policy semantics.
	suppressLoadWarnings bool
}

// DnssecPolicyTTLS holds steady-state TTL hints from policy (seconds). Zero means unset.
type DnssecPolicyTTLS struct {
	DNSKEY uint32
	// MaxServed is a steady-state ceiling on the TTL of every RRset served
	// by this zone. When non-zero, SignRRset clamps Header().Ttl down to
	// min(operator_ttl, MaxServed) regardless of rollover proximity. Use
	// to enforce low TTLs on zones whose source data has high TTLs that
	// the operator can't directly edit (e.g. inbound zone transfers).
	// Zero means no ceiling. Validation: must be >= 60s when set.
	MaxServed uint32
	// ParentDS is the operator-provided override for the parent's DS RRset
	// TTL. Zero means "observe at runtime" — the engine queries the parent
	// agent and stores the observed TTL on zd.ParentDSTTLObserved. Used by
	// the E10 invariant check.
	ParentDS uint32
	// DS is the fallback TTL for child DS RRsets when the child has not
	// expressed a TTL. Zero means no fallback (TTL may remain 0 until set
	// elsewhere). Bounds sigvalidity.ds at config-load time.
	DS uint32
}

type Ixfr struct {
	FromSerial uint32
	ToSerial   uint32
	// FromSOA/ToSOA are the bracketing SOA RRs for this difference sequence,
	// stored as full RRs because SOA RDATA (timers/MNAME) may change between
	// serials — rewriting the current SOA's serial would not reproduce them.
	FromSOA *dns.SOA
	ToSOA   *dns.SOA
	Removed []core.RRset
	Added   []core.RRset
	// EstBytes is the estimated wire size of this link (RRs + bracket SOAs),
	// used for the byte-bounded chain trim.
	EstBytes int
}

type OwnerData struct {
	Name    string
	RRtypes *RRTypeStore

	// NSEC holds this owner's denial-of-existence record and its signature,
	// as a property rather than as an RRset inside RRtypes.
	//
	// It is derived data: the signer computes it from the shape of the zone,
	// and nothing outside the signer may author it. RRSIGs are already held
	// this way -- as a field on the RRset they cover -- and the placement is
	// what keeps two whole classes of bug unrepresentable:
	//
	//   - a name whose last real RRset is deleted has nothing left in RRtypes,
	//     so it stops existing, instead of lingering for ever with only its own
	//     NSEC to keep it alive and the chain asserting that it exists;
	//
	//   - the delta journal flattens rrset.RRs from the owner's RRtypes, so a
	//     regenerated NSEC cannot be recorded there as though an operator had
	//     written it, and cannot then be replayed or reported as a conflict
	//     against a zone file.
	//
	// It is emitted to the wire like any other record: zone file, AXFR, IXFR
	// and the ZONEMD digest all include it. See
	// docs/2026-08-22-nsec-chain-correctness.md §3.
	NSEC core.RRset
}

type ChildDelegationData struct {
	DelHasChanged    bool      // When returned from a scanner, this indicates that a change has been detected
	ParentSerial     uint32    // The parent serial that this data was correct for
	Timestamp        time.Time // Time at which this data was fetched
	ChildName        string
	RRsets           map[string]map[uint16]core.RRset // map[ownername]map[rrtype]RRset
	NS_rrs           []dns.RR
	A_glue           []dns.RR
	A_glue_rrsigs    []dns.RR
	AAAA_glue        []dns.RR
	AAAA_glue_rrsigs []dns.RR
	NS_rrset         *core.RRset
	DS_rrset         *core.RRset
	A_rrsets         []*core.RRset
	AAAA_rrsets      []*core.RRset
}

type DelegationSyncStatus struct {
	ZoneName      string
	Parent        string // use zd.Parent instead
	Time          time.Time
	InSync        bool
	Status        string
	Msg           string
	Rcode         uint8
	Adds          []dns.RR `json:"-"`
	Removes       []dns.RR `json:"-"`
	NsAdds        []dns.RR `json:"-"`
	NsRemoves     []dns.RR `json:"-"`
	AAdds         []dns.RR `json:"-"`
	ARemoves      []dns.RR `json:"-"`
	AAAAAdds      []dns.RR `json:"-"`
	AAAARemoves   []dns.RR `json:"-"`
	DNSKEYAdds    []dns.RR `json:"-"`
	DNSKEYRemoves []dns.RR `json:"-"`
	DSAdds        []dns.RR `json:"-"`
	DSRemoves     []dns.RR `json:"-"`
	// NewDSKnown reports whether NewDS is an answer. An empty NewDS means
	// "withdraw the DS" when this is set and "no opinion about DS" when it is
	// not; the two are opposite instructions that look identical as a nil
	// slice, so the flag travels with the field and must be read first.
	NewDSKnown bool `json:"-"`
	// Unread names what the analysis asked the parent (or the keystore) and
	// got no answer to: "<ns> A", "<ns> AAAA", "DS", "DS intent"; or the
	// zone's own glue that could not be read: "<ns> A (child)". InSync says
	// nothing about those, so an analysis with Unread set must not be taken as
	// the parent in step. Deliberate absences of opinion -- a rollover owning
	// the DS, keys tdns does not manage -- are not reads and are not listed.
	Unread []string `json:",omitempty"`
	// dsCompared says the analysis compared the parent's DS with the zone's
	// (AnalyseZoneDelegation), where it was asked to: not while a rollover
	// owns the DS. Only such a compare may say the parent holds all a stored
	// difference assumes (noteDelegationSyncInStep). Unread says whether the
	// DS read itself succeeded.
	dsCompared   bool
	Error        bool
	ErrorMsg     string
	UpdateResult UpdateResult // Experimental
	// Scheme is the scheme an explicit sync sent the change by ("UPDATE",
	// "NOTIFY", "API"), or, when every scheme failed, the last one tried;
	// UpdateResult is then that scheme's answer. NothingSent: not in sync,
	// and no scheme could carry the change, so there is nothing to retry it
	// through (runExplicitSyncWith); Msg says why, one line per scheme.
	Scheme      string `json:",omitempty"`
	NothingSent bool   `json:",omitempty"`
	// Complete new delegation data for replace mode
	NewNS   []dns.RR `json:"-"`
	NewA    []dns.RR `json:"-"`
	NewAAAA []dns.RR `json:"-"`
	NewDS   []dns.RR `json:"-"`
	// String representations for JSON serialization (populated by ToStrings())
	NsAddsStr      []string `json:"NsAdds,omitempty"`
	NsRemovesStr   []string `json:"NsRemoves,omitempty"`
	AAddsStr       []string `json:"AAdds,omitempty"`
	ARemovesStr    []string `json:"ARemoves,omitempty"`
	AAAAAddsStr    []string `json:"AAAAAdds,omitempty"`
	AAAARemovesStr []string `json:"AAAARemoves,omitempty"`
	DSAddsStr      []string `json:"DSAdds,omitempty"`
	DSRemovesStr   []string `json:"DSRemoves,omitempty"`
}

// Complete reports whether the analysis read everything it asked for. An
// incomplete analysis may report InSync while the parent holds what it could
// not read, so a caller that acts on InSync -- ending a retry, clearing an owed
// sync -- must check this first.
func (dss DelegationSyncStatus) Complete() bool {
	return len(dss.Unread) == 0
}

func (dss *DelegationSyncStatus) ToStrings() {
	dss.NsAddsStr = rrsToStrings(dss.NsAdds)
	dss.NsRemovesStr = rrsToStrings(dss.NsRemoves)
	dss.AAddsStr = rrsToStrings(dss.AAdds)
	dss.ARemovesStr = rrsToStrings(dss.ARemoves)
	dss.AAAAAddsStr = rrsToStrings(dss.AAAAAdds)
	dss.AAAARemovesStr = rrsToStrings(dss.AAAARemoves)
	dss.DSAddsStr = rrsToStrings(dss.DSAdds)
	dss.DSRemovesStr = rrsToStrings(dss.DSRemoves)
}

func rrsToStrings(rrs []dns.RR) []string {
	if len(rrs) == 0 {
		return nil
	}
	out := make([]string, len(rrs))
	for i, rr := range rrs {
		out[i] = rr.String()
	}
	return out
}

// UpstreamSerial is one primary's answer to a live SOA probe, for `zone desc`.
// Err carries the probe failure (unreachable, REFUSED, TSIG mismatch, ...) so a
// primary that cannot be reached is shown as such rather than silently omitted
// — an unreachable master is itself diagnostic.
type UpstreamSerial struct {
	Addr   string
	Serial uint32
	Err    string
	// Warning is set when the probe took this primary's TLSA record without
	// DNSSEC validation (tls-auth: dane in lab mode): TLSANotValidatedWarning.
	Warning string `json:",omitempty"`
}

type ZoneRefresher struct {
	Name           string
	ZoneType       ZoneType   // primary | secondary
	PrimariesConf  []PeerConf // as-written; copied to zd.PrimariesConf on merge
	Primaries      []PeerConf // resolved; copied to zd.Upstreams on merge
	Notify         []PeerConf
	AllowNotify    []AclEntry // copied to zd.AllowNotify on merge
	Downstreams    []AclEntry // copied to zd.Downstreams on merge
	DownstreamAuth []string   // copied to zd.DownstreamAuth on merge (config-bearing only)
	// ConfigUpdate marks a config-bearing refresher (from ParseZones /
	// LoadDynamicZoneFiles) as opposed to a NOTIFY/refresh-only trigger. On reload
	// it lets the merge assign Notify/AllowNotify/Downstreams even when they are
	// nil/empty, so a config that REMOVES an ACL actually clears it (empty
	// downstreams => deny, empty allow-notify => primaries) instead of keeping
	// stale permissions.
	ConfigUpdate bool
	// AllowNotifyOverride carries an API zone's own allow-notify to the
	// zone (zd.AllowNotifyOverride) wherever AllowNotify is copied: always
	// for a new zone, and only from a config-bearing refresher for an
	// existing one.
	AllowNotifyOverride []AclEntry
	// UpdatePolicySet marks a refresher whose UpdatePolicy is the zone's
	// activated policy (ParseZones, a persisted dynamic primary), which then
	// replaces the zone's even when it is empty. ConfigUpdate cannot mean
	// this: a refresher can be config-bearing and carry no policy at all.
	UpdatePolicySet bool
	ZoneStore       ZoneStore // 1=xfr, 2=map
	Zonefile        string
	// Template propagates the config-template name of a dynamic zone to the
	// ZoneData built by the RefreshEngine (copied to zd.Template), so a later
	// persist re-serializes it. Empty for template-less zones.
	Template string
	// InlineTsigKey propagates a template-driven dynamic primary's inline
	// TSIG key name to the ZoneData built by the RefreshEngine.
	InlineTsigKey string
	// ApiOwner and SourceCatalog carry a persisted dynamic zone's API owner
	// and, for a catalog member, the catalog zone that created it, to the
	// ZoneData the RefreshEngine builds. Without SourceCatalog there, the
	// next rewrite of the dynamic config would drop the member's catalog,
	// and the restart after that would load it as neither a member nor an
	// API zone.
	ApiOwner      string
	SourceCatalog string
	// TemplateWarning, when set, is recorded on the zone the RefreshEngine
	// builds as a TemplateWarning: a persisted template-driven zone whose
	// template could not be expanded at boot still loads (without the
	// template's outbound settings), and this is how that reaches its status.
	TemplateWarning string
	// PublishCadence, when non-zero, sets the zone's minimum snapshot publish
	// interval (zd.publishCadence). Carried parsed so the RefreshEngine does
	// not re-parse; zero means "leave the zone's default".
	PublishCadence   time.Duration
	Options          map[ZoneOption]bool
	Edns0Options     *edns0.MsgOptions
	UpdatePolicy     UpdatePolicy
	DelegationPolicy *DelegationPolicy
	DnssecPolicy     string
	// OutboundSoaSerial carries the per-zone outbound serial mode to the
	// RefreshEngine (copied to zd.OutboundSoaSerial on merge). Empty means
	// "inherit the server-global setting" and is a valid, self-consistent
	// value, so it is always copied — no "only if non-empty" guard.
	OutboundSoaSerial string
	// TransferSrc carries the per-zone outbound-transfer source to the
	// RefreshEngine (copied to zd.TransferSrc on merge). Empty inherits.
	TransferSrc []string
	// NotifyRetries and NotifyRetryInterval carry the zone's own NOTIFY
	// resend settings (zoneNotifyRetrySettings), copied to the ZoneData by a
	// config-bearing refresher. nil and zero inherit the server's.
	NotifyRetries       *int
	NotifyRetryInterval time.Duration
	MultiSigner         string
	Force               bool // force refresh, ignoring SOA serial
	Wait                bool // wait for refresh to complete before responding
	Response            chan RefresherResponse
}

type RefresherResponse struct {
	Time     time.Time
	Zone     string
	Msg      string
	Error    bool
	ErrorMsg string
}

type ValidatorRequest struct {
	Qname    string
	RRset    *core.RRset
	Response chan ValidatorResponse
}

type ValidatorResponse struct {
	Validated bool
	Msg       string
}

type Sig0StoreT struct {
	Map *core.ConcurrentMap[string, Sig0Key]
	// mu and gen order a cache fill against a truststore change that commits
	// while the fill's database read is in flight: see fillIfCurrent.
	mu  sync.Mutex
	gen uint64
}

type Sig0Key struct {
	Name            string
	State           string
	Keyid           uint16
	Algorithm       string
	Creator         string
	Validated       bool   // has this key been validated
	PublishedInDNS  bool   // is this key published in DNS (as a KEY RR)
	DnssecValidated bool   // has this key been DNSSEC validated
	Trusted         bool   // is this key trusted
	Source          string // "dns" | "file" | "keystore" | "child-update"
	PrivateKey      string //
	Key             dns.KEY
	Keystr          string
	// JWK is set instead of PrivateKey by "export --format jwk".
	JWK string `json:"jwk,omitempty"`
	// ValidationFailed: the parent's automatic verification of this child key
	// ran out of attempts (TriggerChildKeyVerification). Distinct from
	// !Validated, which also covers "verification in progress". Reported as
	// KEY_VALIDATION_FAILED(8) / EDE KEY-VALIDATION-FAILED; ValidationError
	// carries the last reason for the operator and the KeyState EXTRA-TEXT.
	ValidationFailed bool
	ValidationError  string
	// LastInception is the SIG(0) inception of the most recent UPDATE the
	// receiver accepted signed by this key, zero when none has been recorded.
	// An UPDATE signed by the key with an earlier inception is a replay and
	// is answered BADTIME (draft-ietf-dnsop-delegation-mgmt-via-ddns-03
	// §"Replay"). Persisted in Sig0TrustStore.last_inception, so it survives
	// a restart.
	LastInception uint32 `json:",omitempty"`
	// Method is how a trusted child key came to be trusted: at-apex, via-ns
	// or unsigned (the bootstrap methods of
	// draft-ietf-dnsop-delegation-mgmt-via-ddns-03 §"Bootstrapping the
	// Child's Key"), manual (an operator), rollover (an UPDATE signed by the
	// child's trusted key), file or keystore. Empty for a key that is not
	// trusted yet, or trusted before the method was recorded.
	Method string `json:",omitempty"`
	// ApiOwner is set in keystore listings only: the API owner of the zone
	// the key belongs to, or "-" when that zone is not served here.
	ApiOwner string `json:",omitempty"`
}

type DnssecKey struct {
	Name                   string
	State                  string
	Keyid                  uint16
	Flags                  uint16
	Algorithm              string
	Creator                string
	PrivateKey             string //
	Key                    dns.DNSKEY
	Keystr                 string
	PropagationConfirmed   bool      // True when all remote providers confirmed this key
	PropagationConfirmedAt time.Time // When propagation was confirmed (zero if not confirmed)
	// The mechanism columns beside the state (KeyRowFlags). DS nil is unknown.
	Pub  bool
	Sign bool
	DS   *bool
	// JWK is set instead of PrivateKey by "export --format jwk".
	JWK string `json:"jwk,omitempty"`
	// ApiOwner is set in keystore listings only, as for Sig0Key.
	ApiOwner string `json:",omitempty"`
}

type DelegationSyncRequest struct {
	Command      string
	ZoneName     string
	ZoneData     *ZoneData
	SyncStatus   DelegationSyncStatus
	OldDnskeys   *core.RRset
	NewDnskeys   *core.RRset
	MsignerGroup *core.RRset
	Response     chan DelegationSyncStatus // used for API-based requests
	// Attempt counts re-enqueues of a DELEGATION-SYNC-SETUP whose SIG(0)
	// bootstrap was deferred because the parent's SVCB advertisement could not
	// be looked up (errBootstrapAdvertisementLookup), and re-runs of a compare
	// with the parent that failed (EXPLICIT-SYNC-DELEGATION,
	// REFRESH-SYNC-DELEGATION, PROXY-UPDATE-SETUP; nextDelegationSyncRetry).
	// Zero on the first try.
	Attempt int
	// FailedAt is when the sync this request retries failed. Zero on the first
	// try.
	FailedAt time.Time
	// ReBootstrapRound counts re-enqueues of a DELEGATION-SYNC-SETUP after the
	// parent reported the key's validation failed (errBootstrapValidationFailed),
	// up to childReBootstrapRounds. Zero on the first try.
	ReBootstrapRound int
	// ProxyAnalysis is set for PROXY-SYNC: the changed-dimension set the proxy
	// NOTIFY action keys on (parentsync-proxy).
	ProxyAnalysis *ProxyDelegationAnalysis
	// SignalTypes is set for SIGNALS-EDITED: the apex RR types (CDS, CDNSKEY,
	// CSYNC) an operator's update changed.
	SignalTypes []uint16
	// DSSync is set for SYNC-DS: the KSK rollover engine asking for its
	// target's DS set to be delivered to the parent (delsync_ds.go). The
	// answer goes to DSResponse, a channel with room for it, which the engine
	// waits on.
	DSSync     *DSSyncRequest
	DSResponse chan DSSyncResponse
}

type BumperData struct {
	Zone   string
	Result chan BumperResponse
}

type BumperResponse struct {
	Time      time.Time
	Zone      string
	Msg       string
	OldSerial uint32
	NewSerial uint32
	Error     bool
	ErrorMsg  string
	Status    bool
}

// A Signer is a struct where we keep track of the signer name and keyid
// for a DNS UPDATE message.
type Sig0UpdateSigner struct {
	Name  string // from the SIG
	KeyId uint16 // from the SIG
	// Sig is the specific *dns.SIG RR this signer was discovered
	// from. Verification must use this signature, not whatever was
	// last parsed in the outer loop — multi-signature UPDATEs would
	// otherwise classify against the wrong SIG.
	Sig       *dns.SIG
	Sig0Key   *Sig0Key // a key that matches the signer name and keyid
	Validated bool     // true if this key validated the update
	// ReBootstrapTooSoon is how long is left of the parent's re-bootstrap
	// cooldown when this signer's update was a re-bootstrap refused for it
	// alone (reBootstrapDecision); zero otherwise.
	ReBootstrapTooSoon time.Duration
	// BootstrapQueued: this signer's update is a bootstrap UPDATE re-sent
	// for a key that is already queued for validation (reBootstrapDecision).
	// It is answered NOERROR. It neither replaces the stored key nor starts
	// another verification; its signature's inception is recorded as the
	// key's last accepted one, and a DEL ANY KEY it carries is kept
	// (BootstrapQueuedDel).
	BootstrapQueued bool
	// BootstrapQueuedDel: that re-sent bootstrap UPDATE carries the DEL ANY
	// KEY of the ceremony, which the responder keeps on the queued key's row
	// for its promotion (KeyDB.keepQueuedKeyDel).
	BootstrapQueuedDel bool
}

// The UpdateStatus is used to track the evolving status of
// a received DNS UPDATE as it passes through the validation
// and approval processes.

type UpdateStatus struct {
	Zone string // zone that the update applies to
	// ChildZone is the child delegation a delegation-management UPDATE is
	// for (CHILD-UPDATE, TRUSTSTORE-UPDATE, NULL-UPDATE), set when the update
	// is classified. Empty for any other update. Check 5 of
	// draft-ietf-dnsop-delegation-mgmt-via-ddns-03 §"Processing the UPDATE in
	// the UPDATE Receiver" compares the signer's name with it.
	ChildZone string
	// KeyAndDelegationMixed: the update carries both KEY records and
	// delegation records of ChildZone. The draft makes that a format error
	// (check 1): an UPDATE changes the delegation or the KEY RRset, never both.
	KeyAndDelegationMixed bool
	// AcceptedKeyName, AcceptedKeyid and AcceptedInception name the SIG(0)
	// key under which a delegation-management UPDATE was accepted and the
	// inception of its signature: what the receiver remembers per key for the
	// replay rule (§"Replay"). Set when the update is approved. The
	// ZoneUpdater carries the inception into the row of a key it stores,
	// which matters for a bootstrap UPDATE, whose key has no row before it.
	AcceptedKeyName       string
	AcceptedKeyid         uint16
	AcceptedInception     uint32
	Type                  string             // auth | child
	Data                  string             // auth | delegation | key
	ValidatorKey          *Sig0Key           // key that validated the update
	Signers               []Sig0UpdateSigner // possible validators
	SignerName            string             // name of the key that signed the update
	SignatureType         string             // by-trusted | by-known | self-signed
	ValidationRcode       uint8              // Rcode from the validation process
	Validated             bool               // true if the update has passed validation
	ValidatedByTrustedKey bool               // true if the update has passed validation by a trusted key
	SafetyChecked         bool               // true if the update has been safety checked
	PolicyChecked         bool               // true if the update has been policy checked
	Approved              bool               // true if the update has been approved
	// RejectionEDE is the specific EDE code that describes why the
	// update was rejected, set by ApproveUpdate (or by ValidateUpdate
	// for the validation-failure paths). The responder reads this
	// when constructing the wire response and attaches the EDE so the
	// child operator can diagnose without parent-side log access.
	// Zero means "no specific reason recorded."
	RejectionEDE uint16
	// RejectionEDEText replaces the code's standard EXTRA-TEXT when it says
	// more, such as how long to wait. Empty gives the standard text.
	RejectionEDEText string
	// SourceAddr is the IP address the UPDATE came from, without the port,
	// for the per-source rate limit on bootstrap UPDATEs. Empty when the
	// transport gives none.
	SourceAddr string
	// BootstrapQueued: a bootstrap UPDATE for a key that is already queued
	// for validation (Sig0UpdateSigner.BootstrapQueued). The responder
	// answers it NOERROR itself and hands nothing to the ZoneUpdater; it
	// records the signature's inception and keeps a DEL ANY KEY.
	BootstrapQueued bool
	Msg             string
	Error           bool
	ErrorMsg        string
	Status          bool
}

type NotifyStatus struct {
	Zone          string // zone that the update applies to
	ChildZone     string // zone that the update applies to
	Type          uint16 // CDS | CSYNC | DNSKEY | DELEG
	ScanStatus    string // "ok" | "changed" | "failed"
	SafetyChecked bool   // true if the update has been safety checked
	PolicyChecked bool   // true if the update has been policy checked
	Approved      bool   // true if the update has been approved
	Msg           string
	Error         bool
	ErrorMsg      string
	Status        bool
}

// Migrating all DB access to own interface to be able to have local receiver functions.
type PrivateKeyCache struct {
	// K, CS and RR are interfaces and MUST NOT cross the API boundary.
	//
	// json.Marshal writes an ed25519.PrivateKey (a []byte) as a base64
	// string; on the way back in, that string decodes happily into the
	// empty interface crypto.PrivateKey but FAILS against the non-empty
	// crypto.Signer, aborting the decode partway through. The server used
	// to log that error and carry on, leaving K holding a plain string —
	// which then reached x509.MarshalPKCS8PrivateKey and produced the
	// misleading "pkcs8: codec does not support this key/OID".
	//
	// The wire form carries PrivateKey (base64) + DnskeyRR/KeyRR, which is
	// everything the server needs to rebuild the key locally.
	K crypto.PrivateKey `json:"-"`
	// PrivateKey is the BIND single-field base64. Kept for existing callers,
	// but do NOT rely on it across the API: it is empty for RSA, whose BIND
	// format has eight fields and no "PrivateKey:" line. Use PrivateKeyPEM.
	PrivateKey string
	// PrivateKeyPEM is the PKCS#8 PEM encoding and is what the server rebuilds
	// the key from. Algorithm-agnostic: works for RSA, ECDSA, Ed25519 and the
	// registered PQ algorithms alike.
	PrivateKeyPEM string
	CS            crypto.Signer `json:"-"`
	RR            dns.RR        `json:"-"`
	KeyType       uint16
	Algorithm     uint8
	KeyId         uint16
	KeyRR         dns.KEY
	DnskeyRR      dns.DNSKEY
}

type Sig0ActiveKeys struct {
	Keys []*PrivateKeyCache
}

type DnssecKeys struct {
	KSKs []*PrivateKeyCache
	ZSKs []*PrivateKeyCache
}

type KeyDB struct {
	DB     *sql.DB
	DBFile string // sqlite file path, recorded by NewKeyDB; empty in memory
	mu     sync.Mutex
	// txCond wakes Begin waiters when Commit/Rollback clears Ctx. Initialized
	// in openKeyDB, which NewKeyDB and NewKeyDBInMemory both call, and by
	// Begin on a KeyDB made without them; L is &mu.
	txCond *sync.Cond
	// Sig0Cache   map[string]*Sig0KeyCache
	KeystoreSig0Cache map[string]*Sig0ActiveKeys
	// sig0CacheMu guards every read/write/delete of KeystoreSig0Cache. The cache
	// is filled by GetSig0Keys and dropped by invalidateSig0Cache (and the
	// Sig0KeyMgmt / bulk / API post-commit paths that call it).
	sig0CacheMu sync.RWMutex
	// sig0CacheGen counts invalidations; guarded by sig0CacheMu. GetSig0Keys
	// stores what it read only if no invalidation ran while it read: a read
	// that saw the rows before a commit would otherwise put them back after
	// that commit's invalidation, and keep a retired key active until restart.
	sig0CacheGen        uint64
	TruststoreSig0Cache *Sig0StoreT // was *Sig0StoreT
	Ctx                 string
	UpdateQ             chan UpdateRequest
	// sig0Rollovers holds the zones (canonical names) with a SIG(0) rollover
	// running, so a second one is refused. On the KeyDB, not the ZoneData: a
	// dynamic zone change replaces the ZoneData but keeps the keystore.
	sig0RolloverMu sync.Mutex
	sig0Rollovers  map[string]bool
	// DSEngineQ is the DS engine's request queue (ds_engine.go). The engine owns
	// the CDS RRset of the zones whose keys this keystore holds.
	DSEngineQ chan DSEngineRequest
	// dsDirty holds the zones whose KSK set changed since the DS engine last
	// looked, and dsWakeCh wakes it; see dsEngineKeysChanged. Both guarded by
	// dsDirtyMu.
	dsDirtyMu sync.Mutex
	dsDirty   map[string]*ZoneData
	dsWakeCh  chan struct{}
	// dsSyncPending holds the zones whose EXPLICIT-SYNC-DELEGATION the DS engine
	// could not queue, and dsSettingNoted the zones it has logged an ignored
	// `cds: false` for; see followKeysWithCDS. Touched only on the DS engine's
	// goroutine.
	dsSyncPending  map[string]*ZoneData
	dsSettingNoted map[string]bool
	// options holds the parsed DnsEngine auth options. It is read on the hot
	// query path (QueryResponder, per request) and replaced wholesale on config
	// reload, so it is stored behind an atomic.Pointer for lock-free reads and a
	// race-free swap. Access via AuthOption()/SetOptions(), never directly.
	options atomic.Pointer[map[AuthOption]string]
	// outboundSoaSerial is the resolved mode for outbound SOA serials:
	// OutboundSoaSerialKeep / OutboundSoaSerialUnixtime / OutboundSoaSerialPersist.
	// Sourced from DnsEngineConf.OutboundSoaSerial at parse, defaulted to
	// OutboundSoaSerialKeep if unset.
	//
	// Behind an atomic.Pointer for the same reason as options above: written
	// wholesale by config reload, read from zone-serving goroutines. Access via
	// OutboundSoaSerialMode()/SetOutboundSoaSerial(), never directly.
	outboundSoaSerial atomic.Pointer[string]
	// transferSrc is the server-global source address list for outbound zone
	// transfers and NOTIFYs (authengine.transfer-src). Per-zone
	// ZoneData.TransferSrc wins;
	// see zd.EffectiveTransferSrc(). Same reload-vs-read exposure as the two
	// above; access via TransferSrcList()/SetTransferSrc().
	transferSrc atomic.Pointer[[]string]
}

// SetOutboundSoaSerial replaces the server-global outbound serial mode. Called
// at parse and on every config reload.
func (kdb *KeyDB) SetOutboundSoaSerial(mode string) {
	m := mode
	kdb.outboundSoaSerial.Store(&m)
}

// OutboundSoaSerialMode returns the server-global outbound serial mode, or ""
// if none has been set.
func (kdb *KeyDB) OutboundSoaSerialMode() string {
	if m := kdb.outboundSoaSerial.Load(); m != nil {
		return *m
	}
	return ""
}

// SetTransferSrc replaces the server-global outbound-transfer source list.
// Stores a copy, so a caller that later mutates the slice it passed cannot
// change what serving goroutines observe.
func (kdb *KeyDB) SetTransferSrc(srcs []string) {
	cp := append([]string(nil), srcs...)
	kdb.transferSrc.Store(&cp)
}

// TransferSrcList returns the server-global outbound-transfer source list.
// Returns a copy: the caller receives a stable snapshot that a concurrent
// reload cannot mutate underneath it.
func (kdb *KeyDB) TransferSrcList() []string {
	s := kdb.transferSrc.Load()
	if s == nil || len(*s) == 0 {
		return nil
	}
	return append([]string(nil), (*s)...)
}

// Lock and Unlock expose the mutex for code that moves to
// tdns-mp and can no longer access the unexported kdb.mu.
func (kdb *KeyDB) Lock()   { kdb.mu.Lock() }
func (kdb *KeyDB) Unlock() { kdb.mu.Unlock() }

// SetOptions replaces the auth-option map atomically (config reload). It stores
// a private COPY of opts, not the caller's map, so the stored map can never be
// mutated out from under a concurrent lock-free reader even if the caller later
// changes its own map. A nil map yields an empty one so readers never observe a
// nil dereference.
func (kdb *KeyDB) SetOptions(opts map[AuthOption]string) {
	cp := make(map[AuthOption]string, len(opts))
	for k, v := range opts {
		cp[k] = v
	}
	kdb.options.Store(&cp)
}

// AuthOption returns the value for an auth option and whether it is set, reading
// the current option map without a lock.
func (kdb *KeyDB) AuthOption(key AuthOption) (string, bool) {
	m := kdb.options.Load()
	if m == nil {
		return "", false
	}
	v, ok := (*m)[key]
	return v, ok
}

type Tx struct {
	*sql.Tx
	KeyDB   *KeyDB
	context string
	// ended is claimed by the first Commit or Rollback. Only that one clears
	// KeyDB.Ctx: by the time a second end runs, a waiting Begin may hold Ctx.
	ended atomic.Bool
	// afterCommit runs, in order, once Commit has succeeded; never after a
	// rollback. See OnCommit.
	afterCommit []func()
}

// String-based versions of RRset for JSON marshaling
type RRsetString struct {
	Name   string   `json:"name"`
	RRtype uint16   `json:"rrtype"`
	RRs    []string `json:"rrs"`
	RRSIGs []string `json:"rrsigs,omitempty"`
}

type KeyConf struct {
	Tsig []TsigDetails `yaml:"tsig" mapstructure:"tsig"`
}
type TsigDetails struct {
	Name      string `validate:"required" yaml:"name"`
	Algorithm string `validate:"required" yaml:"algorithm"`
	Secret    string `validate:"required" yaml:"secret"`
	Owner     string `yaml:"owner,omitempty"`
}

type ZoneName string

type AgentId string

func (id AgentId) String() string {
	return string(id)
}

// AgentMgmt{Post,Response} are used in the mgmt API
type AgentMgmtPost struct {
	Command    string   `json:"command"`
	Zone       ZoneName `json:"zone"`
	AgentId    AgentId  `json:"agent_id"`
	RRType     uint16
	RR         string
	RRs        []string
	AddedRRs   []string // for update-local-zonedata
	RemovedRRs []string // for update-local-zonedata
	Upstream   AgentId
	Downstream AgentId
	Data       map[string]interface{} `json:"data,omitempty"` // Generic data field for custom parameters
	// NOT on the wire. AgentMgmtPost is both an in-process message and the
	// mgmt API request body, and encoding/json refuses a chan field outright
	// -- nil or not -- so without this tag EVERY POST of this struct failed
	// before it left the CLI:
	//
	//   api.RequestNG: Error from json.NewEncoder: json: unsupported type:
	//   chan *tdns.AgentMgmtResponse
	//
	// which took out the whole "parentsync" subtree. Nothing sets this field
	// today; it is kept for the in-process direction rather than removed.
	Response chan *AgentMgmtResponse `json:"-"`
}

type AgentMgmtResponse struct {
	Identity AgentId
	Status   string
	Time     time.Time
	Msg      string
	Error    bool
	ErrorMsg string
	Data     interface{} `json:"data,omitempty"` // Generic data field for custom responses
}

// ImrMgmtPost is a management request to a daemon's /imr endpoint (tdns-imr, or
// an agent/auth hosting an in-process IMR). Dedicated to the IMR mgmt API — it
// deliberately does NOT reuse AgentMgmtPost, whose agent/RR fields are unrelated
// to IMR operations and whose overloading here would be a future footgun.
type ImrMgmtPost struct {
	Command  string                 `json:"command"`
	Zone     ZoneName               `json:"zone,omitempty"`
	Id       string                 `json:"id,omitempty"`   // e.g. imr-show: cache identity to show
	Data     map[string]interface{} `json:"data,omitempty"` // command-specific parameters
	Response chan *ImrMgmtResponse  `json:"-"`
}

// ImrMgmtResponse is the response from a daemon's /imr endpoint.
type ImrMgmtResponse struct {
	Status   string
	Time     time.Time
	Msg      string
	Error    bool
	ErrorMsg string
	Data     interface{} `json:"data,omitempty"` // command-specific response payload
}

// DnskeyStatus holds the result of DNSKEY change detection (local keys only).
// 20260415 johani: somewhat unclear if we still need this.
type DnskeyStatus struct {
	Time             time.Time
	ZoneName         string
	LocalAdds        []dns.RR // Local DNSKEYs added since last check
	LocalRemoves     []dns.RR // Local DNSKEYs removed since last check
	CurrentLocalKeys []dns.RR // Complete current set of local DNSKEYs (for replace operations)
}
