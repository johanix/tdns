/*
 * Copyright (c) 2024 Johan Stenstam, johani@johani.org
 */
package tdns

import (
	"fmt"
	"net/http"
	"time"

	algorithms "github.com/johanix/tdns/v2/algorithms"
	cache "github.com/johanix/tdns/v2/cache"
	core "github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
	"github.com/spf13/viper"
)

type KeystorePost struct {
	Command         string // "sig0"
	SubCommand      string // "list" | "add" | "delete" | ...
	Zone            string
	Keyname         string
	Keyid           uint16
	Flags           uint16
	KeyType         string
	Algorithm       uint8 // RSASHA256 | ED25519 | etc.
	PrivateKey      string
	KeyRR           string
	DnskeyRR        string
	PrivateKeyCache *PrivateKeyCache
	State           string
	ParentState     uint8
	Creator         string
	Force           bool // commit destructive operation; otherwise dry-run (used by 'purge')
	// The key columns for a "setstate" that names them (design §3.2): on a
	// zone whose key lifecycle is owned, setstate without them is refused.
	Pub  *bool `json:"pub,omitempty"`
	Sign *bool `json:"sign,omitempty"`
	DS   *bool `json:"ds,omitempty"`
	// TSIG keystore (tsig-mgmt); do not overload Algorithm uint8 above.
	TsigKeyname      string   `json:"tsigkeyname,omitempty"`
	TsigAlgorithm    string   `json:"tsigalgorithm,omitempty"`
	TsigSecret       string   `json:"tsigsecret,omitempty"`
	Owner            string   `json:"owner,omitempty"`
	Interactive      bool     `json:"interactive,omitempty"`
	TsigImportData   string   `json:"tsigimportdata,omitempty"`
	TsigImportFormat string   `json:"tsigimportformat,omitempty"`
	TsigOverwrite    []string `json:"tsigoverwrite,omitempty"`
	TsigVerbose      bool     `json:"tsigverbose,omitempty"`
	// Bulk export/import (subcommands "bulk-export" / "bulk-import"). Select*
	// narrows an export; the Bulk*Keys carry the payload of an import. Force
	// (above) turns import's create-if-absent into overwrite.
	// KeyFormat selects how exported private keys are rendered: "pem"
	// (default, PKCS#8 exactly as stored), "bind" or "jwk". Rendering
	// happens here, daemon-side, because only the daemon links the
	// algorithm implementations -- see bind_export.go and jwk_export.go.
	KeyFormat      string          `json:"keyformat,omitempty"`
	SelectExact    []string        `json:"selectexact,omitempty"`
	SelectSubtree  []string        `json:"selectsubtree,omitempty"`
	BulkDnssecKeys []BulkDnssecKey `json:"bulkdnsseckeys,omitempty"`
	BulkSig0Keys   []BulkSig0Key   `json:"bulksig0keys,omitempty"`
	BulkTsigKeys   []BulkTsigKey   `json:"bulktsigkeys,omitempty"`
	// SkipUnsupported: a bulk export in jwk format leaves out the keys that
	// have no JWK form and lists them in BulkSkipped, instead of failing.
	SkipUnsupported bool `json:"skipunsupported,omitempty"`
	// JWK is a private DNSSEC or SIG(0) JWK for "add": the daemon parses
	// it (jwk_import.go), checks it and stores it as PEM. KeyRR above may
	// carry the key's RR from the .key file beside it.
	JWK string `json:"jwk,omitempty"`

	// appClient is the application client the request runs for
	// (AppClientOf), set by APIkeystore from the request's identity and
	// never from the body: unexported, so JSON cannot reach it. The
	// *KeyMgmt functions limit it to its own keys where they resolve the
	// key or zone they act on. "" (every other caller, and every caller
	// inside the daemon) is unlimited.
	appClient string
	// appID is the request's identity (ApiIdentityFrom), set by APIkeystore
	// with appClient, for the audit lines the *KeyMgmt functions write
	// (appKeyExportRefusal), as logKeyExports writes them from the request.
	appID ApiIdentity
}

type TsigKeyInfo struct {
	Name      string `json:"name"`
	Algorithm string `json:"algorithm"`
	Origin    string `json:"origin"`
	Owner     string `json:"owner"`
	RefCount  int    `json:"refcount"`
	Created   string `json:"created"`
}

// TsigKeyDisposition reports per-key outcome for import (and similar batch ops).
type TsigKeyDisposition struct {
	Name   string `json:"name"`
	Status string `json:"status"`           // imported | unchanged | conflict | refused
	Detail string `json:"detail,omitempty"` // why, for refused
}

// TsigImportRefused is the import disposition of a key an application client
// may not write: another API owner's key with another secret or algorithm.
// Unlike a conflict, neither force nor --interactive overwrites it.
const TsigImportRefused = "refused"

// TsigCacheDelta records in-memory cache patches to apply after a successful DB
// commit (§4). Not echoed on the API wire.
type TsigCacheDelta struct {
	Changed []string
	Deleted []string
}

type KeystoreResponse struct {
	AppName    string
	Time       time.Time
	Status     string
	Zone       string
	Dnskeys    map[string]DnssecKey // TrustAnchor
	Sig0keys   map[string]Sig0Key
	TsigKeys   []TsigKeyInfo        `json:"tsigkeys,omitempty"`
	TsigImport []TsigKeyDisposition `json:"tsigimport,omitempty"`
	TsigExport *TsigKeyExport       `json:"tsigexport,omitempty"`
	// Bulk export/import. The Bulk*Keys carry an export's payload (key material
	// included — that is what an export is for); BulkDispositions reports one
	// outcome per key offered to an import.
	BulkDnssecKeys   []BulkDnssecKey      `json:"bulkdnsseckeys,omitempty"`
	BulkSig0Keys     []BulkSig0Key        `json:"bulksig0keys,omitempty"`
	BulkTsigKeys     []BulkTsigKey        `json:"bulktsigkeys,omitempty"`
	BulkDispositions []BulkKeyDisposition `json:"bulkdispositions,omitempty"`
	// BulkSkipped lists the keys a jwk bulk export with SkipUnsupported
	// left out.
	BulkSkipped []BulkSkippedKey `json:"bulkskipped,omitempty"`
	// BulkRepublishZones names the zones a DNSSEC bulk import actually changed.
	// Like NeedsSigningKeysRepublish it is an instruction to the external-tx
	// caller, not wire data — but plural, because one bulk import spans zones.
	BulkRepublishZones []string `json:"-"`
	// BulkSig0InvalidateZones names the zones whose SIG(0) cache entries must
	// be dropped after the external-tx caller's commit (bulk-import, and also
	// add/generate/setstate/delete). Same shape and same reason as
	// BulkRepublishZones: the invalidation cannot happen where the rows are
	// written, because the commit that makes them visible has not happened yet,
	// and invalidating early leaves a window for a read-through GetSig0Keys to
	// repopulate the cache from pre-commit state — pinning a stale key until
	// restart, which is the exact failure the invalidation exists to prevent.
	BulkSig0InvalidateZones []string                   `json:"-"`
	Algorithms              []algorithms.AlgorithmInfo // populated by the "list-algorithms" command
	// KeyViolations is what "keystore dnssec check" found (CheckKeyInvariants).
	KeyViolations  []KeyInvariantViolation `json:"keyviolations,omitempty"`
	Policies       []DnssecPolicyInfo      // populated by the "list-policies" command
	Msg            string
	Error          bool
	ErrorMsg       string
	TsigCacheDelta *TsigCacheDelta `json:"-"`
	// NeedsSigningKeysRepublish is set by DnssecKeyMgmt when the operation can
	// change the zone's active signing-key set. External-tx callers (APIkeystore)
	// must call republishSigningKeysForZone after their Commit (R1).
	NeedsSigningKeysRepublish bool `json:"-"`
	// keyZone is the zone whose DNSSEC keys DnssecKeyMgmt changed: the
	// request's Zone, or for add and setstate the zone the key was written
	// under (keyWriteZone). The external-tx caller republishes and
	// re-signs this zone, not the one the request names.
	keyZone string
	// GeneratedSig0Key is the keypair a sig0-mgmt "generate" made, for an
	// in-process caller that goes on to use it. Never on the wire: it holds the
	// private key.
	GeneratedSig0Key *PrivateKeyCache `json:"-"`
	// stagedStrip is a strip of the zone's RRSIGs that DnssecKeyMgmt staged
	// under an external tx (clear, policy-cleanup). The caller finishes it
	// after its Commit and its republishSigningKeysForZone, or after its
	// Rollback (#985), on a failure too. Left unfinished on a zone it holds,
	// the hold runs out at txHoldLimit and the strip is published then; a
	// zone that could not be held has no hold to run out, and its next
	// publish carries the strip.
	stagedStrip *stagedStrip
}

// TsigKeyExport carries a TSIG key's secret back to the caller for the explicit
// `tsig export` command. This is the ONE keystore response that returns a secret
// (list/status never do) — deliberately, since export's whole purpose is to hand
// the operator the secret. It exposes nothing a direct read of the keystore
// SQLite DB (secrets stored in cleartext) would not: the DB is a convenience
// store, not an HSM, so the API key is the trust boundary, not the secret-at-rest.
type TsigKeyExport struct {
	Name      string
	Algorithm string
	Secret    string
}

// DnssecPolicyInfo is the wire-friendly projection of a DnssecPolicy that the
// "list-policies" command returns: algorithms rendered as names (not
// codepoints) and durations as strings, so the CLI can render a table without
// the server's internal types. PolicyError is non-empty for a policy that was
// defined in config but rejected at parse (the other fields are then best-effort).
type DnssecPolicyInfo struct {
	Name           string `json:"name"`
	PolicyError    string `json:"policyerror,omitempty"`
	Algorithm      string `json:"algorithm,omitempty"`
	KSKAlgorithm   string `json:"kskalgorithm,omitempty"`
	ZSKAlgorithm   string `json:"zskalgorithm,omitempty"`
	Mode           string `json:"mode,omitempty"`
	KSKLifetime    string `json:"ksklifetime,omitempty"`
	ZSKLifetime    string `json:"zsklifetime,omitempty"`
	RolloverMethod string `json:"rollovermethod,omitempty"`
	// StandbyZSKs and StandbyKSKs are the policy's own standby counts;
	// absent when the global kasp count applies.
	StandbyZSKs *int `json:"standbyzsks,omitempty"`
	StandbyKSKs *int `json:"standbyksks,omitempty"`
}

// foreverLifetimeSecs is the seconds value GenKeyLifetime assigns to the
// "forever" keyword (10000h). Rendered back as "forever" for display.
const foreverLifetimeSecs = uint32(10000 * 3600)

// lifetimeSchedulesRoll reports whether a key lifetime should ever trigger an
// automatic rollover.
//
// Two values mean it should not, and only one of them used to be tested for.
// Zero is "unset" (GenKeyLifetime maps both "" and "none" to it) and every
// rollover path already treats it as never-expires. The "forever" keyword maps
// to foreverLifetimeSecs, which is a large FINITE number chosen so renderLifetime
// can print it back as "forever" -- and to the rollover paths that was simply a
// lifetime of about 417 days.
//
// So a policy saying "forever" scheduled a roll, and the operator had no way to
// see it: the config says forever and the API renders forever. BuiltinDefaultDnssecPolicy
// uses "forever" for both KSK and ZSK and documents itself as "No automatic key
// rollovers", which was therefore untrue of every zone that took the built-in
// default (#567).
//
// Every roll decision goes through here so the two spellings of "never" cannot
// drift apart again.
func lifetimeSchedulesRoll(secs uint32) bool {
	return secs != 0 && secs != foreverLifetimeSecs
}

// renderLifetime turns a KeyLifetime's seconds into the operator-facing string:
// "none" for 0, "forever" for the forever sentinel, else a duration.
func renderLifetime(secs uint32) string {
	switch secs {
	case 0:
		return "none"
	case foreverLifetimeSecs:
		return "forever"
	default:
		return (time.Duration(secs) * time.Second).String()
	}
}

// algName renders an algorithm codepoint as its registered name, or "-" when
// unset (0). Used so the policies listing shows names, not numbers.
func algName(alg uint8) string {
	if alg == 0 {
		return "-"
	}
	if n := dns.AlgorithmToString[alg]; n != "" {
		return n
	}
	return fmt.Sprintf("ALG%d", alg)
}

// DnssecPolicyToInfo projects a runtime DnssecPolicy into its wire form. A
// broken policy (Error set) still produces a row — the name and error are
// always populated; the remaining fields are whatever parsing managed to fill.
func DnssecPolicyToInfo(p DnssecPolicy) DnssecPolicyInfo {
	return DnssecPolicyInfo{
		Name:           p.Name,
		PolicyError:    p.Error,
		Algorithm:      algName(p.Algorithm),
		KSKAlgorithm:   algName(p.KSKAlgorithm),
		ZSKAlgorithm:   algName(p.ZSKAlgorithm),
		Mode:           p.Mode,
		KSKLifetime:    renderLifetime(p.KSK.Lifetime),
		ZSKLifetime:    renderLifetime(p.ZSK.Lifetime),
		RolloverMethod: p.Rollover.Method.String(),
		StandbyZSKs:    p.StandbyZSKs,
		StandbyKSKs:    p.StandbyKSKs,
	}
}

type TruststorePost struct {
	Command         string // "sig0"
	SubCommand      string // "list-child-keys" | "trust-child-key" | "untrust-child-key"
	Zone            string
	Keyname         string
	Keyid           int
	Validated       bool
	DnssecValidated bool
	Trusted         bool
	Src             string // "dns" | "file"
	KeyRR           string // RR string for key
	ValidationError string // "validation-failed": why automatic verification gave up
}

type TruststoreResponse struct {
	AppName       string
	Time          time.Time
	Status        string
	Zone          string
	ChildDnskeys  map[string]cache.CachedDnskeyRRset
	ChildSig0keys map[string]Sig0Key
	Msg           string
	// Existed reports that an "add" found the row already present and left it
	// alone. Only src=dns sets it: discovery of a key that is already recorded
	// is not news, and acting on it again would re-verify a key that may
	// already be trusted.
	Existed bool
	// Sig0Tombstones answers "tombstone-list": the child keys their own
	// trusted UPDATEs retired (truststore_tombstone.go).
	Sig0Tombstones []Sig0Tombstone
	Error          bool
	ErrorMsg       string
}

type CommandPost struct {
	Command    string
	SubCommand string
	Zone       string
	Force      bool
}

type CommandResponse struct {
	AppName      string
	Time         time.Time
	Status       string
	Zone         string
	Names        []string
	Zones        map[string]ZoneConf
	Msg          string
	ApiEndpoints []string
	// Warnings are shown before the status: what the operator must not
	// overlook, such as DNSSEC validation not being enforced.
	Warnings []string
	Error    bool
	ErrorMsg string
}

type ZonePost struct {
	Command    string
	SubCommand string
	Zone       string
	// ChildZone names the delegated child whose delegation data
	// "get-delegation" reads out of the parent named by Zone.
	ChildZone string `json:"childzone,omitempty"`
	Policy    string // target DNSSEC policy name for the "policy-set" command
	Force     bool
	Wait      bool
	Timeout   string
	// Dynamic-zones management (add/modify). No Store field — dynamic zones are
	// map-only. Primaries carries the structured {addr, key} list; each key is a
	// keys.tsig name, an inline TsigName (below), or NOKEY. Options are ZoneOption
	// strings.
	Primaries []PeerConf
	Options   []string
	// ZoneType selects what `zone add` creates: "secondary" (the default) or
	// "primary" (template-provisioned). Template names the operator-blessed
	// (dynamiczones: true) template the zone is expanded from. With none,
	// dynamiczones.dynamic.default-template for the zone type applies. A
	// primary takes its whole configuration from the template and cannot be
	// added without one; a secondary takes only its outbound settings
	// (downstreams, downstream-auth, notify, allow-notify, NOTIFY resend).
	//
	// On modify (secondaries), Template sets or replaces the zone's template,
	// ClearTemplate removes it (and the outbound settings it gave), and
	// neither keeps it.
	ZoneType      string
	Template      string
	ClearTemplate bool `json:"cleartemplate,omitempty"`
	// Zone content updates ("zone update <verb>"). UpdateRRs carries
	// presentation-form records for addrr/delrr/replacerrset; UpdateName and
	// UpdateRrtype address an RRset or a name for delrrset/delname. See
	// BuildZoneUpdateActions, which both this channel and the DDNS channel
	// translate through.
	// IgnoreSerial is the "zone zonemd verify" escape hatch: digest against
	// the serial each ZONEMD names rather than the one the SOA carries. A
	// diagnostic, not a laxer check -- see VerifyZonemdOpts.
	IgnoreSerial bool
	UpdateVerb   string
	UpdateRRs    []string
	UpdateName   string
	UpdateRrtype string
	// UpdateInstructions carries an ADD/DEL instruction list — the payload of
	// `zone update from-file`, and the same format the journal emits. The
	// client parses the file (so it can report line numbers, which is the whole
	// point of a hand-edited file) and the server parses the records again when
	// it builds the update, so both ends validate and the server stays
	// authoritative.
	UpdateInstructions []ZoneDeltaRR `json:"updateinstructions,omitempty"`
	// Journal management ("zone journal ..."), dispatched on SubCommand:
	// status | list | truncate | purge. Serial is truncate's boundary;
	// Instructions asks `list` to also return the flattened ADD/DEL form;
	// Force is purge's confirmation on a healthy journal.
	Serial       uint32 `json:"serial,omitempty"`
	Instructions bool   `json:"instructions,omitempty"`
	// Inline TSIG key for the add/modify: when TsigName is set the server upserts
	// {name, algo, secret} into its keys: store, points keyless primaries at it,
	// and persists it with the zone (survives restart). TsigAlgo defaults to
	// hmac-sha256. TsigSecret is request-only and never echoed back in a response.
	TsigName   string
	TsigSecret string
	TsigAlgo   string
	// TransferSrc is the per-zone source address for this zone's OUTBOUND
	// transfers. Optional: unset inherits authengine.transfer-src, and unset
	// there means the kernel chooses, which is the pre-existing behaviour.
	//
	// It has to be settable here rather than only in the config file, because
	// the zones that most need it are dynamic: a secondary provisioned over
	// this API has no config-file stanza to carry it, and its template (if
	// any) gives it only its outbound settings. Without this field the value
	// could be persisted and reloaded but never set in the first place.
	//
	// On modify, a nil slice leaves the current value alone; an explicitly
	// empty one clears it. See ModifyDynamicZone.
	TransferSrc []string
	// ApiOwner is the new API owner for "setowner": api or cert:<name>.
	ApiOwner string `json:"apiowner,omitempty"`
	// KeepKeys (delete only) leaves the zone's DNSSEC and SIG(0) keys in the
	// keystore, for a re-add of the zone to take back. By default they are
	// deleted with the zone, but not when the removal could not be synced
	// to disk: the keys are then kept whatever KeepKeys says, and the
	// response says so (ZoneRemoval.NotSynced). An application client may
	// not set it: its delete with KeepKeys is refused, and the zone stays.
	KeepKeys bool `json:"keepkeys,omitempty"`
}

type ZoneResponse struct {
	AppName  string
	Time     time.Time
	Status   string
	Zone     string
	Names    []string
	Zones    map[string]ZoneConf
	Msg      string
	Error    bool
	ErrorMsg string
	// Warnings are what the operator must not overlook about an accepted
	// "add" or "modify", such as a DANE primary while DNSSEC validation is
	// not enforced (zoneDaneWarnings).
	Warnings []string `json:"warnings,omitempty"`
	// Journal carries the delta-journal report for "zone journal status|list".
	Journal *ZoneJournalInfo `json:"journal,omitempty"`
	// Instructions carries an ADD/DEL list back to the client: the flattened
	// journal for "list --instructions", and — more importantly — everything a
	// purge discarded, so the content survives the round trip even when the
	// server could not write it to disk.
	Instructions []ZoneDeltaRR `json:"instructions,omitempty"`
	// Artefact is where the server saved discarded content, empty when it
	// could not (a zone with no zone file). The client checks this rather than
	// reading it out of Msg: when it is empty, Instructions above is the only
	// remaining copy and the client must not let it go unprinted.
	Artefact string `json:"artefact,omitempty"`
	// Zonemd carries the report for "zone zonemd status|verify".
	Zonemd *ZonemdStatus `json:"zonemd,omitempty"`
	// Delegation carries the report for "zone delegation get".
	Delegation *ChildDelegationReport `json:"delegation,omitempty"`
	// Name carries the report for "get-name".
	Name *ZoneNameReport `json:"name,omitempty"`
	// Removal carries what "delete" did with the zone's keys. Msg and
	// Warnings say the same in words.
	Removal *ZoneRemoval `json:"removal,omitempty"`
}

// ZoneRemoval is what a zone delete did with the zone's DNSSEC and SIG(0)
// keys. TSIG keys are never deleted with a zone.
type ZoneRemoval struct {
	Zone string `json:"zone"`
	// KeepKeys: the keys were left in the keystore, and the counts below
	// are of the keys kept rather than deleted.
	KeepKeys   bool `json:"keepkeys,omitempty"`
	DnssecKeys int  `json:"dnsseckeys"`
	Sig0Keys   int  `json:"sig0keys"`
	// ParentDS is what the KSK rollover engine saw of a DS for the zone at
	// the parent at its last poll (ParentDSSeen, ParentDSNone), and
	// ParentDSAt when; empty when that tells nothing. Read only when the
	// keys are deleted.
	ParentDS   string `json:"parentds,omitempty"`
	ParentDSAt string `json:"parentdsat,omitempty"`
	// KeysError is set when the zone was deleted but its keys could not be
	// deleted (or, with KeepKeys, counted). The zone stays deleted.
	KeysError string `json:"keyserror,omitempty"`
	// NotSynced is set when the zone left Zones and the dynamic config, but
	// the rewrite of the config could not be synced to disk: a crash could
	// still bring the zone back, so its keys were kept, as was the rest of
	// what such a zone needs, save one part that can fail: the record of
	// the transport signals its zone file holds, taken at the start of the
	// delete, is put back. When that fails NotSynced says so too, and a
	// zone a crash brings back has lost the record. It says why. It
	// overrides the key fields: the keys were kept whatever KeepKeys says,
	// and they were not counted, so DnssecKeys and Sig0Keys are zero and
	// tell nothing. A synced removal leaves NotSynced empty, and the fields
	// mean what they say above.
	NotSynced string `json:"notsynced,omitempty"`
	// ZoneFiles, with NotSynced, are the zone files the delete kept for
	// that zone. A later add of the name loads one left behind, so they
	// go with the keys once the removal is on disk. Without NotSynced
	// they are the zone files a synced delete could not remove: a later
	// add loads them too, and an application client's add of the name is
	// refused while one is there (appZoneFileRefusal).
	ZoneFiles []string `json:"zonefiles,omitempty"`
	// ZoneFilesNotSynced, set by a synced delete only, are the zone files
	// it removed whose directory could not be synced afterwards: the
	// removal is not on disk, so a crash can bring one back, which a
	// later add of the name then loads.
	ZoneFilesNotSynced []string `json:"zonefilesnotsynced,omitempty"`
	// forApp: an application client's delete. It cannot remove keys or
	// files on the server, so Msg tells it the outcome without the
	// internal errors, paths and commands an operator gets
	// (outcomeLines, notSyncedFileLines), and what blocks its re-add
	// (leftoverLines); the report it gets leaves them out too
	// (forClient).
	forApp bool
}

// ZoneNameReport is what a zone publishes at one owner name.
//
// Keyed by RR type in presentation format, for the same reasons
// ChildDelegationReport is: dns.RR is an interface and does not survive a JSON
// round trip, and every consumer either prints these or re-parses them with
// dns.NewRR.
//
// Flatter than ChildDelegationReport, which spans several owner names because a
// delegation does -- the child's own NS and DS plus glue at whatever names
// those NS records point to. This one is asked about a single name and answers
// about that name only.
//
// An empty RRsets is the answer "this zone publishes nothing there", not an
// error: it is what a client provisioning a name for the first time gets, and
// it has to be distinguishable from a failed read.
type ZoneNameReport struct {
	Zone string `json:"zone"`
	Name string `json:"name"`
	// RRsets maps RR type -> records, e.g.
	//   "A" -> ["ns1.provider.example. 300 IN A 192.0.2.48"]
	// RRSIG, NSEC and NSEC3 are never present: they are the signer's, and
	// returning them would invite a read-modify-write that tries to author
	// them.
	RRsets map[string][]string `json:"rrsets,omitempty"`
}

// ChildDelegationReport is what a parent currently holds for one delegated child.
//
// Grouped by owner name and RR type, in presentation format, because that is
// the shape the question has: "what does the parent publish for this child",
// where the answer spans the child name itself (NS, DS) and the glue at
// whatever names those NS records point to.
//
// Presentation strings rather than dns.RR: dns.RR is an interface and does not
// survive a JSON round trip, and every consumer of this either prints it or
// re-parses it with dns.NewRR.
type ChildDelegationReport struct {
	Parent string
	Child  string
	// RRsets maps owner name -> RR type -> records, e.g.
	//   "alpha.example." -> "NS" -> ["alpha.example. 120 IN NS ns.alpha.example."]
	RRsets map[string]map[string][]string `json:"rrsets,omitempty"`
	// Backend names the delegation backend that answered, so a client can tell
	// "the zone holds nothing for this child" from "this server records
	// delegations somewhere other than the zone you are looking at".
	Backend string `json:"backend,omitempty"`
}

// ZonemdStatus is the API view of a zone's ZONEMD: what it publishes, whether
// it is configured to maintain one, and -- for `verify` -- whether a
// recomputation reproduces it.
//
// Status and verify share a type because they answer the same question at
// different cost. Status reads the published RRset and reports it; verify pays
// for the digest and reports whether it agrees. An operator asking "is my
// ZONEMD right?" should not have to know which command computes.
type ZonemdStatus struct {
	Zone string `json:"zone"`
	// Publishing and Verifying report the zone's options, so an empty report
	// can be told apart from a zone that was never asked to publish one.
	Publishing bool `json:"publishing"`
	Verifying  bool `json:"verifying"`
	// Algorithms and Scheme are the configured parameters, meaningful when
	// Publishing.
	Algorithms []uint8 `json:"algorithms,omitempty"`
	Scheme     uint8   `json:"scheme,omitempty"`
	// OnVerifyFailure is the configured failure mode, meaningful when Verifying.
	OnVerifyFailure string `json:"on_verify_failure,omitempty"`
	// Report is present for `verify`, and for `status` carries the published
	// records without a recomputation (every Computed field empty).
	Report *ZonemdReport `json:"report,omitempty"`
	// Cache is what the last publish's digest cost and what it is holding, so
	// the memory/CPU trade behind wire-cache-max-bytes is tuned from
	// measurements rather than guesses. Nil when the zone has not digested yet.
	Cache *ZonemdCacheStats `json:"cache,omitempty"`
}
type ZoneDsyncPost struct {
	Command   string // status | bootstrap | ...
	Zone      string
	Algorithm uint8
	Action    string
	OldKeyID  uint16
	NewKeyID  uint16
}

type ZoneDsyncResponse struct {
	AppName      string
	Time         time.Time
	Status       string
	Zone         string
	Functions    map[string]string
	Todo         []string
	Msg          string
	OldKeyID     uint16
	NewKeyID     uint16
	Error        bool
	ErrorMsg     string
	UpdateResult UpdateResult
}

// ZoneParentSyncPost is the request type for /zone/parentsync (child-side operations).
type ZoneParentSyncPost struct {
	// delta and sync are NOT here: the CLI's `parentsync delta` and
	// `parentsync sync` go to /delegation via SendDelegationCmd, and this
	// handler rejects anything outside the list below.
	Command   string // status | bootstrap | roll-key | inquire
	Zone      string
	Algorithm uint8
	Action    string // for roll-key
	OldKeyID  uint16
	NewKeyID  uint16
	Scheme    string // for bootstrap: "update" | "notify" | "api"
}

type ZoneParentSyncResponse struct {
	AppName       string
	Time          time.Time
	Zone          string
	Functions     map[string]string
	Todo          []string
	Msg           string
	OldKeyID      uint16
	NewKeyID      uint16
	Error         bool
	ErrorMsg      string
	UpdateResult  UpdateResult
	KeyID         uint16
	KeyState      uint8
	StateName     string
	Authenticated bool
	// Report is the answer to "status" (#790). Functions is left empty for it:
	// a map cannot carry the order the schemes are tried in.
	Report *ParentSyncReport `json:",omitempty"`
}

// ParentSyncReport answers one question for a zone that syncs its delegation
// with its parent: can a change reach the parent now, by which scheme, and if
// not, why not. The same shape for every scheme and for both roles.
type ParentSyncReport struct {
	Role      string // the zone option: "parentsync" or "parentsync-proxy"
	Parent    string
	Validated bool // the parent's DSYNC RRset DNSSEC-validated
	// PlanError: the DSYNC discovery failed, so no scheme was evaluated.
	// PlanNote: discovery ran (or could not start) and stopped before any
	// scheme -- no IMR, no DSYNC records, nothing configured.
	PlanError string `json:",omitempty"`
	PlanNote  string `json:",omitempty"`
	// Schemes lists every configured scheme in parentsync.schemes order.
	Schemes []ParentSyncSchemeReport
	// Per-scheme detail, each present only when that scheme is configured.
	Update *ParentSyncUpdateReport `json:",omitempty"`
	Notify *ParentSyncNotifyReport `json:",omitempty"`
	Api    *ParentSyncApiReport    `json:",omitempty"`
	// Delegation is the parent-vs-zone comparison, as "parentsync delta"
	// computes it; DelegationError when it could not be made.
	Delegation      *DelegationSyncStatus `json:",omitempty"`
	DelegationError string                `json:",omitempty"`
	// Warning is the zone's delegation-sync-warning, read before anything
	// else in the report ran.
	Warning string `json:",omitempty"`
}

// ParentSyncSchemeReport is one scheme's line in the report.
type ParentSyncSchemeReport struct {
	Scheme string
	Usable bool
	Target string `json:",omitempty"` // "name port N", when usable
	Reason string `json:",omitempty"` // why not, when not
}

// ParentSyncUpdateReport is the UPDATE detail.
type ParentSyncUpdateReport struct {
	// ProxyReport (parentsync-proxy): the same text as the deprecated
	// "zone proxy-key" -- the §10.8 state and the records to publish at the
	// primary. Empty when the parent does not advertise UPDATE.
	ProxyReport string `json:",omitempty"`

	// The rest is the parentsync (child) role: the zone's own SIG(0) key.
	HaveActiveKey bool
	ActiveKeyID   uint16
	ApexKeyIDs    []uint16 // keytags of the KEY RRs published at the apex
	// The parent's view of the active key, as "parentsync inquire" reports it.
	// ParentKeyError when the inquiry was not made or failed.
	ParentKeyState         string `json:",omitempty"`
	ParentKeyAuthenticated bool
	ParentKeyError         string `json:",omitempty"`
}

// ParentSyncNotifyReport is the NOTIFY detail: what a NOTIFY would give the
// parent to act on.
type ParentSyncNotifyReport struct {
	Signed         bool
	PublishesCDS   bool
	PublishesCSYNC bool
}

// ParentSyncApiReport is the API detail.
type ParentSyncApiReport struct {
	CredentialConfigured bool // parentsync.api.credentials has a usable one for this parent
	AllowInsecure        bool // parentsync.api.allow-insecure
}

// ZoneChildSyncPost is the request type for /zone/childsync (parent-side operations).
type ZoneChildSyncPost struct {
	// publish | unpublish (tdns-auth), proxy-status | advert | reconcile
	// (a childsync-proxy on tdns-agent).
	Command string
	Zone    string
}

type ZoneChildSyncResponse struct {
	AppName  string
	Time     time.Time
	Msg      string
	Error    bool
	ErrorMsg string

	// The childsync-proxy's state, on the proxy commands.
	ProxyStatus *ChildSyncProxyStatus `json:",omitempty"`
	PushStatus  *ParentPushStatus     `json:",omitempty"`
	// Advert is the advertisement delta as an nsupdate block (advert).
	Advert string `json:",omitempty"`
}

// DsyncApiCredentialPost manages credentials for the DSYNC API scheme
// (docs/2026-08-11-dsync-api-scheme.md §10). This travels on the MANAGEMENT
// API -- an operator surface -- and is not the DSYNC API itself, which is a
// separate listener with separate auth.
type DsyncApiCredentialPost struct {
	Command   string // add | list | delete | disable | enable
	Zone      string // the parent zone the credential is scoped to
	Username  string
	Principal string // empty means "same as username"
	Comment   string
	ExpiresAt int64 // Unix time; 0 means never
}

// DsyncApiCertCredentialPost manages certificate credentials for the DSYNC API
// scheme. Travels on the management API, like DsyncApiCredentialPost.
type DsyncApiCertCredentialPost struct {
	Command   string // add | list | delete | disable | enable
	Zone      string
	Mech      string // tls-pin | tls-pkix
	Identity  string // house-format pin, or DNS name
	Principal string
	Comment   string
	ExpiresAt int64
}

type DsyncApiCredentialResponse struct {
	AppName     string
	Time        time.Time
	Status      string
	Zone        string
	Credentials []DsyncApiCredential
	// Key is the plaintext key, returned by "add" and by nothing else. It is
	// not stored and cannot be retrieved again.
	Key      string
	Msg      string
	Error    bool
	ErrorMsg string
}

type ConfigPost struct {
	Command       string   // status | reload | reload-zones | reload-tsig | transport-signal | ...
	Force         bool     // reload-tsig: overwrite secret conflicts
	Confirm       bool     `json:"confirm,omitempty"`       // reload / reload-zones: acknowledge a guarded DNSSEC policy algorithm change
	TsigOverwrite []string `json:"tsigoverwrite,omitempty"` // reload-tsig --interactive: per-key overwrite
	Name          string   `json:"name,omitempty"`          // transport-signal: one name instead of every identity; transport-signal-release: the name to release
}

type ConfigResponse struct {
	AppName              string
	Time                 time.Time
	Listeners            ListenersConf
	AuthEngine           AuthEngineConf
	ApiServer            ApiServerConf
	Identities           []string
	DBFile               string
	Msg                  string
	Error                bool
	ErrorMsg             string
	TsigConflicts        []string              `json:"tsigconflicts,omitempty"`
	TsigWithheldRemovals []string              `json:"tsigwithheldremovals,omitempty"`
	ServerErrors         []ServerError         `json:"servererrors,omitempty"`       // active server-wide error conditions
	Do53QueriesRefused   bool                  `json:"do53queriesrefused,omitempty"` // debug-do53-queries-refused, as the DNS engine started with it (#1066)
	GuardrailBlocked     bool                  `json:"guardrailblocked,omitempty"`   // reload refused by the DNSSEC policy-change guardrail
	GuardrailZones       []ReloadGuardrailZone `json:"guardrailzones,omitempty"`     // per-zone would-strand findings (with GuardrailBlocked)
	Imr                  *ImrStatus            `json:"imr,omitempty"`                // IMR priming + stub/forward state, when this daemon carries one
	Proc                 *ProcStatus           `json:"proc,omitempty"`               // process resources (open fds, goroutines), for leak visibility (#443)
	Access               *ApiAccessStatus      `json:"access,omitempty"`             // the network API's access policy as running: the access file, and its clients or why there are none
	ConfigFile           string                `json:"configfile,omitempty"`         // the config file this daemon runs, absolute (every /config reply)
	// ApiTCPNotStarted are the TCP API listeners the daemon did not start
	// because it had no API certificate (it could not write the default
	// pair), as its dispatcher decided at start; ApiTCPNoCert is that
	// certificate. They stay off until a restart, also once the pair is there.
	ApiTCPNotStarted []string `json:"apitcpnotstarted,omitempty"`
	ApiTCPNoCert     string   `json:"apitcpnocert,omitempty"`
	// ApiTCPListening are the TCP API addresses that listen now: those the
	// dispatcher bound and serves, less any that stopped serving with an
	// error since. The ApiServer line prints these.
	ApiTCPListening []string `json:"apitcplistening,omitempty"`
	// ApiTCPFailed are the TCP API addresses the daemon could not listen on,
	// each with why: the bind failed at start, or the server stopped with an
	// error. They stay off until a restart.
	ApiTCPFailed []ApiTCPFailure `json:"apitcpfailed,omitempty"`
	// transport-signal: what synthesis writes at _dns.<name> per name, for
	// an operator to provision in the zone instead.
	TransportSignal []TransportSignalPreview `json:"transportsignal,omitempty"`
}

// ApiTCPFailure is a TCP API address the daemon could not listen on, and the
// error, short (ConfigResponse.ApiTCPFailed).
type ApiTCPFailure struct {
	Address string `json:"address"`
	Error   string `json:"error"`
}

// ReloadGuardrailZone is one signed zone a config reload would strand: its bound
// DNSSEC policy's algorithm changed under the same name to something the zone's
// active keys cannot provide, which the signer refuses to re-sign (no automatic
// key-algorithm rollover). See config_reload_guardrail.go.
type ReloadGuardrailZone struct {
	Zone       string
	PolicyName string
	Roles      []ReloadGuardrailRole
}

// ReloadGuardrailRole is one role (KSK/ZSK/CSK) of a stranded zone: the algorithm
// the new policy wants vs the algorithm(s) the zone's active keys of that role carry.
type ReloadGuardrailRole struct {
	Role     string   // KSK | ZSK | CSK
	WantAlg  string   // algorithm the new policy requires
	HaveAlgs []string // algorithm(s) the zone's active keys of this role carry
}

type DelegationPost struct {
	Command string // status | sync | export | sync-log | ...
	Scheme  uint8  // 1=notify | 2=update
	Zone    string
	Force   bool
	Outfile string `json:"outfile,omitempty"` // for "export": destination file path

	// For "sync-log". Zone, when set, selects the parent.
	Child string `json:"child,omitempty"`
	Since string `json:"since,omitempty"` // a duration back from now ("10m") or an RFC 3339 time
	Limit int    `json:"limit,omitempty"`
}

type DelegationResponse struct {
	AppName    string
	Time       time.Time
	Zone       string
	SyncStatus DelegationSyncStatus
	SyncLog    *SyncLogReport `json:",omitempty"` // for "sync-log"
	Msg        string
	Error      bool
	ErrorMsg   string
}

type DebugPost struct {
	Command string
	Zone    string
	Qname   string
	Qtype   uint16
	Verbose bool
}

type DebugResponse struct {
	AppName    string
	Time       time.Time
	Status     string
	Zone       string
	OwnerIndex map[string]int
	RRset      core.RRset
	//	TrustedDnskeys	map[string]dns.DNSKEY
	//	TrustedSig0keys	map[string]dns.KEY
	TrustedDnskeys  []cache.CachedDnskeyRRset
	TrustedSig0keys map[string]Sig0Key
	CachedRRsets    []cache.CachedRRset
	Validated       bool
	ZoneTxlog       *PendingChangesView
	Msg             string
	Error           bool
	ErrorMsg        string
}

type ApiClient struct {
	Name      string
	Client    *http.Client
	BaseUrl   string
	Addresses []string // if non-empty, replace the host part of the BaseUrl with each of these
	Verbose   bool
	Debug     bool

	// deSEC stuff (from MUSIC)
	Email    string
	Password string
	TokViper *viper.Viper

	// Socket is the unix socket path when the client was made from a
	// unix:///path base URL (the daemon's local admin socket), else "".
	Socket string
}

type MultiSignerPost struct {
	Command string // "fetch-rrset" | "update" | "remove-rrset"
	Zone    string
	Name    string
	Type    uint16
}

type MultiSignerResponse struct {
	AppName  string
	Time     time.Time
	RRset    core.RRset
	Msg      string
	Error    bool
	ErrorMsg string
}

// ScanType represents the type of test to perform during scanning
type ScanType uint8

const (
	ScanRRtype ScanType = iota + 1
	ScanCDS
	ScanCSYNC
	ScanDNSKEY
)

var ScanTypeToString = map[ScanType]string{
	ScanRRtype: "rrtype",
	ScanCDS:    "cds",
	ScanCSYNC:  "csync",
	ScanDNSKEY: "dnskey",
}

var StringToScanType = map[string]ScanType{
	"rrtype": ScanRRtype,
	"cds":    ScanCDS,
	"csync":  ScanCSYNC,
	"dnskey": ScanDNSKEY,
}

// ScanCurrentData holds the current data for a scan test
// For ScanRRtype tests, it contains the current RRset for the queried RRtype at the name
// Note: This struct is not JSON-serializable directly. Use ToJSON() to convert to CurrentScanDataJSON.
type CurrentScanData struct {
	RRset  *core.RRset `json:"-"` // Current RRset for ScanRRtype test, nil if no data exists (not JSON serialized)
	CDS    *core.RRset `json:"-"` // Current CDS RRset for ScanCDS test, nil if no data exists (not JSON serialized)
	DS     *core.RRset `json:"-"` // Current DS RRset from delegation backend (not JSON serialized)
	CSYNC  *core.RRset `json:"-"` // Current CSYNC RRset for ScanCSYNC test, nil if no data exists (not JSON serialized)
	DNSKEY *core.RRset `json:"-"` // Current DNSKEY RRset for ScanDNSKEY test, nil if no data exists (not JSON serialized)
}

// ToJSON converts CurrentScanData to a JSON-serializable format
func (csd *CurrentScanData) ToJSON() CurrentScanDataJSON {
	result := CurrentScanDataJSON{}
	if csd.RRset != nil {
		result.RRset = rrsetToString(csd.RRset)
	}
	if csd.CDS != nil {
		result.CDS = rrsetToString(csd.CDS)
	}
	if csd.DS != nil {
		result.DS = rrsetToString(csd.DS)
	}
	if csd.CSYNC != nil {
		result.CSYNC = rrsetToString(csd.CSYNC)
	}
	if csd.DNSKEY != nil {
		result.DNSKEY = rrsetToString(csd.DNSKEY)
	}
	return result
}

// CurrentScanDataJSON is the JSON-serializable version of CurrentScanData
type CurrentScanDataJSON struct {
	RRset  *core.RRsetString `json:"rrset,omitempty"`
	CDS    *core.RRsetString `json:"cds,omitempty"`
	DS     *core.RRsetString `json:"ds,omitempty"`
	CSYNC  *core.RRsetString `json:"csync,omitempty"`
	DNSKEY *core.RRsetString `json:"dnskey,omitempty"`
}

// rrsetToString converts a core.RRset to core.RRsetString
func rrsetToString(rrset *core.RRset) *core.RRsetString {
	if rrset == nil {
		return nil
	}
	rrStrings := make([]string, len(rrset.RRs))
	for i, rr := range rrset.RRs {
		rrStrings[i] = rr.String()
	}
	rrsigStrings := make([]string, len(rrset.RRSIGs))
	for i, rrsig := range rrset.RRSIGs {
		rrsigStrings[i] = rrsig.String()
	}
	return &core.RRsetString{
		Name:   rrset.Name,
		RRtype: rrset.RRtype,
		RRs:    rrStrings,
		RRSIGs: rrsigStrings,
	}
}

type ScanTuple struct {
	Zone string // zone to scan	//
	// Type ScanType	// type of test to perform	// ScanRRtype | ScanCSYNC | ScanDNSKEY
	CurrentData CurrentScanData // current data for the test
	Options     []string        // "all-ns", ...
}

// ScanTupleResponse contains the result of scanning a single ScanTuple
type ScanTupleResponse struct {
	Qname       string              // The qname that was queried
	ScanType    ScanType            // The type of scan performed
	Options     []string            // Options that were used (e.g., "all-ns")
	NewData     CurrentScanDataJSON // The new data retrieved from the scan (JSON-serializable)
	DataChanged bool                // Whether the new data differs from the old data (from ScanTuple.CurrentData)
	AllNSInSync bool                // If "all-ns" option was set, whether all NS were in sync (false if not applicable)
	DSAdds      []dns.RR            // DS records to add to parent (from CDS→DS conversion)
	DSRemoves   []dns.RR            // DS records to remove from parent
	NSAdds      []dns.RR            // NS records to add at child apex (from CSYNC)
	NSRemoves   []dns.RR            // NS records to remove from child apex (from CSYNC)
	GlueAdds    []dns.RR            // A/AAAA glue records to add (owner in RR header)
	GlueRemoves []dns.RR            // A/AAAA glue records to remove
	Error       bool                // Whether an error occurred
	ErrorMsg    string              // Error message if Error is true
	// Validation says how the child data was authenticated under the parent
	// zone's delegation policy: validated, unvalidated, or refused. Empty when
	// the scan stopped before a decision (see scanner_trust.go).
	Validation       ScanValidation `json:",omitempty"`
	ValidationReason string         `json:",omitempty"` // why, for all three

	// GlueSkipped: the glue a CSYNC scan left as the parent holds it, and
	// why, as "<nameserver> <type>: <reason>". A nameserver that could not
	// be asked, nameservers that disagree, or, under a policy that requires
	// DNSSEC, an absence whose proof did not validate (#779).
	GlueSkipped []string `json:",omitempty"`
}

type ScannerPost struct {
	Command    string      // "scan" | "status"
	ParentZone string      // Legacy field
	ScanZones  []string    // Legacy field
	ScanType   ScanType    // Legacy field: "cds" | "csync" | "dnskey"
	ScanTuples []ScanTuple // New field: list of scan tuples for scan requests
}

type ScannerResponse struct {
	AppName  string
	Time     time.Time
	Status   string
	Msg      string
	Error    bool
	ErrorMsg string
	JobID    string `json:"job_id,omitempty"` // Job ID for async scan requests
}

// ScanJobStatus represents the status of a scan job
type ScanJobStatus struct {
	JobID           string              `json:"job_id"`
	Status          string              `json:"status"` // "queued", "processing", "completed", "failed"
	CreatedAt       time.Time           `json:"created_at"`
	StartedAt       *time.Time          `json:"started_at,omitempty"`
	CompletedAt     *time.Time          `json:"completed_at,omitempty"`
	TotalTuples     int                 `json:"total_tuples"`
	IgnoredTuples   int                 `json:"ignored_tuples"`
	ErrorTuples     int                 `json:"error_tuples"`
	ProcessedTuples int                 `json:"processed_tuples"`
	Responses       []ScanTupleResponse `json:"responses,omitempty"`
	Error           bool                `json:"error,omitempty"`
	ErrorMsg        string              `json:"error_msg,omitempty"`
}

// CatalogPost represents a request to manage catalog zones
type CatalogPost struct {
	Command     string   `json:"command"`      // "create" | "zone-add" | "zone-delete" | "zone-list" | "group-add" | "group-delete" | "group-list" | "zone-group-add" | "zone-group-delete" | "notify-add" | "notify-remove" | "notify-list"
	CatalogZone string   `json:"catalog_zone"` // Name of the catalog zone
	Zone        string   `json:"zone"`         // Member zone name
	Group       string   `json:"group"`        // Group name (RFC 9432 terminology)
	Groups      []string `json:"groups"`       // Multiple groups (for zone-add with --groups flag)
	Address     string   `json:"address"`      // Notify address (IP:port) for notify-add/notify-remove
}

// CatalogResponse represents the response from catalog operations
type CatalogResponse struct {
	Time            time.Time              `json:"time"`
	Error           bool                   `json:"error"`
	ErrorMsg        string                 `json:"error_msg,omitempty"`
	Msg             string                 `json:"msg,omitempty"`
	Zones           map[string]*MemberZone `json:"zones,omitempty"`            // For zone-list command
	Groups          []string               `json:"groups,omitempty"`           // For group-list command
	NotifyAddresses []string               `json:"notify_addresses,omitempty"` // For notify-list command
}
