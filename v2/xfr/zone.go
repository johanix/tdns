package xfr

import (
	"fmt"
	"log"
	"slices"
	"strings"
	"sync"

	core "github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
)

// Zone is what transfer needs to know about one zone. It has no lock of its
// own: whoever holds it guards it (tdns.ZoneData with its mu, Served with its
// own).
type Zone struct {
	ZoneName  string
	ZoneStore ZoneStore // 1 = "xfr", 2 = "map". An xfr zone only supports xfr related ops
	ApexLen   int
	//	RRs            RRArray
	Data *core.NameMap[OwnerData]

	Logger  *log.Logger
	Verbose bool

	IncomingSerial uint32 // SOA serial that we got from upstream
	CurrentSerial  uint32 // SOA serial after local bumping

	Upstreams      []PeerConf // resolved addr:port tuples; runtime-only; used for transfer
	Notify         []PeerConf // downstream secondaries that we notify (addr + key)
	AllowNotify    []AclEntry // secondary: who may NOTIFY us; empty => accept from resolved primaries
	Downstreams    []AclEntry // primary: who may AXFR from us (provide-xfr ACL); empty => deny
	DownstreamAuth []string   // acceptable transfer-auth mechanism classes (empty => unrestricted); see AuthorizeTransfer
}

type ZoneStore uint8

const (
	XfrZone ZoneStore = iota + 1
	MapZone
)

var ZoneStoreToString = map[ZoneStore]string{
	XfrZone: "XfrZone",
	MapZone: "MapZone",
}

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
	// both a TLS auth mode and a TSIG key. Validated by ValidatePeerXoT.
	Transport string   `yaml:"transport" mapstructure:"transport"` // "" | do53 | dot
	TLSAuth   string   `yaml:"tls-auth" mapstructure:"tls-auth"`   // pin | dane | pkix (required for dot)
	TLSName   string   `yaml:"tls-name" mapstructure:"tls-name"`   // SNI + DANE base name; defaults to the Addr hostname
	Pins      []string `yaml:"pins" mapstructure:"pins"`           // base64 SPKI SHA-256 pins (tls-auth: pin)
	CAFile    string   `yaml:"ca-file" mapstructure:"ca-file"`     // PEM bundle (tls-auth: pkix); empty = system roots
}

// TLSIdentity describes how WE verify a peer's CLIENT certificate when it
// connects to us (the downstream role). Data-driven: whichever credentials
// are present determine which downstream-auth mechanisms this peer CAN
// satisfy (pins -> tls-pin, ca-file -> tls-pkix, dane -> tls-dane); which of
// those SUFFICE is the zone's downstream-auth decision.
type TLSIdentity struct {
	// Name is the identity pin: the tls-pkix mechanism requires the client
	// leaf to carry this DNS SAN, and tls-dane uses it as the TLSA base.
	// Defaults to the host part of the peer's addr. Chain-only semantics
	// (any member of the CA) apply only when no name exists at all.
	Name string `yaml:"name" mapstructure:"name"`
	// Pins are base64 SPKI SHA-256 digests (any match satisfies tls-pin).
	Pins []string `yaml:"pins" mapstructure:"pins"`
	// CAFile holds TRUST ANCHORS ONLY — root cert(s), concatenated PEM;
	// never intermediates (those arrive in the client's presented chain),
	// never the leaf.
	CAFile string `yaml:"ca-file" mapstructure:"ca-file"`
	// Dane enables the tls-dane mechanism: the presented client cert must
	// match Name's DNSSEC-validated TLSA RRset.
	Dane bool `yaml:"dane" mapstructure:"dane"`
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

func NewOwnerData(name string) *OwnerData {
	return &OwnerData{
		Name:    name,
		RRtypes: NewRRTypeStore(),
	}
}

// RRTypeStore is the RRsets of one owner name. There is one per name in a zone,
// and a name has a handful of types, so they are kept in a slice and searched.
type RRTypeStore struct {
	mu   sync.RWMutex
	sets []typedRRset
}

type typedRRset struct {
	rrtype uint16
	rrset  core.RRset
}

func NewRRTypeStore() *RRTypeStore {
	return &RRTypeStore{}
}

// index is where key is in sets, or -1. The caller holds mu.
func (s *RRTypeStore) index(key uint16) int {
	for i := range s.sets {
		if s.sets[i].rrtype == key {
			return i
		}
	}
	return -1
}

func (s *RRTypeStore) Get(key uint16) (core.RRset, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if i := s.index(key); i >= 0 {
		return s.sets[i].rrset, true
	}
	return core.RRset{}, false
}

// GetOnlyRRSet returns the RRset for key, or zero-value RRset if not found.
func (s *RRTypeStore) GetOnlyRRSet(key uint16) core.RRset {
	rrset, _ := s.Get(key)
	return rrset
}

func (s *RRTypeStore) Set(key uint16, value core.RRset) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if i := s.index(key); i >= 0 {
		s.sets[i].rrset = value
		return
	}
	s.sets = append(s.sets, typedRRset{rrtype: key, rrset: value})
}

func (s *RRTypeStore) Delete(key uint16) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if i := s.index(key); i >= 0 {
		s.sets = slices.Delete(s.sets, i, i+1)
	}
}

func (s *RRTypeStore) Count() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.sets)
}

// Keys returns the types held, in the order they were first set.
func (s *RRTypeStore) Keys() []uint16 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	keys := make([]uint16, len(s.sets))
	for i := range s.sets {
		keys[i] = s.sets[i].rrtype
	}
	return keys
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
	// Records is how many records Removed and Added hold, signatures included:
	// what IxfrLimits.Records bounds.
	Records int
	// Moved is how far the serial had moved since the history began when it
	// was FromSerial, the links trimmed since included. appendDelta sets it.
	Moved uint64
}

// PeerConf.Transport values.
const (
	TransportDo53 = "do53"
	TransportDoT  = "dot"
)

// DefaultPortForPeer returns the default port implied by the peer's transport:
// 853 for DoT (RFC 7858/9103), 53 otherwise.
func DefaultPortForPeer(p PeerConf) string {
	if PeerUsesDoT(p) {
		return "853"
	}
	return "53"
}

// PeerUsesDoT reports whether this peer is configured for XFR-over-TLS.
// ValidatePeerXoT lowercases Transport on the static config path, but
// PeerConfs built programmatically (API/dynamic zones) may not have been
// normalized — so compare case-insensitively rather than assume. Getting
// this wrong silently downgrades an intended DoT pull to plaintext Do53.
func PeerUsesDoT(p PeerConf) bool {
	return strings.EqualFold(strings.TrimSpace(p.Transport), TransportDoT)
}

// TransportLabel names the peer's transport for logging.
func TransportLabel(p PeerConf) string {
	if PeerUsesDoT(p) {
		return TransportDoT
	}
	return TransportDo53
}

// addOnce appends rr unless rrs holds it already. An RRset has a record once
// (RFC 2181 section 5), however the copies are spelled and whatever their TTLs:
// a second copy, dropped in a later version, would delete the record from a
// downstream that applies the difference.
func addOnce(rrs []dns.RR, rr dns.RR) []dns.RR {
	if ContainsRR(rrs, rr) {
		return rrs
	}
	return append(rrs, rr)
}

func (zd *Zone) SortFunc(rr dns.RR, firstSoaSeen bool) bool {
	// The owner keeps the spelling it arrived with. zd.Data folds the key, so
	// the name is found however it is later asked for, while OwnerData.Name and
	// the RR headers still carry what the zone file actually said -- which is
	// what an outgoing AXFR and a written zone file reproduce.
	owner := rr.Header().Name
	rrtype := rr.Header().Rrtype

	//	zd.Logger.Printf("SortFunc: owner=%s rrtype=%s (%d)", owner, dns.TypeToString[rrtype], rrtype)

	var ztype ZoneStore
	var omap OwnerData
	var ok bool

	switch zd.ZoneStore {
	case XfrZone:
		ztype = XfrZone
	case MapZone:
		if omap, ok = zd.Data.Get(owner); !ok {
			omap.Name = owner
			omap.RRtypes = NewRRTypeStore()
		}
		ztype = MapZone
	}

	var tmp core.RRset

	// In-bailiwick test, not a string suffix test. strings.HasSuffix compares
	// bytes, so an owner spelling the zone-name part in another case --
	// www.EXAMPLE.com. in example.com., which is what $ORIGIN EXAMPLE.com. with
	// relative names produces -- failed this check and was silently discarded,
	// unreachable afterwards by any spelling. dns.IsSubDomain folds case as DNS
	// requires and is true for the apex itself.
	if !dns.IsSubDomain(zd.ZoneName, rr.Header().Name) {
		loggerOr(zd.Logger).Printf("*** SortFunc: zone %s: RR %s is not in zone. Ignored.", zd.ZoneName, rr.String())
		return firstSoaSeen
	}

	switch v := rr.(type) {
	case *dns.SOA:
		if !firstSoaSeen {
			// zd.Logger.Printf("SortFunc: zone %s firstSoaSeen is nil. Setting to true", zd.ZoneName)
			firstSoaSeen = true
			zd.ApexLen++
			if ztype == MapZone {
				tmp = omap.RRtypes.GetOnlyRRSet(rrtype)
				tmp.RRs = append(tmp.RRs, rr)
				omap.RRtypes.Set(rrtype, tmp) // mutator-ok: SortFunc: the apex SOA, into a zone being built and not yet published
			}
		}

	case *dns.NSEC:
		// NSEC is a property of the owner, not an RRset of its own: see
		// OwnerData.NSEC. Parsed here so a zone file written by this server --
		// or by anything else -- round-trips, and so a secondary loading a
		// signed zone from disk keeps the chain it was given.
		switch ztype {
		case MapZone:
			omap.NSEC.Name, omap.NSEC.RRtype, omap.NSEC.Class = owner, dns.TypeNSEC, dns.ClassINET
			omap.NSEC.RRs = addOnce(omap.NSEC.RRs, rr)
		}

	case *dns.RRSIG:
		rrt := v.TypeCovered
		switch ztype {
		case MapZone:
			if rrt == dns.TypeNSEC {
				// Follows its NSEC into the property rather than into
				// RRtypes[NSEC], which no longer exists.
				omap.NSEC.Name, omap.NSEC.RRtype, omap.NSEC.Class = owner, dns.TypeNSEC, dns.ClassINET
				omap.NSEC.RRSIGs = addOnce(omap.NSEC.RRSIGs, rr)
				break
			}
			tmp = omap.RRtypes.GetOnlyRRSet(rrt)
			tmp.RRSIGs = addOnce(tmp.RRSIGs, rr)
			omap.RRtypes.Set(rrt, tmp) // mutator-ok: SortFunc: an RRSIG, into a zone being built and not yet published
		}

	default:
		switch ztype {
		case MapZone:
			tmp = omap.RRtypes.GetOnlyRRSet(rrtype)
			tmp.RRs = addOnce(tmp.RRs, rr)
			omap.RRtypes.Set(rrtype, tmp) // mutator-ok: SortFunc: an RRset, into a zone being built and not yet published
		}
	}
	if ztype == MapZone {
		zd.Data.Set(owner, omap) // mutator-ok: SortFunc: the owner, into the Data of a zone being built
	}
	return firstSoaSeen
}

// TransferredApexSOA returns the apex SOA of a just-received zone, or an error
// if the peer did not deliver one.
func (zd *Zone) TransferredApexSOA(upstream string) (*dns.SOA, error) {
	apex, ok := zd.Data.Get(zd.ZoneName)
	if !ok {
		return nil, fmt.Errorf("ZoneTransferIn %s: transfer from %s delivered no apex",
			zd.ZoneName, upstream)
	}
	if apex.RRtypes == nil {
		return nil, fmt.Errorf("ZoneTransferIn %s: apex from %s carries no RRsets",
			zd.ZoneName, upstream)
	}
	soaRRs := apex.RRtypes.GetOnlyRRSet(dns.TypeSOA).RRs
	if len(soaRRs) == 0 {
		return nil, fmt.Errorf("ZoneTransferIn %s: transfer from %s delivered an apex with no SOA",
			zd.ZoneName, upstream)
	}
	soa, ok := soaRRs[0].(*dns.SOA)
	if !ok {
		return nil, fmt.Errorf("ZoneTransferIn %s: apex SOA RRset from %s holds a %T",
			zd.ZoneName, upstream, soaRRs[0])
	}
	return soa, nil
}

// NotifyKeyFor returns the TSIG key name to sign an outbound NOTIFY to target:
// that of the notify peer configured with this address, else of one with
// target's IP (the configured and actual ports may differ). NOKEY when no peer
// matches (e.g. a parent NOTIFY for CSYNC/CDS, which has no notify: entry).
func (zd *Zone) NotifyKeyFor(target string) string {
	for _, p := range zd.Notify {
		if p.Addr == target { // the only way to find a peer configured by name
			return p.Key
		}
	}
	tip, ok := PeerIP(target)
	if !ok {
		return NOKEY
	}
	for _, p := range zd.Notify {
		if pip, ok := PeerIP(p.Addr); ok && pip == tip {
			return p.Key
		}
	}
	return NOKEY
}
