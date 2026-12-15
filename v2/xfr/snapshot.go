package xfr

import (
	core "github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
)

// Snapshot is one published, immutable version of a zone: what a transfer is
// served from and what an IXFR delta is applied to. tdns/v2's zoneSnapshot
// embeds it.
type Snapshot struct {
	Serial    uint32
	SOA       *dns.SOA
	Apex      *OwnerData
	Data      map[string]*OwnerData // keyed by canonical owner name
	IxfrChain []Ixfr
	// Records is the record count of a Server's version: every record it
	// arrived with -- data, RRSIG, NSEC, the SOA once -- as the transfer that
	// brought it counted them (count.go), or the records Publish was given.
	// Kept, never recounted: an IXFR moves it by what its delta removed and
	// added. tdns/v2 keeps a count of its own beside it, which also says
	// whether anything counted, and leaves this 0.
	Records int64
}

// Owner returns the owner data for qname, or nil.
func (s *Snapshot) Owner(qname string) *OwnerData {
	if s == nil {
		return nil
	}
	return s.Data[core.CanonicalizeName(qname)]
}

// SnapshotData turns the zone data a parse or a transfer built into the map a
// Snapshot holds.
func SnapshotData(data *core.NameMap[OwnerData]) map[string]*OwnerData {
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
