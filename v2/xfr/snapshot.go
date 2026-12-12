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
