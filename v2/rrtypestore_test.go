package tdns

import (
	"runtime"
	"slices"
	"testing"

	core "github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
)

func TestRRTypeStore(t *testing.T) {
	s := NewRRTypeStore()
	if _, ok := s.Get(dns.TypeA); ok || s.Count() != 0 || len(s.Keys()) != 0 {
		t.Fatal("a new store is not empty")
	}
	for _, rrtype := range []uint16{dns.TypeNS, dns.TypeDS, dns.TypeA} {
		s.Set(rrtype, core.RRset{Name: "x.test.", RRtype: rrtype})
	}
	s.Set(dns.TypeDS, core.RRset{Name: "y.test.", RRtype: dns.TypeDS})
	s.Delete(dns.TypeNS)
	s.Delete(dns.TypeTXT) // not there
	// In the order first set: replacing DS does not move it.
	if keys := s.Keys(); !slices.Equal(keys, []uint16{dns.TypeDS, dns.TypeA}) || s.Count() != 2 {
		t.Errorf("holds %v (count %d), want DS then A", keys, s.Count())
	}
	if rs, ok := s.Get(dns.TypeDS); !ok || rs.Name != "y.test." {
		t.Errorf("DS = %+v, %v, want the replacing RRset", rs, ok)
	}
	if rs := s.GetOnlyRRSet(dns.TypeNS); rs.Name != "" {
		t.Errorf("a deleted type is still there: %+v", rs)
	}
}

// Every owner name has a store, so what one costs is what a large zone pays
// per name. With a sharded map in it, one cost more than 2 kB.
func TestRRTypeStoreIsSmall(t *testing.T) {
	const n = 10000
	rs := core.RRset{Name: "x.test.", RRtype: dns.TypeA}
	stores := make([]*RRTypeStore, n)
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	for i := range stores {
		stores[i] = NewRRTypeStore()
		stores[i].Set(dns.TypeA, rs)
	}
	runtime.ReadMemStats(&after)
	if got := (after.TotalAlloc - before.TotalAlloc) / n; got > 200 {
		t.Errorf("a store with one RRset allocates %d bytes, want at most 200", got)
	}
}
