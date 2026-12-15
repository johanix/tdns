package xfr

import (
	"testing"

	"github.com/miekg/dns"
)

// A record published twice, in two spellings, is held once, so a later version
// that has it once differs in nothing but the SOA.
func TestPublishHoldsARecordOnce(t *testing.T) {
	const zone = "dup.test."
	records := func(extra ...string) []dns.RR {
		t.Helper()
		var rrs []dns.RR
		for _, text := range append([]string{
			zone + " 300 IN SOA ns." + zone + " host." + zone + " 1 3600 600 86400 300",
			zone + " 300 IN NS ns." + zone,
			"www." + zone + " 300 IN CNAME t." + zone,
		}, extra...) {
			rr, err := dns.NewRR(text)
			if err != nil {
				t.Fatal(err)
			}
			rrs = append(rrs, rr)
		}
		return rrs
	}
	server := NewServer(ServerConfig{})
	z, err := server.AddZone(ZoneConfig{Name: zone, Downstreams: []AclEntry{{Prefix: "127.0.0.1/32", Key: NOKEY}}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := z.Publish(records("WWW." + zone + " 600 IN CNAME T." + zone)); err != nil {
		t.Fatal(err)
	}
	held := z.Snapshot().Owner("www." + zone).RRtypes.GetOnlyRRSet(dns.TypeCNAME).RRs
	if len(held) != 1 {
		t.Fatalf("holds %v, want one CNAME", held)
	}
	if _, err := z.Publish(records()); err != nil {
		t.Fatal(err)
	}
	chain := z.Snapshot().IxfrChain
	if len(chain) != 1 {
		t.Fatalf("chain of %d links, want 1", len(chain))
	}
	if len(chain[0].Removed) != 0 || len(chain[0].Added) != 0 {
		t.Errorf("delta removes %v and adds %v, want nothing", chain[0].Removed, chain[0].Added)
	}
}
