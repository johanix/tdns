package cache

import (
	"testing"

	"github.com/miekg/dns"
)

func TestExpiredNSMixedCaseForgetsAddrs(t *testing.T) {
	rc := testCache(t)
	setNS(t, rc, "sold.example.", ValidationStateIndeterminate, "ns.sold.example.")
	addServers(t, rc, "sold.example.", false, "ns.sold.example.")
	expireNS(t, rc, "sold.example.")
	if rc.Get("Sold.Example.", dns.TypeNS) != nil {
		t.Fatal("expired NS RRset was served")
	}
	if got := rc.GetOrCreateAuthServer("ns.sold.example.").GetAddrs(); len(got) != 0 {
		t.Errorf("mixed-case expiry left addresses %v", got)
	}
}

func TestSetReferralNSClearsOnlyWhileExpired(t *testing.T) {
	rc := testCache(t)
	setNS(t, rc, "sold.example.", ValidationStateIndeterminate, "ns.sold.example.")
	addServers(t, rc, "sold.example.", false, "ns.sold.example.")
	expireNS(t, rc, "sold.example.")
	ns := rc.Peek("sold.example.", dns.TypeNS)
	put := func() {
		fresh := *ns.RRset
		rc.SetReferralNS("sold.example.", &CachedRRset{Name: "sold.example.", RRtype: dns.TypeNS, Context: ContextReferral, RRset: &fresh})
	}
	put()
	if got := rc.GetOrCreateAuthServer("ns.sold.example.").GetAddrs(); len(got) != 0 {
		t.Fatalf("expired delegation kept addresses %v", got)
	}
	rc.GetOrCreateAuthServer("ns.sold.example.").AddAddr("192.0.2.11")
	put()
	if got := rc.GetOrCreateAuthServer("ns.sold.example.").GetAddrs(); len(got) == 0 {
		t.Error("a live delegation's addresses were cleared")
	}
}

func TestSweepKeepsGlueLearnedDuringSweep(t *testing.T) {
	rc := newSlotsTestCache(4)
	setNS(t, rc, "sold.example.", ValidationStateIndeterminate, "ns.sold.example.")
	addServers(t, rc, "sold.example.", false, "ns.sold.example.")
	expireNS(t, rc, "sold.example.")
	srv := rc.GetOrCreateAuthServer("ns.sold.example.")
	testHookExpiredDelegationSweep = func() { srv.AddAddr("192.0.2.11") }
	t.Cleanup(func() { testHookExpiredDelegationSweep = nil })
	for i := 0; i < 8; i++ {
		rc.GetOrCreateAuthServer("x" + string(rune('a'+i)) + ".example.")
	}
	if got := srv.GetAddrs(); len(got) != 1 || got[0] != "192.0.2.11" {
		t.Errorf("sweep left addresses %v, want the glue learned during the sweep", got)
	}
}
