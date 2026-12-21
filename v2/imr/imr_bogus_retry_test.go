/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 *
 * An answer that validates Bogus from one server of a zone is asked of the
 * zone's other servers before it is served (#1367).
 */
package imr

import (
	"net"
	"slices"
	"strconv"
	"sync"
	"testing"
	"time"

	cache "github.com/johanix/tdns/v2/cache"
	core "github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
)

const (
	msParent = "ms.example."
	msKid    = "kid.ms.example."
	msWWW    = "www." + msKid
	msNX     = "nx." + msKid
	msAlias  = "alias." + msKid // a CNAME to msTarget
	msTarget = "target." + msKid
)

// msLog records, across the zone's servers, who was asked what, in order.
// empty, a question as it is recorded, gets NOERROR with no records and no AA.
// The first answer to the question hold waits for release, once held is closed,
// and with lose is as empty.
type msLog struct {
	mu            sync.Mutex
	asked         []string
	empty, hold   string
	lose          bool
	held, release chan struct{}
}

func (l *msLog) record(who string, s *dsWithdrawnServer) dns.HandlerFunc {
	return func(w dns.ResponseWriter, r *dns.Msg) {
		q := who + " " + dns.CanonicalName(r.Question[0].Name) + " " + dns.TypeToString[r.Question[0].Qtype]
		l.mu.Lock()
		l.asked = append(l.asked, q)
		hold := q == l.hold
		if hold {
			l.hold = ""
		}
		l.mu.Unlock()
		if hold {
			close(l.held)
			<-l.release
		}
		if q == l.empty || hold && l.lose {
			m := new(dns.Msg)
			_ = w.WriteMsg(m.SetReply(r))
			return
		}
		s.ServeDNS(w, r)
	}
}

func (l *msLog) since(n int) []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.Clone(l.asked[n:])
}

// msZone is a server of kid.ms.example.'s data, its addresses addr, signed by
// zsk: all of the zone but its DNSKEY RRset.
func msZone(t *testing.T, from, until time.Time, zsk *fwdSecKey, addr string) *dsWithdrawnServer {
	t.Helper()
	sign := func(s string) []dns.RR { return zsk.signAt(t, from, until, fwdSecRR(t, s)) }
	soa := sign(msKid + " 300 IN SOA ns." + msKid + " hostmaster." + msKid + " 1 7200 3600 604800 300")
	return &dsWithdrawnServer{table: map[string]*dns.Msg{
		msWWW + " A":  {Answer: sign(msWWW + " 300 IN A " + addr)},
		msWWW + " MX": {Ns: slices.Concat(soa, sign(msWWW+" 300 IN NSEC "+msKid+" A RRSIG NSEC"))},
		msNX + " A": {MsgHdr: dns.MsgHdr{Rcode: dns.RcodeNameError}, Ns: slices.Concat(soa,
			sign(msAlias+" 300 IN NSEC "+msTarget+" CNAME RRSIG NSEC"),
			sign(msKid+" 300 IN NSEC "+msAlias+" NS SOA RRSIG NSEC DNSKEY"))},
		msAlias + " A":  {Answer: sign(msAlias + " 300 IN CNAME " + msTarget)},
		msTarget + " A": {Answer: sign(msTarget + " 300 IN A " + addr)},
	}}
}

// msZones is what msImr's two providers serve.
type msZones struct {
	ds      func(aKSK, bKSK *fwdSecKey) []dns.RR // the parent's DS RRset; one for A's KSK when nil
	dropB   bool                                 // A's DNSKEY RRset no longer holds B's ZSK
	tamperB bool                                 // B's www answer altered after it was signed
}

// msImr is a resolver with a trust anchor for ms.example., and stubs that lead
// to kid.ms.example.'s two providers, A on 127.0.0.1 and B on ::1. bFirst makes
// B's servers the fastest, which are asked first.
func msImr(t *testing.T, start time.Time, z msZones, lg *msLog) (imr *Imr, bFirst func()) {
	t.Helper()
	from, until := start.Add(-time.Hour), start.Add(7*24*time.Hour)
	answer := func(rrs ...dns.RR) *dns.Msg { return &dns.Msg{Answer: rrs} }
	pk := newFwdSecKey(t, msParent)
	aKSK, bKSK := newFwdSecKey(t, msKid), newFwdSecKey(t, msKid)
	aZSK, bZSK := newFwdSecKeyWithFlags(t, msKid, 256), newFwdSecKeyWithFlags(t, msKid, 256)
	ds := []dns.RR{aKSK.dnskey.ToDS(dns.SHA256)}
	if z.ds != nil {
		ds = z.ds(aKSK, bKSK)
	}
	for _, d := range ds {
		d.Header().Ttl = 3600
	}
	srvA, srvB := msZone(t, from, until, aZSK, "192.0.2.1"), msZone(t, from, until, bZSK, "192.0.2.2")
	if z.tamperB {
		srvB.table[msWWW+" A"].Answer[0].(*dns.A).A = net.ParseIP("192.0.2.66")
	}
	keysA := []dns.RR{dns.Copy(aKSK.dnskey), dns.Copy(aZSK.dnskey)}
	if !z.dropB {
		keysA = append(keysA, dns.Copy(bZSK.dnskey))
	}
	srvA.set(msParent+" DNSKEY", answer(pk.signAt(t, from, until, dns.Copy(pk.dnskey))...))
	srvA.set(msKid+" DS", answer(pk.signAt(t, from, until, ds...)...))
	srvA.set(msKid+" DNSKEY", answer(aKSK.signAt(t, from, until, keysA...)...))
	srvB.set(msKid+" DNSKEY", answer(bKSK.signAt(t, from, until, dns.Copy(bKSK.dnskey), dns.Copy(bZSK.dnskey), dns.Copy(aZSK.dnskey))...))
	port := startRefDouble(t, net.IPv4(127, 0, 0, 1), 0, lg.record("a", srvA))
	startRefDouble(t, net.IPv6loopback, port, lg.record("b", srvB))

	imr = newTestImr(t)
	imr.Options[OptUseTransportSignals] = "false"
	imr.Cache.DnskeyCache = cache.NewDnskeyCache()
	imr.Cache.DNSClient[core.TransportDo53] = core.NewDNSClient(core.TransportDo53, strconv.Itoa(port), nil)
	imr.Cache.DNSClient[core.TransportDo53TCP] = core.NewDNSClient(core.TransportDo53TCP, strconv.Itoa(port), nil)
	if err := imr.Cache.AddStub(msParent, []cache.AuthServer{{Name: "ns." + msParent, Addrs: []string{"127.0.0.1"}}}); err != nil {
		t.Fatalf("AddStub: %v", err)
	}
	if err := imr.Cache.AddStub(msKid, []cache.AuthServer{
		{Name: "ns-a." + msKid, Addrs: []string{"127.0.0.1"}},
		{Name: "ns-b." + msKid, Addrs: []string{"::1", "0::1"}}, // two addresses, asked once
	}); err != nil {
		t.Fatalf("AddStub: %v", err)
	}
	imr.Cache.AddTrustAnchorKey(msParent, pk.dnskey)
	imr.Cache.ZoneMap.Set(msParent, &cache.Zone{ZoneName: msParent, State: cache.ValidationStateSecure})
	bFirst = func() {
		sm, _ := imr.Cache.ServerMap.Get(msKid)
		sm[cache.ServerKey("ns-a."+msKid)].RecordRTT("127.0.0.1", core.TransportDo53, 150*time.Millisecond)
		sm[cache.ServerKey("ns-b."+msKid)].RecordRTT("::1", core.TransportDo53, time.Millisecond)
	}
	bFirst()
	return imr, bFirst
}

// kid.ms.example. is signed by two providers, A and B, as RFC 8901 model 2
// has it: each signs its own DNSKEY RRset, which holds both ZSKs, with its own
// KSK only. B's servers are the fastest, so they are asked first. When the
// parent holds no DS for B's KSK (B is leaving), B's DNSKEY RRset is Bogus and
// A's is Secure: the resolver asks A, and B's answer, signed by B's ZSK,
// validates with A's keys. Once A has dropped B's ZSK it does not, and the
// answer is asked of A too. Before #1367 the walk ended at B, and every answer
// from the zone was SERVFAIL.
func TestABogusAnswerFromOneServerIsAskedOfAnother(t *testing.T) {
	keys := []string{"b " + msKid + " DNSKEY", "a " + msKid + " DNSKEY"}
	cases := []struct {
		name  string
		zones msZones
		empty string // msLog.empty
		qname string // msWWW when empty
		qtype uint16 // A when 0
		rcode int
		ede   uint16
		cd    int      // the records a client with CD gets, when not 0
		want  []string // the questions asked, in order
	}{
		{
			name:  "B's DNSKEY RRset has no DS",
			rcode: dns.RcodeSuccess,
			want:  []string{"b " + msWWW + " A", keys[0], keys[1]},
		},
		{
			name: "and A has dropped B's ZSK", zones: msZones{dropB: true},
			rcode: dns.RcodeSuccess,
			want:  []string{"b " + msWWW + " A", keys[0], keys[1], "a " + msWWW + " A"},
		},
		{
			name: "and the answer is an NXDOMAIN", zones: msZones{dropB: true}, qname: msNX,
			rcode: dns.RcodeNameError,
			want:  []string{"b " + msNX + " A", keys[0], keys[1], "a " + msNX + " A"},
		},
		{
			name: "and the answer is a NODATA", zones: msZones{dropB: true}, qtype: dns.TypeMX,
			rcode: dns.RcodeSuccess,
			want:  []string{"b " + msWWW + " MX", keys[0], keys[1], "a " + msWWW + " MX"},
		},
		{
			// The chain is followed from A's link, not B's.
			name: "and the answer is a CNAME", zones: msZones{dropB: true}, qname: msAlias,
			rcode: dns.RcodeSuccess,
			want: []string{"b " + msAlias + " A", keys[0], keys[1], "a " + msAlias + " A",
				"b " + msTarget + " A", "a " + msTarget + " A"},
		},
		{
			// B's Bogus answer stands, with the EDE that says why.
			name: "and A sends neither data nor a denial", zones: msZones{dropB: true}, empty: "a " + msWWW + " A",
			rcode: dns.RcodeServerFailure, ede: dns.ExtendedErrorCodeDNSKEYMissing, cd: 2,
			want: []string{"b " + msWWW + " A", keys[0], keys[1], "a " + msWWW + " A"},
		},
		{
			// The chain is followed from B's link: a client with CD gets it.
			name: "and A sends no CNAME", zones: msZones{dropB: true}, empty: "a " + msAlias + " A", qname: msAlias,
			rcode: dns.RcodeServerFailure, ede: dns.ExtendedErrorCodeDNSKEYMissing, cd: 4,
			want: []string{"b " + msAlias + " A", keys[0], keys[1], "a " + msAlias + " A",
				"b " + msTarget + " A", "a " + msTarget + " A"},
		},
		{
			// B's denial stands: a client with CD gets it, SOA and NSECs.
			name: "and A sends no denial", zones: msZones{dropB: true}, empty: "a " + msNX + " A", qname: msNX,
			rcode: dns.RcodeServerFailure, ede: dns.ExtendedErrorCodeDNSKEYMissing, cd: 6,
			want: []string{"b " + msNX + " A", keys[0], keys[1], "a " + msNX + " A"},
		},
		{
			name: "B's answer fails its own signature",
			zones: msZones{tamperB: true, ds: func(a, b *fwdSecKey) []dns.RR {
				return []dns.RR{a.dnskey.ToDS(dns.SHA256), b.dnskey.ToDS(dns.SHA256)}
			}},
			rcode: dns.RcodeSuccess,
			want:  []string{"b " + msWWW + " A", "b " + msKid + " DNSKEY", "a " + msWWW + " A"},
		},
		{
			// Every server is asked for the keys once, and the answer, which
			// fails through them, is not asked of another server.
			name: "no DNSKEY RRset has a DS",
			zones: msZones{ds: func(*fwdSecKey, *fwdSecKey) []dns.RR {
				return []dns.RR{newFwdSecKey(t, msKid).dnskey.ToDS(dns.SHA256)}
			}},
			rcode: dns.RcodeServerFailure,
			ede:   dns.ExtendedErrorCodeDNSKEYMissing,
			want:  []string{"b " + msWWW + " A", "b " + msKid + " DNSKEY", "a " + msKid + " DNSKEY"},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			start := time.Now().Truncate(time.Second)
			path := startTestDataClock(t, start)
			qname, qtype := c.qname, c.qtype
			if qname == "" {
				qname = msWWW
			}
			if qtype == 0 {
				qtype = dns.TypeA
			}

			lg := &msLog{empty: c.empty}
			imr, bFirst := msImr(t, start, c.zones, lg)
			for i, after := range []time.Duration{0, 0, 301 * time.Second} {
				writeFaketimeFile(t, path, start.Add(after))
				bFirst()
				n := len(lg.since(0))
				got := askKid(t, imr, qname, qtype)
				asked := zoneQuestions(lg.since(n))
				secure := c.rcode != dns.RcodeServerFailure
				if got.Rcode != c.rcode || got.AuthenticatedData != secure || edeOf(got) != c.ede {
					t.Errorf("round %d: %s AD=%v EDE %d; want %s AD=%v EDE %d. Asked: %v\n%s", i,
						dns.RcodeToString[got.Rcode], got.AuthenticatedData, edeOf(got),
						dns.RcodeToString[c.rcode], secure, c.ede, asked, got)
				}
				if c.cd != 0 {
					if m := askKidCD(t, imr, qname, qtype, true); m.Rcode == dns.RcodeServerFailure || len(m.Answer)+len(m.Ns) != c.cd {
						t.Errorf("round %d: with CD: %s, %d records; want %d and no SERVFAIL", i, dns.RcodeToString[m.Rcode], len(m.Answer)+len(m.Ns), c.cd)
					}
				}
				want := c.want
				if i == 1 {
					want = nil // served from the cache
				}
				if !slices.Equal(asked, want) {
					t.Errorf("round %d: the zone's servers were asked %v; want %v", i, asked, want)
				}
			}
		})
	}
}

// zoneQuestions keeps the questions about kid's own names: the parent's
// DNSKEY and kid's DS, asked of the parent, are not the zone's walk.
func zoneQuestions(asked []string) []string {
	var out []string
	for _, q := range asked {
		if !slices.Contains([]string{"a " + msParent + " DNSKEY", "a " + msKid + " DS"}, q) {
			out = append(out, q)
		}
	}
	return out
}

// One server's Bogus answer is not the zone's until the others have been asked.
// While a walk that has it from B waits for A, nothing Bogus is cached, and the
// same question asked meanwhile is Secure. B's answer was cached at once: a
// client that found its DNSKEY RRset there took the zone's keys for Bogus, and
// got SERVFAIL for bogus-ttl. When A's reply to the walk is lost, B's answer does
// not replace the Secure one cached meanwhile.
func TestABogusAnswerIsNotCachedWhileAnotherServerIsAsked(t *testing.T) {
	for _, c := range []struct {
		name, qname, hold string
		lose              bool
	}{
		{"the DNSKEY RRset", msWWW, "a " + msKid + " DNSKEY", false},
		{"the answer", msWWW, "a " + msWWW + " A", false},
		{"a CNAME", msAlias, "a " + msAlias + " A", false},
		{"the answer, and A's is lost", msWWW, "a " + msWWW + " A", true},
		{"a CNAME, and A's is lost", msAlias, "a " + msAlias + " A", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			lg := &msLog{hold: c.hold, lose: c.lose, held: make(chan struct{}), release: make(chan struct{})}
			imr, _ := msImr(t, time.Now(), msZones{dropB: true}, lg)
			release := sync.OnceFunc(func() { close(lg.release) })
			defer release()
			first := make(chan *dns.Msg, 1)
			go func() {
				defer close(first)
				first <- askKid(t, imr, c.qname, dns.TypeA)
			}()
			select {
			case <-lg.held:
			case m := <-first:
				t.Fatalf("answered without asking A:\n%s", m)
			}
			for key, e := range imr.Cache.RRsets.Items() {
				if e.State == cache.ValidationStateBogus {
					t.Errorf("%s is cached Bogus before A has answered", key)
				}
			}
			if m := askKid(t, imr, c.qname, dns.TypeA); !m.AuthenticatedData {
				t.Errorf("asked meanwhile: %s EDE %d, no AD", dns.RcodeToString[m.Rcode], edeOf(m))
			}
			release()
			if m := <-first; m == nil || !m.AuthenticatedData && !c.lose {
				t.Errorf("once A has answered: no AD\n%s", m)
			}
			if m := askKid(t, imr, c.qname, dns.TypeA); !m.AuthenticatedData {
				t.Errorf("asked afterwards: %s EDE %d, no AD", dns.RcodeToString[m.Rcode], edeOf(m))
			}
		})
	}
}
