/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */
package imr

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	cache "github.com/johanix/tdns/v2/cache"
	core "github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
)

const (
	leftZone   = "child.example."
	leftParent = "192.0.2.1"  // serves example.
	leftGone   = "192.0.2.10" // nsa.child.example., the provider that leaves
	leftStays  = "192.0.2.11" // nsb.child.example., the one that stays
)

// leftUpstream is a DNS client that plays the servers of example. and of
// child.example., and counts the questions each address gets. Both providers
// go on serving the child, the one that has left included.
type leftUpstream struct {
	t  *testing.T
	mu sync.Mutex
	// ns names the servers in the child's NS RRset, the parent's and the
	// child's own.
	ns    []string
	asked map[string]int
}

func (u *leftUpstream) TransportKind() core.Transport { return core.TransportDo53 }

func (u *leftUpstream) Exchange(r *dns.Msg, server string, _ bool) (*dns.Msg, time.Duration, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.asked[server]++
	m := new(dns.Msg)
	m.SetReply(r)
	q := r.Question[0]
	var nsset []dns.RR
	for _, ns := range u.ns {
		nsset = append(nsset, mustRR(u.t, leftZone+" 120 IN NS "+ns))
	}
	switch m.Authoritative = server != leftParent; {
	case server == leftParent:
		m.Ns = nsset
		for _, ns := range u.ns {
			addr := map[string]string{"nsa." + leftZone: leftGone, "nsb." + leftZone: leftStays}[ns]
			m.Extra = append(m.Extra, mustRR(u.t, ns+" 120 IN A "+addr))
		}
	case q.Qtype == dns.TypeNS && core.EqualNames(q.Name, leftZone):
		m.Answer = nsset
	case q.Qtype == dns.TypeA:
		m.Answer = []dns.RR{mustRR(u.t, q.Name+" 60 IN A 192.0.2.80")}
	default:
		m.Ns = []dns.RR{mustRR(u.t, leftZone+" 60 IN SOA nsb."+leftZone+" hostmaster."+leftZone+" 1 3600 600 86400 60")}
	}
	return m, time.Millisecond, nil
}

func (u *leftUpstream) ExchangeWithResult(r *dns.Msg, server string, debug bool) (*dns.Msg, time.Duration, core.ExchangeResult, error) {
	m, rtt, err := u.Exchange(r, server, debug)
	return m, rtt, core.ExchangeResult{WireTransport: core.TransportDo53}, err
}

// A provider that has left a zone gets no more of the zone's queries once the
// new NS RRset is in use, or the old one has expired. It got them for as long
// as the zone's server map lived, minutes past the NS TTL (#1263, #1306).
func TestAProviderThatLeftTheZoneIsNotAsked(t *testing.T) {
	for _, tc := range []struct {
		name  string
		learn func(t *testing.T, imr *Imr) // what happens after the provider has left
		// fromParent says that the parent must be asked again.
		fromParent bool
	}{
		{"the NS RRset expires", func(t *testing.T, imr *Imr) {
			crr := imr.Cache.Peek(leftZone, dns.TypeNS)
			if crr == nil {
				t.Fatal("setup: no NS RRset cached for the zone")
			}
			crr.Expiration = cache.Now().Add(-time.Second)
			imr.Cache.RRsets.Set(fmt.Sprintf("%s::%d", leftZone, dns.TypeNS), *crr)
		}, true},
		{"the zone's own NS RRset is fetched", func(t *testing.T, imr *Imr) {
			resp, err := imr.imrQuery(context.Background(), leftZone, dns.TypeNS, dns.ClassINET, false)
			if err != nil || resp == nil || resp.RRset == nil || len(resp.RRset.RRs) != 1 {
				t.Fatalf("setup: the NS query got %+v, %v", resp, err)
			}
		}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			imr := newTestImr(t)
			up := &leftUpstream{t: t, ns: []string{"nsa." + leftZone, "nsb." + leftZone}, asked: map[string]int{}}
			imr.Cache.DNSClient = map[core.Transport]core.DNSClienter{core.TransportDo53: up}
			parent := imr.Cache.GetOrCreateAuthServer("ns.example.")
			parent.AddAddr(leftParent)
			if err := imr.Cache.AddServers("example.", map[string]*cache.AuthServer{"ns.example.": parent}); err != nil {
				t.Fatal(err)
			}
			ask := func(first, n int) {
				t.Helper()
				for i := first; i < first+n; i++ {
					qname := fmt.Sprintf("host%d.%s", i, leftZone)
					resp, err := imr.imrQuery(context.Background(), qname, dns.TypeA, dns.ClassINET, false)
					if err != nil || resp == nil || resp.RRset == nil {
						t.Fatalf("%s: got %+v, %v, want an answer", qname, resp, err)
					}
				}
			}
			ask(0, 1)
			if held, _ := imr.Cache.ServerMapCopy(leftZone); len(held) != 2 {
				t.Fatalf("setup: the zone has %d servers, want both providers", len(held))
			}

			up.mu.Lock()
			up.ns = []string{"nsb." + leftZone}
			up.mu.Unlock()
			tc.learn(t, imr)
			up.mu.Lock()
			clear(up.asked)
			up.mu.Unlock()

			ask(1, 20)
			up.mu.Lock()
			defer up.mu.Unlock()
			if n := up.asked[leftGone]; n != 0 {
				t.Errorf("the provider that left got %d queries, want none; asked: %v", n, up.asked)
			}
			if up.asked[leftStays] < 20 {
				t.Errorf("the provider that stays got %d queries, want 20", up.asked[leftStays])
			}
			if got := up.asked[leftParent] > 0; got != tc.fromParent {
				t.Errorf("the parent was asked: %v, want %v", got, tc.fromParent)
			}
			if held, _ := imr.Cache.ServerMapCopy(leftZone); len(held) != 1 || held["nsb."+leftZone] == nil {
				t.Errorf("the zone's servers are %v, want only the one that stays", held)
			}
		})
	}
}
