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
	saleZone   = "sold.example."
	saleParent = "192.0.2.1"
	saleOld    = "192.0.2.10"
	saleNew    = "192.0.2.11"
	saleNS     = "ns." + saleZone
)

// saleUpstream plays the parent and both addresses of the child's nameserver.
// The old address keeps answering after the parent has glued the new one.
type saleUpstream struct {
	t     *testing.T
	mu    sync.Mutex
	sold  bool
	asked map[string]int
}

func (u *saleUpstream) TransportKind() core.Transport { return core.TransportDo53 }

func (u *saleUpstream) Exchange(r *dns.Msg, server string, _ bool) (*dns.Msg, time.Duration, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.asked[server]++
	m := new(dns.Msg)
	m.SetReply(r)
	q := r.Question[0]
	switch server {
	case saleParent:
		glue := saleOld
		if u.sold {
			glue = saleNew
		}
		m.Ns = []dns.RR{mustRR(u.t, saleZone+" 120 IN NS "+saleNS)}
		m.Extra = []dns.RR{mustRR(u.t, saleNS+" 120 IN A "+glue)}
	case saleOld, saleNew:
		m.Authoritative = true
		addr := "192.0.2.80"
		if server == saleNew {
			addr = "192.0.2.81"
		}
		if q.Qtype == dns.TypeA {
			m.Answer = []dns.RR{mustRR(u.t, q.Name+" 60 IN A "+addr)}
		} else {
			m.Ns = []dns.RR{mustRR(u.t, saleZone+" 60 IN SOA "+saleNS+" hostmaster."+saleZone+" 1 3600 600 86400 60")}
		}
	default:
		return nil, 0, fmt.Errorf("unexpected server %s", server)
	}
	return m, time.Millisecond, nil
}

func (u *saleUpstream) ExchangeWithResult(r *dns.Msg, server string, debug bool) (*dns.Msg, time.Duration, core.ExchangeResult, error) {
	m, rtt, err := u.Exchange(r, server, debug)
	return m, rtt, core.ExchangeResult{WireTransport: core.TransportDo53}, err
}

// After the delegation expires, the parent is asked again and the nameserver
// is reached at the address the new referral gives. The address learned with
// the previous delegation stays on the shared nameserver otherwise, and the
// old server still answers.
func TestExpiredDelegationUsesTheNewGlue(t *testing.T) {
	imr := newTestImr(t)
	up := &saleUpstream{t: t, asked: map[string]int{}}
	imr.Cache.DNSClient = map[core.Transport]core.DNSClienter{core.TransportDo53: up}
	parent := imr.Cache.GetOrCreateAuthServer("ns.example.")
	parent.AddAddr(saleParent)
	if err := imr.Cache.AddServers("example.", map[string]*cache.AuthServer{"ns.example.": parent}); err != nil {
		t.Fatal(err)
	}

	resp, err := imr.imrQuery(context.Background(), "www."+saleZone, dns.TypeA, dns.ClassINET, false)
	if err != nil || resp == nil || resp.RRset == nil || len(resp.RRset.RRs) != 1 {
		t.Fatalf("first query: got %+v, %v", resp, err)
	}
	if got := resp.RRset.RRs[0].(*dns.A).A.String(); got != "192.0.2.80" {
		t.Fatalf("first query answered %s, want the old server's address", got)
	}

	// The answer's own TTL has to end too, or the next query is served from
	// the cache and never reaches a server. The delegation is what this
	// checks: once both have expired, the parent is asked again.
	for _, exp := range []struct {
		name  string
		qtype uint16
	}{
		{saleZone, dns.TypeNS},
		{"www." + saleZone, dns.TypeA},
		{saleNS, dns.TypeA},
	} {
		crr := imr.Cache.Peek(exp.name, exp.qtype)
		if crr == nil {
			t.Fatalf("setup: no %s %s cached", exp.name, dns.TypeToString[exp.qtype])
		}
		crr.Expiration = cache.Now().Add(-time.Second)
		imr.Cache.RRsets.Set(fmt.Sprintf("%s::%d", exp.name, exp.qtype), *crr)
	}

	up.mu.Lock()
	up.sold = true
	clear(up.asked)
	up.mu.Unlock()

	resp, err = imr.imrQuery(context.Background(), "www."+saleZone, dns.TypeA, dns.ClassINET, false)
	if err != nil || resp == nil || resp.RRset == nil || len(resp.RRset.RRs) != 1 {
		t.Fatalf("query after the delegation expired: got %+v, %v", resp, err)
	}
	if got := resp.RRset.RRs[0].(*dns.A).A.String(); got != "192.0.2.81" {
		t.Errorf("query after the delegation expired answered %s, want the new server's address", got)
	}
	up.mu.Lock()
	defer up.mu.Unlock()
	if up.asked[saleParent] == 0 {
		t.Error("the parent was not asked again after the delegation expired")
	}
	if up.asked[saleOld] != 0 {
		t.Errorf("the old address got %d queries after the new referral, want none; asked %v", up.asked[saleOld], up.asked)
	}
	if up.asked[saleNew] == 0 {
		t.Errorf("the new address was not asked; asked %v", up.asked)
	}
}
