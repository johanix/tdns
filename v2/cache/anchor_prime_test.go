/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */
package cache

import (
	"context"
	"errors"
	"testing"
	"time"

	core "github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
)

// An RRSIG RRset is the signatures a client asked for. Nothing covers it, and
// it is served unvalidated.
func TestAnRRSIGRRsetIsInsecure(t *testing.T) {
	rrcache, _ := secCache(t)
	sig, err := dns.NewRR(secWWW + " 300 IN RRSIG A 15 3 300 20270101000000 20260101000000 12345 " + secZone + " AAAA")
	if err != nil {
		t.Fatal(err)
	}
	rrset := &core.RRset{Name: secWWW, RRtype: dns.TypeRRSIG, RRs: []dns.RR{sig}}
	state, err := rrcache.ValidateRRset(context.Background(), rrset)
	if err != nil {
		t.Fatal(err)
	}
	if state != ValidationStateInsecure {
		t.Errorf("state %s, want Insecure", ValidationStateToString[state])
	}
}

// Unsigned data under a DS anchor whose DNSKEY cannot be fetched is Bogus,
// and the parent side is not asked for a DS.
func TestUnsignedDataPrimesTheAnchorBeforeADenialDS(t *testing.T) {
	rrcache := negCache(t)
	ds, err := dns.NewRR(secZone + " 300 IN DS 12345 15 2 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	if err != nil {
		t.Fatal(err)
	}
	rrcache.AddTrustAnchorDS(secZone, []*dns.DS{ds.(*dns.DS)})
	rrcache.ZoneMap.Set(secZone, &Zone{ZoneName: secZone, State: ValidationStateSecure})

	var asked []string
	withFetch(rrcache, func(_ context.Context, qname string, qtype uint16) (*core.RRset, error) {
		asked = append(asked, qname+" "+dns.TypeToString[qtype])
		return nil, errors.New("no answer")
	})

	state, err := rrcache.ValidateRRset(context.Background(), aRRset(t, secWWW, "192.0.2.8"))
	if err != nil {
		t.Fatal(err)
	}
	if state != ValidationStateBogus {
		t.Errorf("state %s, want Bogus", ValidationStateToString[state])
	}
	if len(asked) != 1 || asked[0] != secZone+" DNSKEY" {
		t.Errorf("asked %v, want only %s DNSKEY", asked, secZone)
	}
	if zone, ok := rrcache.ZoneMap.Get(secZone); !ok || zone.GetState() != ValidationStateBogus {
		t.Errorf("anchor zone state %v, want Bogus", zone)
	}
}

func primedAnchorCache(t *testing.T) *RRsetCacheT {
	t.Helper()
	rrcache := negCache(t)
	ds, err := dns.NewRR(secZone + " 300 IN DS 12345 15 2 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	if err != nil {
		t.Fatal(err)
	}
	rrcache.AddTrustAnchorDS(secZone, []*dns.DS{ds.(*dns.DS)})
	rrcache.ZoneMap.Set(secZone, &Zone{ZoneName: secZone, State: ValidationStateSecure})
	return rrcache
}

func TestANewerActivationKeepsTheAnchorSecure(t *testing.T) {
	rrcache := primedAnchorCache(t)
	started := make(chan struct{})
	release := make(chan struct{})
	withFetch(rrcache, func(context.Context, string, uint16) (*core.RRset, error) {
		close(started)
		<-release
		return nil, errors.New("no answer")
	})
	done := make(chan struct{})
	go func() {
		rrcache.primeDSAnchor(context.Background(), secWWW)
		close(done)
	}()
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("DNSKEY fetch did not start")
	}
	rrcache.SetZoneState(secZone, ValidationStateSecure)
	close(release)
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("priming did not finish")
	}
	if zone, ok := rrcache.ZoneMap.Get(secZone); !ok || zone.GetState() != ValidationStateSecure {
		t.Errorf("anchor zone state %v, want Secure", zone)
	}
}

func TestADNSKEYFetchFailureHoldsTheAnchorBogus(t *testing.T) {
	rrcache := primedAnchorCache(t)
	withFetch(rrcache, func(context.Context, string, uint16) (*core.RRset, error) {
		return nil, errors.New("no answer")
	})
	rrcache.primeDSAnchor(context.Background(), secWWW)
	if zone, ok := rrcache.ZoneMap.Get(secZone); !ok || zone.GetState() != ValidationStateBogus {
		t.Errorf("anchor zone state %v, want Bogus", zone)
	}
}
