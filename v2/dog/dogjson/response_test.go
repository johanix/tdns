/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package dogjson

import (
	"errors"
	"reflect"
	"testing"

	"github.com/johanix/tdns/v2/dog"
	"github.com/miekg/dns"
)

func mustRR(t *testing.T, s string) dns.RR {
	t.Helper()
	rr, err := dns.NewRR(s)
	if err != nil {
		t.Fatal(err)
	}
	return rr
}

func TestZoneOf(t *testing.T) {
	soa := "example.net. 60 IN SOA ns.example.net. h.example.net. 1 2 3 4 5"
	sig := "www.example.net. 60 IN RRSIG A 13 3 60 20270101000000 20261201000000 1 example.net. AAAA"
	for _, c := range []struct{ name, rr, want string }{
		{"a.b.example.net.", soa, "example.net."},
		{"www.example.com.", soa, ""}, // a CNAME led to another zone
		{"www.example.net.", sig, "example.net."},
		{"www.example.net.", "www.example.net. 60 IN A 192.0.2.1", ""},
	} {
		if got := zoneOf(c.name, &dns.Msg{Ns: []dns.RR{mustRR(t, c.rr)}}); got != c.want {
			t.Errorf("%s with %q: %q, want %q", c.name, c.rr, got, c.want)
		}
	}
}

func TestChainSteps(t *testing.T) {
	root := dog.ChainLink{Zone: ".", Status: dog.ChainStatusSecure}
	alias := dog.ChainHop{Links: []dog.ChainLink{root, {Zone: "net."}},
		Leaf: dog.ChainLeaf{Qname: "a.net.", Qtype: dns.TypeCNAME}}
	c := newChain(dog.Result{Chain: &dog.ChainResult{
		Qname: "a.net.", Qtype: dns.TypeA, Status: dog.ChainStatusSecure,
		Aliases: []dog.ChainHop{alias},
		Links:   []dog.ChainLink{root, {Zone: "org."}},
		Leaf:    dog.ChainLeaf{Qname: "b.org.", Qtype: dns.TypeA, Rcode: dns.RcodeNameError},
	}})
	var titles []string
	for _, s := range c.Steps {
		titles = append(titles, s.Title)
	}
	if want := []string{". (root)", "net.", "a.net. CNAME", "org.", "b.org. A"}; !reflect.DeepEqual(titles, want) {
		t.Errorf("steps %q, want %q", titles, want)
	}
	if c.Zone != "net." || c.Status != "secure" {
		t.Errorf("zone %q, status %q", c.Zone, c.Status)
	}
}

// A query that failed says nothing about which records the name has.
func TestFailedAnswerStep(t *testing.T) {
	leaf := dog.ChainLeaf{Qname: "a.net.", Qtype: dns.TypeA, Err: errors.New("SERVFAIL"), Notes: []string{"failed"}}
	if s := answerStep(leaf); len(s.Lines) != 0 || len(s.Notes) != 1 {
		t.Errorf("step %+v, want only the note", s)
	}
}
