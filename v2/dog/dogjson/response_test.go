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

// The SOA after a CNAME is of the target's zone, though the name may be below it.
func TestZoneOfAnAlias(t *testing.T) {
	m := &dns.Msg{
		Answer: []dns.RR{mustRR(t, "a.child.example. 60 IN CNAME missing.example.")},
		Ns:     []dns.RR{mustRR(t, "example. 60 IN SOA ns.example. h.example. 1 2 3 4 5")},
	}
	if got := zoneOf("a.child.example.", m); got != "" {
		t.Errorf("zone %q, want none", got)
	}
}

// The EDNS options are the message's own, whatever the text shows: nothing
// with +short.
func TestEDNSIsTheMessages(t *testing.T) {
	m := new(dns.Msg)
	m.SetEdns0(1232, false)
	m.IsEdns0().Option = []dns.EDNS0{&dns.EDNS0_EDE{InfoCode: dns.ExtendedErrorCodeBlocked, ExtraText: "blocked"}}
	resp := New([]dog.Result{{Msg: m}}, "", "")
	if want := []string{"15 (blocked)"}; resp.Answer == nil || !reflect.DeepEqual(resp.Answer.Edns, want) {
		t.Errorf("answer %+v, want EDNS %q", resp.Answer, want)
	}
}

// One answer of several would look like all there is.
func TestSeveralAnswersAreInTheTextOnly(t *testing.T) {
	resp := New([]dog.Result{{Msg: new(dns.Msg)}, {Msg: new(dns.Msg)}}, "both", "")
	if resp.Answer != nil || resp.Text != "both" || len(resp.Warnings) != 1 {
		t.Errorf("response %+v, want the text and a warning", resp)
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
