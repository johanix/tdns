/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package main

import (
	"strings"
	"testing"

	"github.com/miekg/dns"
)

func TestReverseName(t *testing.T) {
	for _, tc := range []struct {
		addr    string
		want    string
		wantErr string // substring; "" means no error
	}{
		{"192.0.2.1", "1.2.0.192.in-addr.arpa.", ""},
		{"0.0.0.0", "0.0.0.0.in-addr.arpa.", ""},
		{"255.255.255.255", "255.255.255.255.in-addr.arpa.", ""},
		{"2001:db8::1", "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa.", ""},
		{"2001:DB8::ABCD", "d.c.b.a.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa.", ""},
		{"::1", "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.ip6.arpa.", ""},
		// Written as IPv6, so ip6.arpa, as dig does: not 1.2.0.192.in-addr.arpa.
		{"::ffff:192.0.2.1", "1.0.2.0.0.0.0.c.f.f.f.f.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.ip6.arpa.", ""},
		// Fewer than four octets name the reverse zone, as in dig.
		{"192.0.2", "2.0.192.in-addr.arpa.", ""},
		{"10.1", "1.10.in-addr.arpa.", ""},
		{"10", "10.in-addr.arpa.", ""},

		{"", "", "not an IPv4 or IPv6 address"},
		{"192.0.2.256", "", "not an IPv4 or IPv6 address"},
		{"192.0.2.1.5", "", "not an IPv4 or IPv6 address"},
		{"192..2.1", "", "not an IPv4 or IPv6 address"},
		{"192.0.2.", "", "not an IPv4 or IPv6 address"},
		{"192.0.02.1", "", "not an IPv4 or IPv6 address"},
		{"192.0.+2.1", "", "not an IPv4 or IPv6 address"},
		{"192.0.2.-1", "", "not an IPv4 or IPv6 address"},
		{"www.example.com", "", "not an IPv4 or IPv6 address"},
		{"192.0.2.1:53", "", "not an IPv4 or IPv6 address"},
		{"192.0.2.0/24", "", "not an IPv4 or IPv6 address"},
		{"2001:db8::zz", "", "not an IPv4 or IPv6 address"},
		{"2001:db8::/32", "", "not an IPv4 or IPv6 address"},
		// The zone is dropped: the same name as fe80::1. (dig on macOS
		// writes en0's interface index into the address instead.)
		{"fe80::1%en0", "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.e.f.ip6.arpa.", ""},
		{"fe80::1%17", "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.e.f.ip6.arpa.", ""},
	} {
		got, err := reverseName(tc.addr)
		switch {
		case tc.wantErr == "" && (err != nil || got != tc.want):
			t.Errorf("reverseName(%q) = %q, %v; want %q", tc.addr, got, err, tc.want)
		case tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)):
			t.Errorf("reverseName(%q) = %q, %v; want error containing %q", tc.addr, got, err, tc.wantErr)
		case tc.wantErr != "" && !strings.HasPrefix(err.Error(), "-x "+tc.addr+": "):
			t.Errorf("reverseName(%q) error %q does not start with the flag and the argument", tc.addr, err)
		}
	}
}

// A full address gives the same name as miekg's ReverseAddr, the long-standing
// reference in this code base. (The IPv4-mapped form is the one deliberate
// difference: ReverseAddr maps it to in-addr.arpa, dig to ip6.arpa.)
func TestReverseNameMatchesReverseAddr(t *testing.T) {
	for _, addr := range []string{
		"192.0.2.1", "198.51.100.254", "10.0.0.1",
		"2001:db8::1", "2001:db8:1234:5678:9abc:def0:1234:5678", "fe80::1", "::",
	} {
		want, err := dns.ReverseAddr(addr)
		if err != nil {
			t.Fatalf("dns.ReverseAddr(%q): %v", addr, err)
		}
		got, err := reverseName(addr)
		if err != nil || got != want {
			t.Errorf("reverseName(%q) = %q, %v; dns.ReverseAddr says %q", addr, got, err, want)
		}
	}
}

func TestBuildQueries(t *testing.T) {
	for _, tc := range []struct {
		name     string
		reverse  []string
		names    []string
		explicit uint16
		want     []query
	}{
		{"name defaults to A", nil, []string{"www.example.com"}, 0,
			[]query{{"www.example.com.", dns.TypeA}}},
		{"-x defaults to PTR", []string{"192.0.2.1"}, nil, 0,
			[]query{{"1.2.0.192.in-addr.arpa.", dns.TypePTR}}},
		// Each defaults on its own, -x first.
		{"mixed", []string{"192.0.2.1"}, []string{"www.example.com"}, 0,
			[]query{{"1.2.0.192.in-addr.arpa.", dns.TypePTR}, {"www.example.com.", dns.TypeA}}},
		// A type given replaces both defaults.
		{"explicit type wins", []string{"192.0.2"}, []string{"example.com"}, dns.TypeSOA,
			[]query{{"2.0.192.in-addr.arpa.", dns.TypeSOA}, {"example.com.", dns.TypeSOA}}},
		{"repeated -x keeps order", []string{"192.0.2.1", "2001:db8::1"}, nil, 0,
			[]query{
				{"1.2.0.192.in-addr.arpa.", dns.TypePTR},
				{"1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa.", dns.TypePTR},
			}},
		{"nothing", nil, nil, 0, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := buildQueries(tc.reverse, tc.names, tc.explicit)
			if err != nil {
				t.Fatalf("buildQueries: %v", err)
			}
			if len(got) != len(tc.want) {
				t.Fatalf("buildQueries = %v, want %v", got, tc.want)
			}
			for i := range got {
				if got[i] != tc.want[i] {
					t.Errorf("query %d = %v, want %v", i, got[i], tc.want[i])
				}
			}
		})
	}

	// One bad -x fails the run before anything is sent.
	if qs, err := buildQueries([]string{"192.0.2.1", "nope"}, []string{"example.com"}, 0); err == nil {
		t.Errorf("a bad -x gave %v and no error", qs)
	}
}

// -x must be a real flag that takes a value, repeatable, and cobra must take
// it anywhere among dog's other arguments, leaving "+options", "@server" and
// the type alone.
func TestDashXIsAFlag(t *testing.T) {
	fs := rootCmd.PersistentFlags()
	if fs.ShorthandLookup("x") == nil {
		t.Fatal("no -x flag registered")
	}
	t.Cleanup(func() { reverseAddrs = nil })

	for _, tc := range []struct {
		args       []string
		want       []string
		wantRemain []string
	}{
		{[]string{"-x", "192.0.2.1"}, []string{"192.0.2.1"}, nil},
		{[]string{"@192.0.2.53", "-x", "2001:db8::1", "+short"}, []string{"2001:db8::1"}, []string{"@192.0.2.53", "+short"}},
		{[]string{"-x", "192.0.2.1", "-x", "192.0.2.2", "NS"}, []string{"192.0.2.1", "192.0.2.2"}, []string{"NS"}},
		{[]string{"--reverse", "192.0.2", "SOA"}, []string{"192.0.2"}, []string{"SOA"}},
		{[]string{"-x192.0.2.1", "www.example.com"}, []string{"192.0.2.1"}, []string{"www.example.com"}},
	} {
		reverseAddrs = nil
		if err := fs.Parse(tc.args); err != nil {
			t.Errorf("Parse(%v): %v", tc.args, err)
			continue
		}
		if strings.Join(reverseAddrs, " ") != strings.Join(tc.want, " ") {
			t.Errorf("Parse(%v): -x values %v, want %v", tc.args, reverseAddrs, tc.want)
		}
		if got := fs.Args(); strings.Join(got, " ") != strings.Join(tc.wantRemain, " ") {
			t.Errorf("Parse(%v): remaining args %v, want %v", tc.args, got, tc.wantRemain)
		}
	}
}

func TestHelpDocumentsDashX(t *testing.T) {
	for _, want := range []string{"-x addr, --reverse addr", "[name | -x addr]", "Reverse lookups:"} {
		if !strings.Contains(rootCmd.Long, want) {
			t.Errorf("dog -h does not mention %q", want)
		}
	}
	guide, err := readGuideAppDog()
	if err != nil {
		t.Skipf("guide/app-dog.md not readable from here: %v", err)
	}
	for _, want := range []string{"`-x`/`--reverse <addr>`", "### `-x`"} {
		if !strings.Contains(guide, want) {
			t.Errorf("guide/app-dog.md does not mention %q", want)
		}
	}
}
