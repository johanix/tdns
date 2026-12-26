/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package main

import (
	"strings"
	"testing"
)

// -4 and -6 must be real flags of the command, and cobra must take them
// anywhere among dog's other arguments, including ahead of "+options", which
// it must leave alone.
func TestDashFourAndSixAreFlags(t *testing.T) {
	fs := rootCmd.PersistentFlags()
	for _, sh := range []string{"4", "6"} {
		if fs.ShorthandLookup(sh) == nil {
			t.Fatalf("no -%s flag registered", sh)
		}
	}
	t.Cleanup(func() { request.IPv4Only, request.IPv6Only = false, false })

	for _, tc := range []struct {
		args       []string
		v4, v6     bool
		wantRemain []string
	}{
		{[]string{"-4", "@192.0.2.1", "example.com", "+dnssec"}, true, false, []string{"@192.0.2.1", "example.com", "+dnssec"}},
		{[]string{"example.com", "-6", "+tcp"}, false, true, []string{"example.com", "+tcp"}},
		{[]string{"-4", "-6"}, true, true, nil},
		{[]string{"--ipv4", "example.com"}, true, false, []string{"example.com"}},
		{[]string{"--ipv6", "example.com"}, false, true, []string{"example.com"}},
	} {
		request.IPv4Only, request.IPv6Only = false, false
		if err := fs.Parse(tc.args); err != nil {
			t.Errorf("Parse(%v): %v", tc.args, err)
			continue
		}
		if request.IPv4Only != tc.v4 || request.IPv6Only != tc.v6 {
			t.Errorf("Parse(%v): ipv4Only=%v ipv6Only=%v, want %v %v", tc.args, request.IPv4Only, request.IPv6Only, tc.v4, tc.v6)
		}
		if got := fs.Args(); strings.Join(got, " ") != strings.Join(tc.wantRemain, " ") {
			t.Errorf("Parse(%v): remaining args %v, want %v", tc.args, got, tc.wantRemain)
		}
	}
}

func TestHelpDocumentsDashFourAndSix(t *testing.T) {
	for _, want := range []string{"-4, --ipv4", "-6, --ipv6", "Address family:"} {
		if !strings.Contains(rootCmd.Long, want) {
			t.Errorf("dog -h does not mention %q", want)
		}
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
	t.Cleanup(func() { request.Reverse = nil })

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
		request.Reverse = nil
		if err := fs.Parse(tc.args); err != nil {
			t.Errorf("Parse(%v): %v", tc.args, err)
			continue
		}
		if strings.Join(request.Reverse, " ") != strings.Join(tc.want, " ") {
			t.Errorf("Parse(%v): -x values %v, want %v", tc.args, request.Reverse, tc.want)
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

// The +discover text belongs in its own section: the URL schemes @server
// takes stay one unbroken list.
func TestHelpListsTheURLSchemes(t *testing.T) {
	want := "selects the transport directly: dns:// udp:// tcp:// tls:// dot:// https://\ndoh:// quic:// doq://."
	if !strings.Contains(rootCmd.Long, want) {
		t.Errorf("dog -h does not list the URL schemes as %q", want)
	}
	head, _, _ := strings.Cut(rootCmd.Long, "Transport discovery:")
	if strings.Contains(head, "+discover") {
		t.Error("dog -h describes +discover before its Transport discovery section")
	}
}
