/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package dog

import (
	"io"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestParseLine(t *testing.T) {
	c, err := ParseLine("dog -4 @https://doh.example:8443/u/1 www.example MX +DO +pr=strict +retry=2 +timeout=7 -x 192.0.2.1 b.example -y k:c2VjcmV0")
	if err != nil {
		t.Fatal(err)
	}
	c.options = nil
	want := Request{Args: c.Request.Args, Reverse: []string{"192.0.2.1"}, IPv4Only: true, TsigKey: "k:c2VjcmV0"}
	if !reflect.DeepEqual(c.Request, want) {
		t.Errorf("request %+v, want %+v", c.Request, want)
	}
	c.Request = Request{}
	if want := (&Command{
		Server: "doh.example", Port: "8443", Path: "/u/1", Transport: "DoH",
		Names: []string{"www.example", "b.example"}, Type: dns.TypeMX,
		Queries: []Query{{"1.2.0.192.in-addr.arpa.", dns.TypeMX}, {"www.example.", dns.TypeMX}, {"b.example.", dns.TypeMX}},
		Options: []GivenOption{{"+dnssec", ""}, {"+privacy", "strict"}, {"+retry", "2"}, {"+time", "7"}},
		Tries:   3, Timeout: 7 * time.Second,
	}); !reflect.DeepEqual(c, want) {
		t.Errorf("command %+v\nwant    %+v", c, want)
	}

	// Without a server, a type or a "dog"; -p overrides the port.
	c, err = ParseLine("-p 5353 example")
	if err != nil || c.Server != "" || c.Port != "5353" || c.Transport != "Do53" || c.Type != 0 || c.Tries != 1 ||
		!slices.Equal(c.Queries, []Query{{"example.", dns.TypeA}}) {
		t.Errorf("command %+v, error %v", c, err)
	}
	for _, line := range []string{"dog +nosuch", "dog -Z x", "dog -h", "dog -x", "dog -x nonsense", "dog 'a'",
		"dog @ftp://x", "dog x IXFR=y", "dog x +tcp +dot", "dog x +erroneous=a.example"} {
		if c, err := ParseLine(line); err == nil {
			t.Errorf("%q: %+v, want an error", line, c)
		}
	}
}

// Every spelling is there once, and every name a rule uses is an option.
func TestOptionTable(t *testing.T) {
	seen := map[string]bool{"-4": true, "-6": true}
	for _, o := range Options {
		for _, name := range append([]string{o.Name}, o.Aliases...) {
			if seen[name] || name != strings.ToLower(name) || !strings.HasPrefix(name, "+") {
				t.Errorf("option %q is there twice, or misspelled", name)
			}
			seen[name] = true
		}
		if o.Label == "" || o.Help == "" {
			t.Errorf("%s has no label or help", o.Name)
		}
	}
	for _, r := range Rules {
		for _, name := range slices.Concat([]string{r.Option}, r.Not, r.Needs) {
			if !seen[name] {
				t.Errorf("rule %+v: no option %s", r, name)
			}
		}
	}
}

// What the rules say dog refuses, Run refuses, before it contacts anything.
func TestRulesAreEnforced(t *testing.T) {
	sample := map[string]string{"+pin": "=AAAA", "+cafile": "=/nonexistent/ca", "+cert": "=/nonexistent/c", "+key": "=/nonexistent/k"}
	ruleError := regexp.MustCompile(`\+discover|encrypted transport|transport options|not with Do|given together|choose ONE|only one of`)
	refused := func(options ...string) {
		t.Helper()
		words := []string{"@192.0.2.1", "www.example"}
		for _, o := range options {
			words = append(words, o+sample[o])
		}
		ctx, asked := checked()
		var err error
		c, perr := ParseLine(strings.Join(words, " "))
		if err = perr; err == nil {
			c.Request.Resolver = "127.0.0.1"
			_, err = c.Request.Run(ctx, io.Discard, io.Discard)
		}
		if err == nil || !ruleError.MatchString(err.Error()) || len(asked()) > 0 {
			t.Errorf("%q: error %v, contacted %q; want it refused for the rule", options, err, asked())
		}
	}
	for _, r := range Rules {
		// A rule that is about something else than the transport is tried over
		// one that the options can be used with.
		over := []string{"+dot"}
		if slices.Contains(r.Needs, "+dot") || slices.Contains(r.Not, "+dot") || r.Option == "+discover" ||
			r.Option == "+dot" || r.Option == "+doq" {
			over = nil
		}
		if r.Needs != nil {
			refused(append(over, r.Option)...)
		}
		for _, other := range r.Not {
			refused(append(over, r.Option, other)...)
			refused(append(over, other, r.Option)...)
		}
	}
}

func TestTypeNames(t *testing.T) {
	names := TypeNames()
	if !slices.Contains(names, "DSYNC") || !slices.Contains(names, "HTTPS") || slices.Contains(names, "OPT") {
		t.Errorf("types %q", names)
	}
}
