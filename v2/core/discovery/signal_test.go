/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 *
 * Pins the transport signal reader (ReadSignal) to the reading rules R1 to
 * R10 of the DoH design, and the generic SVCB layer (ReadSVCB) under it.
 */

package discovery

import (
	"fmt"
	"strings"
	"testing"

	"github.com/miekg/dns"
)

const sigOwner = "_dns.ns1.example.test."

// epString is an endpoint as the tests compare it:
// transport:weight@target:port, target "self" for the server itself, and
// for doh its path and HTTP versions.
func epString(e SignalEndpoint) string {
	tgt := "self"
	if !e.Self {
		tgt = strings.TrimSuffix(e.Target, ".")
	}
	s := fmt.Sprintf("%s:%d@%s:%d", e.Transport, e.Weight, tgt, e.Port)
	if e.Transport == KindDoH {
		s += " " + e.DoHPath + " " + strings.Join(e.HTTP, ",")
	}
	return s
}

func epsStr(eps []SignalEndpoint) string {
	var out []string
	for _, e := range eps {
		out = append(out, epString(e))
	}
	return strings.Join(out, " | ")
}

// readAt reads records, given without owner, class and TTL, as the signal
// of sigOwner.
func readAt(t *testing.T, opts SignalOptions, records ...string) Signal {
	t.Helper()
	var lines []string
	for _, r := range records {
		lines = append(lines, sigOwner+" 60 IN SVCB "+r)
	}
	return ReadSignal(sigOwner, rrs(t, lines...), nil, opts)
}

// The examples of the design, section 4, each read as the RRset it is.
func TestReadSignalDesignExamples(t *testing.T) {
	for _, c := range []struct {
		records []string
		source  string
		want    string // the combined endpoints
	}{
		// R3: doh over h2, port 443, path /dns-query.
		{[]string{`1 . oots="doh:100"`}, SourceOOTS,
			"doh:100@self:443 /dns-query h2"},
		// R2, R7: h2 and h3 on the same port.
		{[]string{`1 . oots="doh:100" alpn=h2,h3 dohpath=/dns-query{?dns}`},
			SourceOOTS, "doh:100@self:443 /dns-query{?dns} h2,h3"},
		// h3 alone, on the record's port.
		{[]string{`1 . oots="doh:100" alpn=h3 port=1234 dohpath=/q{?dns}`},
			SourceOOTS, "doh:100@self:1234 /q{?dns} h3"},
		// R1: oots leaves doh out, so alpn cannot add it.
		{[]string{`1 . oots="dot:100" alpn=dot,h2 dohpath=/q{?dns}`},
			SourceOOTS, "dot:100@self:853"},
		// R3: no HTTP version in alpn, doh over h2 at /dns-query.
		{[]string{`1 . oots="doh:50,dot:50" alpn=dot`}, SourceOOTS,
			"dot:50@self:853 | doh:50@self:443 /dns-query h2"},
		// R5: alpn names h2 and there is no dohpath: nothing, dot too.
		{[]string{`1 . oots="doh:100,dot:100" alpn=h2`}, "", ""},
		// R4: RFC 9461 section 7's example, each at weight 100.
		{[]string{`1 . alpn=dot,doq,h2,h3 dohpath=/q{?dns}`}, SourceALPN,
			"dot:100@self:853 | doq:100@self:853 | doh:100@self:443 /q{?dns} h2,h3"},
		// R5: no oots, no dohpath: nothing, dot included.
		{[]string{`1 . alpn=dot,h2`}, "", ""},
		// R6: a dohpath without the dns variable is accepted.
		{[]string{`1 . oots="doh:100" alpn=h2 dohpath=/whatever`}, SourceOOTS,
			"doh:100@self:443 /whatever h2"},
		// R10: the RRset has oots, so the record without it is ignored.
		{[]string{`1 . oots="dot:100"`, `2 . alpn=h2,h3 dohpath=/q{?dns}`},
			SourceOOTS, "dot:100@self:853"},
		// R8: the priority 1 record wins doh; the h3 record loses it.
		{[]string{`1 . oots="doh:100" alpn=h2 port=1234 dohpath=/q{?dns}`,
			`2 . oots="doh:100" alpn=h3 port=4321 dohpath=/q{?dns}`},
			SourceOOTS, "doh:100@self:1234 /q{?dns} h2"},
	} {
		s := readAt(t, SignalOptions{}, c.records...)
		if s.Source != c.source || epsStr(s.Endpoints) != c.want {
			t.Errorf("%q:\n got %q %s\nwant %q %s", c.records, s.Source,
				epsStr(s.Endpoints), c.source, c.want)
		}
	}
}

// R5 (D8): a record whose alpn names an HTTP version and that has no
// dohpath is ignored as a whole, and says why; the other records stay.
func TestReadSignalHTTPWithoutDohpathDropsTheRecord(t *testing.T) {
	s := readAt(t, SignalOptions{},
		`1 . alpn=dot,h3 port=8853`,
		`2 . alpn=doq`)
	if s.Source != SourceALPN || epsStr(s.Endpoints) != "doq:100@self:853" ||
		strings.Join(s.Ignored, ",") != "h3 without dohpath" {
		t.Errorf("signal %s, ignored %q", epsStr(s.Endpoints), s.Ignored)
	}
	// A record rejected that way does not count for R10 either: it is
	// as if it were not there.
	s = readAt(t, SignalOptions{},
		`1 . oots="doh:100,dot:100" alpn=h2`,
		`2 . alpn=doq`)
	if s.Source != SourceALPN || epsStr(s.Endpoints) != "doq:100@self:853" {
		t.Errorf("rejected oots record: %s %s", s.Source, epsStr(s.Endpoints))
	}
}

// D1: a record whose oots names no transport tdns knows offers nothing, and
// its alpn is not read in its place (R1); the RRset still has oots, so its
// records without oots are ignored (R10).
func TestReadSignalUnknownOOTSDoesNotFallBackToALPN(t *testing.T) {
	s := readAt(t, SignalOptions{},
		`1 . oots="future:50" alpn=dot`,
		`2 . alpn=doq`)
	if s.Source != "" || len(s.Endpoints) != 0 ||
		strings.Join(s.Ignored, ",") != `oots token "future",record without oots` {
		t.Errorf("signal %q %s, ignored %q", s.Source, epsStr(s.Endpoints), s.Ignored)
	}
}

// D2: in a record without oots only the RFC ALPNs count: dot, doq, and h2
// and h3 (with a dohpath) as doh. The oots tokens are not ALPNs.
func TestReadSignalALPNValues(t *testing.T) {
	s := readAt(t, SignalOptions{}, `1 . alpn=udp,tcp,do53,doh,dot,http/1.1`)
	if epsStr(s.Endpoints) != "dot:100@self:853" ||
		strings.Join(s.Ignored, ",") != "alpn udp,alpn tcp,alpn do53,alpn doh,alpn http/1.1" {
		t.Errorf("signal %s, ignored %q", epsStr(s.Endpoints), s.Ignored)
	}
	s = readAt(t, SignalOptions{}, `1 . port=853`)
	if s.Source != "" || strings.Join(s.Ignored, ",") != "no alpn" {
		t.Errorf("no alpn: %q, ignored %q", s.Source, s.Ignored)
	}
}

// D3: the keys a signal acts on may be mandatory, the TLSA key and the
// hints among them; any other makes the record unusable, and so does a
// mandatory key the record does not hold (RFC 9460 section 8).
func TestReadSignalMandatoryKeys(t *testing.T) {
	s := readAt(t, SignalOptions{},
		`1 . oots="dot:30" mandatory=ipv4hint,dohpath,key65281 dohpath=/q ipv4hint=192.0.2.1 key65281=abc`,
		`2 . oots="doq:30" mandatory=key65000 key65000=x`,
		`3 . oots="doh:30" mandatory=port`)
	if epsStr(s.Endpoints) != "dot:30@self:853" ||
		strings.Join(s.Ignored, ",") != "mandatory key65000,mandatory port absent" {
		t.Errorf("signal %s, ignored %q", epsStr(s.Endpoints), s.Ignored)
	}
}

// D4: a port on the bad-port list sends the record's transports to the
// server itself on their default ports, a record with a target included;
// any other port is used as given.
func TestReadSignalBadPort(t *testing.T) {
	var lines []string
	for _, r := range []string{
		`1 dot.example.test. port=22 oots="dot:30" ipv4hint=192.0.2.8`,
		`1 . port=25 oots="udp:100"`,
		`1 . port=5353 oots="tcp:40"`,
		`1 . port=853 oots="doq:20"`,
	} {
		lines = append(lines, sigOwner+" 60 IN SVCB "+r)
	}
	s := ReadSignal(sigOwner, rrs(t, lines...),
		rrs(t, "dot.example.test. 60 IN A 192.0.2.9"), SignalOptions{})
	want := "udp:100@self:53 | tcp:40@self:5353 | dot:30@self:853 | doq:20@self:853"
	if epsStr(s.Endpoints) != want ||
		strings.Join(s.Ignored, ",") != "port 22 refused (bad port),port 25 refused (bad port)" {
		t.Errorf("signal\n got %s\nwant %s\nignored %q", epsStr(s.Endpoints), want, s.Ignored)
	}
	if e, _ := s.Endpoint(KindDoT); !e.DefaultPort || !e.PortRefused || e.Hints != nil || e.Extra != nil {
		t.Errorf("dot %+v: want the server itself, no addresses of the target kept", e)
	}
	if e, _ := s.Endpoint(KindTCP); e.PortRefused {
		t.Errorf("tcp %+v: its port was not refused", e)
	}
}

// D5: RefuseTargets leaves out every record that sends its transports
// elsewhere, "." after an alias to another host included, before the
// tie-break, so a "." record that lost a transport gives it; it counts
// them. A record refused still has oots (R10).
func TestReadSignalRefuseTargets(t *testing.T) {
	records := []string{
		`1 dot.example.test. oots="dot:30" port=8853`,
		`2 . oots="dot:10,doq:20"`,
	}
	s := readAt(t, SignalOptions{}, records...)
	if epsStr(s.Endpoints) != "dot:30@dot.example.test:8853 | doq:20@self:853" ||
		s.RefusedTargets != 0 {
		t.Errorf("allowed: %s, refused %d", epsStr(s.Endpoints), s.RefusedTargets)
	}
	s = readAt(t, SignalOptions{RefuseTargets: true}, records...)
	if epsStr(s.Endpoints) != "dot:10@self:853 | doq:20@self:853" ||
		s.RefusedTargets != 1 ||
		strings.Join(s.Ignored, ",") != "target dot.example.test refused" {
		t.Errorf("refused: %s, refused %d, ignored %q", epsStr(s.Endpoints),
			s.RefusedTargets, s.Ignored)
	}
	s = readAt(t, SignalOptions{RefuseTargets: true, AliasFrom: "ns1.vanity.test."},
		`1 . oots="dot:30"`)
	if s.Source != "" || s.RefusedTargets != 1 {
		t.Errorf("after an alias: %q %s, refused %d", s.Source,
			epsStr(s.Endpoints), s.RefusedTargets)
	}
	s = readAt(t, SignalOptions{RefuseTargets: true},
		`1 dot.example.test. oots="dot:30"`, `2 . alpn=doq`)
	if s.Source != "" || len(s.Endpoints) != 0 {
		t.Errorf("refused oots, alpn beside it: %q %s", s.Source, epsStr(s.Endpoints))
	}
}

// D10: udp and tcp at the server itself with no port are on the port the
// caller asked on; at a target, on 53. A record's own port wins.
func TestReadSignalUDPPort(t *testing.T) {
	s := readAt(t, SignalOptions{UDPPort: 5300},
		`1 . oots="udp:50,tcp:50,dot:10"`,
		`2 u.example.test. oots="udp:40"`)
	if epsStr(s.Endpoints) != "udp:50@self:5300 | tcp:50@self:5300 | dot:10@self:853" {
		t.Errorf("signal %s", epsStr(s.Endpoints))
	}
	s = readAt(t, SignalOptions{UDPPort: 5300}, `1 u.example.test. oots="udp:40"`)
	if e, _ := s.Endpoint(KindUDP); e.Port != 53 || !e.DefaultPort || e.Self {
		t.Errorf("udp at a target: %+v", e)
	}
}

// R6: doh with no dohpath goes to SignalOptions.DoHPath, default
// /dns-query; the record's own dohpath wins.
func TestReadSignalDoHPathDefault(t *testing.T) {
	s := readAt(t, SignalOptions{DoHPath: "/own"}, `1 . oots="doh:40"`)
	if epsStr(s.Endpoints) != "doh:40@self:443 /own h2" {
		t.Errorf("signal %s", epsStr(s.Endpoints))
	}
}

// do53 is the server's own port 53: it is dropped from a record with a port
// or a target, and expanded to udp and tcp, an explicit udp or tcp winning.
func TestReadSignalDo53(t *testing.T) {
	s := readAt(t, SignalOptions{}, `1 . oots="do53:60,tcp:10,dot:30"`)
	if epsStr(s.Endpoints) != "udp:60@self:53 | tcp:10@self:53 | dot:30@self:853" ||
		epsStr(s.ByRecord) != epsStr(s.Endpoints) {
		t.Errorf("signal %s / %s", epsStr(s.Endpoints), epsStr(s.ByRecord))
	}
	s = readAt(t, SignalOptions{}, `1 . oots="do53:60" port=5353`)
	if s.Source != "" || strings.Join(s.Ignored, ",") != "do53 with a target or port" {
		t.Errorf("do53 with a port: %q, ignored %q", s.Source, s.Ignored)
	}
}

// ByRecord keeps every record's transports, in SvcPriority order and as
// each record lists them, where Endpoints has one per transport.
func TestReadSignalByRecord(t *testing.T) {
	s := readAt(t, SignalOptions{},
		`2 b.example.test. alpn=h2 dohpath=/q{?dns}`,
		`1 a.example.test. alpn=doq,dot`,
		`3 c.example.test. alpn=dot`)
	if got := epsStr(s.ByRecord); got != "doq:100@a.example.test:853 | "+
		"dot:100@a.example.test:853 | doh:100@b.example.test:443 /q{?dns} h2 | "+
		"dot:100@c.example.test:853" {
		t.Errorf("by record %s", got)
	}
	if got := epsStr(s.Endpoints); got != "dot:100@a.example.test:853 | "+
		"doq:100@a.example.test:853 | doh:100@b.example.test:443 /q{?dns} h2" {
		t.Errorf("combined %s", got)
	}
}

// After an alias, "." names the alias target's host in every record, oots
// or alpn, with its addresses from the additional section; an alias from
// that host itself leaves "." the server.
func TestReadSignalAliasFrom(t *testing.T) {
	o := "_dns.ns2.provider.test."
	answer := rrs(t, o+` 60 IN SVCB 1 . alpn=dot`)
	extra := rrs(t, "ns2.provider.test. 60 IN A 192.0.2.7")
	s := ReadSignal(o, answer, extra, SignalOptions{AliasFrom: "ns2.vanity.test."})
	e, _ := s.Endpoint(KindDoT)
	if e.Self || e.Target != "ns2.provider.test." || len(e.Extra) != 1 {
		t.Errorf("dot %+v", e)
	}
	s = ReadSignal(o, answer, extra, SignalOptions{AliasFrom: "NS2.Provider.Test."})
	if e, _ := s.Endpoint(KindDoT); !e.Self || e.Target != o {
		t.Errorf("alias from its own host: %+v", e)
	}
}

// An AliasMode record leaves no signal at the owner: the caller follows it.
func TestReadSignalAlias(t *testing.T) {
	s := readAt(t, SignalOptions{}, `0 alias.example.test.`, `1 . oots="dot:30"`)
	if s.Alias != "alias.example.test." || s.Source != "" || len(s.Endpoints) != 0 ||
		s.Records != 1 {
		t.Errorf("signal %+v", s)
	}
}

// The generic layer: records of the owner only, in any case; AliasMode;
// the keys as written; "." as the owner; the target's addresses from the
// additional section; and mandatory keys checked against what the caller
// understands.
func TestReadSVCB(t *testing.T) {
	answer := rrs(t,
		"_DNS.NS1.example.test. 60 IN SVCB 1 . alpn=dot,h2 port=8853 ipv4hint=192.0.2.1 dohpath=/q{?dns} no-default-alpn",
		sigOwner+" 60 IN SVCB 2 t.example.test. mandatory=alpn alpn=doq",
		sigOwner+" 60 IN SVCB 3 . mandatory=key65000 key65000=x",
		sigOwner+" 60 IN SVCB 0 a.example.test.",
		sigOwner+" 60 IN SVCB 0 b.example.test.",
		"other.example.test. 60 IN SVCB 1 . alpn=dot",
		sigOwner+" 60 IN A 192.0.2.99",
	)
	extra := rrs(t, "t.example.test. 60 IN AAAA 2001:db8::1")
	set := ReadSVCB(sigOwner, answer, extra, func(k dns.SVCBKey) bool {
		return k != 65000
	})
	if set.Alias != "a.example.test." || len(set.Records) != 3 {
		t.Fatalf("set %+v", set)
	}
	r := set.Records[0]
	if !r.Dot || r.Target != sigOwner || strings.Join(r.ALPN, ",") != "dot,h2" ||
		r.Port != 8853 || len(r.Hints) != 1 || r.DoHPath != "/q{?dns}" ||
		!r.NoDefaultALPN || !r.Usable {
		t.Errorf("record 1 %+v", r)
	}
	r = set.Records[1]
	if r.Dot || r.Target != "t.example.test." || len(r.Extra) != 1 || !r.Usable {
		t.Errorf("record 2 %+v", r)
	}
	r = set.Records[2]
	if r.Usable || strings.Join(r.Problems, ",") != "mandatory key65000" {
		t.Errorf("record 3 %+v", r)
	}
	// nil understands every key.
	if set := ReadSVCB(sigOwner, answer, nil, nil); !set.Records[2].Usable {
		t.Errorf("nil understanding: %+v", set.Records[2])
	}
}

// The bad-port list (WHATWG Fetch) refuses the ports of other services, and
// never a transport's own default port or 0.
func TestPortRefused(t *testing.T) {
	for p, want := range map[uint16]bool{
		0: false, 53: false, 443: false, 853: false, 1234: false, 5353: false, 8853: false,
		1: true, 22: true, 25: true, 587: true, 6667: true, 10080: true,
	} {
		if got := PortRefused(p); got != want {
			t.Errorf("port %d: refused %v, want %v", p, got, want)
		}
	}
}

// A mandatory list that names a key twice, or names mandatory itself, is
// malformed (RFC 9460 section 8), and a client rejects the whole RRset
// (section 2.2). A list in any order is not: presentation format allows it,
// and the wire order cannot be told once decoded. no-default-alpn without
// alpn is not self-consistent (section 7.1.1): that record alone is
// rejected (section 2.4.3).
func TestReadSVCBMalformedRecords(t *testing.T) {
	rec := func(values ...dns.SVCBKeyValue) dns.RR {
		return &dns.SVCB{Hdr: dns.RR_Header{Name: sigOwner, Rrtype: dns.TypeSVCB, Class: dns.ClassINET},
			Priority: 1, Target: ".", Value: values}
	}
	alpn := &dns.SVCBAlpn{Alpn: []string{"dot"}}
	port := &dns.SVCBPort{Port: 8853}
	for _, c := range []struct {
		rr        dns.RR
		problems  string // "" for usable
		malformed bool
	}{
		{rec(&dns.SVCBMandatory{Code: []dns.SVCBKey{dns.SVCB_ALPN, dns.SVCB_PORT}}, alpn, port), "", false},
		{rec(&dns.SVCBMandatory{Code: []dns.SVCBKey{dns.SVCB_PORT, dns.SVCB_ALPN}}, alpn, port), "", false},
		{rec(&dns.SVCBMandatory{Code: []dns.SVCBKey{dns.SVCB_PORT, dns.SVCB_PORT}}, port), "mandatory lists port twice", true},
		{rec(&dns.SVCBMandatory{Code: []dns.SVCBKey{dns.SVCB_MANDATORY, dns.SVCB_ALPN}}, alpn), "mandatory lists mandatory", true},
		{rec(&dns.SVCBNoDefaultAlpn{}, port), "no-default-alpn without alpn", false},
		{rec(alpn, &dns.SVCBNoDefaultAlpn{}), "", false},
	} {
		set := ReadSVCB(sigOwner, []dns.RR{c.rr}, nil, SignalKey)
		r := set.Records[0]
		if got := strings.Join(r.Problems, ","); r.Usable != (c.problems == "") || got != c.problems ||
			(len(set.Malformed) > 0) != c.malformed {
			t.Errorf("%s: usable %v, problems %q, malformed %q; want %q, malformed %v",
				c.rr, r.Usable, got, set.Malformed, c.problems, c.malformed)
		}
	}

	// A malformed record rejects the RRset: the valid record beside it is
	// not read either. A record that is only not self-consistent leaves
	// the others.
	valid := `1 . oots="dot:30"`
	bad := rec(&dns.SVCBMandatory{Code: []dns.SVCBKey{dns.SVCB_MANDATORY}}, &dns.SVCBOots{Oots: []dns.SVCBOotsEntry{{Proto: "doq", Weight: 20}}})
	s := ReadSignal(sigOwner, append(rrs(t, sigOwner+" 60 IN SVCB "+valid), bad), nil, SignalOptions{})
	if s.Source != "" || len(s.Endpoints) != 0 ||
		strings.Join(s.Ignored, ",") != "mandatory lists mandatory,malformed RRset rejected" {
		t.Errorf("RRset with a malformed record: %q %s, ignored %q", s.Source, epsStr(s.Endpoints), s.Ignored)
	}
	// An AliasMode record beside a malformed record is rejected with the
	// RRset: no alias to follow.
	s = ReadSignal(sigOwner, append(rrs(t, sigOwner+" 60 IN SVCB 0 alias.example.test."), bad), nil, SignalOptions{})
	if s.Alias != "" || s.Source != "" ||
		strings.Join(s.Ignored, ",") != "mandatory lists mandatory,malformed RRset rejected" {
		t.Errorf("alias beside a malformed record: alias %q, %q, ignored %q", s.Alias, s.Source, s.Ignored)
	}
	inconsistent := rec(&dns.SVCBNoDefaultAlpn{}, &dns.SVCBOots{Oots: []dns.SVCBOotsEntry{{Proto: "doq", Weight: 20}}})
	s = ReadSignal(sigOwner, append(rrs(t, sigOwner+" 60 IN SVCB "+valid), inconsistent), nil, SignalOptions{})
	if epsStr(s.Endpoints) != "dot:30@self:853" {
		t.Errorf("RRset with a record that is not self-consistent: %s", epsStr(s.Endpoints))
	}
}
