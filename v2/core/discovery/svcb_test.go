/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 *
 * Pins how a signal is read: SVCB keys (mandatory, AliasMode, h3, default
 * ports, dohpath), the oots tokens acted on, the records combined as tdns-imr
 * combines them, and the shares of TransportPool.
 */

package discovery

import (
	"fmt"
	"math"
	"net"
	"slices"
	"strings"
	"testing"

	"github.com/miekg/dns"
)

func rrs(t *testing.T, lines ...string) []dns.RR {
	t.Helper()
	var out []dns.RR
	for _, l := range lines {
		rr, err := dns.NewRR(l)
		if err != nil {
			t.Fatalf("%s: %v", l, err)
		}
		out = append(out, rr)
	}
	return out
}

// readSig is readSignal with the options the old tests give: the DoH path
// and the host an alias led from.
func readSig(answer, extra []dns.RR, owner, dohPath, aliasFrom string) svcbSignal {
	return readSignal(answer, extra, owner, SignalOptions{DoHPath: dohPath,
		AliasFrom: aliasFrom})
}

func TestSVCBEndpoints(t *testing.T) {
	owner := "_dns.resolver.arpa."
	answer := rrs(t,
		owner+" 300 IN SVCB 2 dns.example.net. alpn=h2,h3 dohpath=/q{?dns}",
		owner+" 300 IN SVCB 1 dns.example.net. alpn=dot,doq port=8853 ipv4hint=192.0.2.9",
		// Unknown mandatory key: the whole record is skipped.
		owner+" 300 IN SVCB 1 dns.example.net. alpn=dot mandatory=key65000 key65000=x",
		// A mandatory key it does not hold: malformed, skipped.
		owner+" 300 IN SVCB 1 dns.example.net. alpn=dot mandatory=port",
		// h2 without dohpath is not DoH (RFC 9461 section 5).
		owner+" 300 IN SVCB 3 other.example.net. alpn=h2",
		owner+" 300 IN SVCB 4 other.example.net. port=853",
		owner+" 300 IN SVCB 5 other.example.net. alpn=foo",
		"_dns.elsewhere. 300 IN SVCB 1 x.example. alpn=dot",
	)
	extra := rrs(t,
		"dns.example.net. 300 IN A 192.0.2.53",
		"dns.example.net. 300 IN AAAA 2001:db8::53",
		"unrelated.example. 300 IN A 192.0.2.99",
	)
	s := readSig(answer, extra, owner, "", "")
	if s.alias != "" || s.style != styleResolver {
		t.Errorf("alias %q, style %q", s.alias, s.style)
	}
	var got []string
	for _, e := range s.eps {
		got = append(got, fmt.Sprintf("%s:%d %s %s %d/%d", e.kind, e.port,
			e.target, e.path, len(e.extra), len(e.hints)))
	}
	want := []string{
		"dot:8853 dns.example.net.  2/1",
		"doq:8853 dns.example.net.  2/1",
		"doh:443 dns.example.net. /q{?dns} 2/0",
	}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("endpoints\n got %v\nwant %v", got, want)
	}
	for _, w := range []string{"mandatory key65000",
		"mandatory port absent", "h2 without dohpath", "no alpn",
		"alpn foo"} {
		if !strings.Contains(strings.Join(s.ignored, ","), w) {
			t.Errorf("ignored %v, want it to say %q", s.ignored, w)
		}
	}
}

// An AliasMode record is returned for the caller to follow, and the
// ServiceMode records beside it are not read (RFC 9460 section 2.4.1). A
// "." target is the owner.
func TestSVCBAliasAndDotTarget(t *testing.T) {
	owner := "_dns.ns.example."
	s := readSig(rrs(t,
		owner+" 300 IN SVCB 0 alias.example.",
		owner+" 300 IN SVCB 1 . alpn=dot"), nil, owner, "", "")
	if s.alias != "alias.example." || s.records != 1 || len(s.eps) != 0 ||
		s.style != "" {
		t.Errorf("signal %+v", s)
	}
	if (reply{rcode: 0, sig: s}).matches(Resolver) {
		t.Errorf("a reply holding an alias matched")
	}
	s = readSig(rrs(t, owner+" 300 IN SVCB 1 . alpn=dot"), nil, owner, "", "")
	if len(s.eps) != 1 || s.eps[0].target != owner || !s.eps[0].dot ||
		s.eps[0].port != 853 {
		t.Errorf("\".\" target: %+v, want the owner, port 853", s.eps)
	}
}

// After an alias, a "." in an oots record names the alias target's host:
// the record reads as one with that target, its address from the
// additional section, do53 dropped; a record that offered only do53 then
// offers nothing. With no alias, or an alias from that host itself, "." is
// the server.
func TestReadSignalAliasDotHost(t *testing.T) {
	o := "_dns.ns2.provider.test."
	answer := rrs(t, o+` 60 IN SVCB 1 . oots="doq:40,do53:60"`)
	extra := rrs(t, "ns2.provider.test. 60 IN A 192.0.2.7",
		o+" 60 IN A 192.0.2.99")
	s := readSig(answer, extra, o, "", "ns2.vanity.test.")
	if s.style != styleAuth || len(s.eps) != 2 {
		t.Fatalf("signal %+v", s)
	}
	doq := s.eps[1]
	if doq.target != "ns2.provider.test." || doq.dot || doq.port != 853 ||
		len(doq.extra) != 1 || !doq.extra[0].Equal(net.ParseIP("192.0.2.7")) {
		t.Errorf("doq %+v", doq)
	}
	if s.udp != -1 || !slices.Contains(s.ignored, "do53 with a target or port") {
		t.Errorf("udp %d, ignored %q", s.udp, s.ignored)
	}

	for _, from := range []string{"", "ns2.provider.test.", "NS2.Provider.Test."} {
		s := readSig(answer, extra, o, "", from)
		if len(s.eps) != 2 || !s.eps[1].dot || s.udp != 60 {
			t.Errorf("from %q: %+v", from, s)
		}
	}

	only := rrs(t, o+` 60 IN SVCB 1 . oots="do53:60" alpn=dot`)
	if s := readSig(only, nil, o, "", "ns2.vanity.test."); s.style == styleAuth {
		t.Errorf("do53 alone after an alias: %+v", s)
	}
}

func TestChooseAddrs(t *testing.T) {
	ip := net.ParseIP
	ips := func(s ...string) []net.IP {
		var out []net.IP
		for _, x := range s {
			out = append(out, ip(x))
		}
		return out
	}
	str := func(a []net.IP) string {
		var s []string
		for _, x := range a {
			s = append(s, x.String())
		}
		return strings.Join(s, " ")
	}
	for _, c := range []struct {
		cands, own []net.IP
		want       string
	}{
		// The target's own address is offered: the load stays there.
		{ips("192.0.2.1", "192.0.2.2"), ips("192.0.2.2"), "192.0.2.2"},
		// A designated resolver elsewhere: its addresses.
		{ips("198.51.100.1"), ips("192.0.2.2"), "198.51.100.1"},
		// Nothing offered: the target itself.
		{nil, ips("192.0.2.2"), "192.0.2.2"},
	} {
		if got := str(chooseAddrs(c.cands, c.own)); got != c.want {
			t.Errorf("chooseAddrs(%v, %v) = %s, want %s",
				str(c.cands), str(c.own), got, c.want)
		}
	}
}

func sharesString(m map[string]int) string {
	total := 0
	for _, w := range m {
		total += w
	}
	if total == 0 {
		return "udp:100"
	}
	var s []string
	for _, k := range sortedKinds(m) {
		s = append(s, fmt.Sprintf("%s:%d", k, (m[k]*100+total/2)/total))
	}
	return strings.Join(s, " ")
}

// sharesOf reads one record's oots value as discovery does: combined, do53
// expanded, and the pool drawn over every encrypted transport.
func sharesOf(t *testing.T, oots string) string {
	t.Helper()
	o := "_dns.ns1.example.test."
	s := readSig(rrs(t, o+` 60 IN SVCB 1 . oots="`+oots+`"`), nil, o, "", "")
	enc := map[string]uint8{}
	for _, e := range s.eps {
		if isEncrypted(e.kind) {
			enc[e.kind] = uint8(e.weight)
		}
	}
	return sharesString(ootsShares(enc, s.udp))
}

// The shares are tdns-imr's (TransportPool): each encrypted transport with a
// weight above 1 has that share, udp what is left of 100, capped by its own
// weight. The first six rows are the table in the design note.
func TestOOTSShares(t *testing.T) {
	for _, c := range []struct{ oots, want string }{
		{"doq:50", "udp:50 doq:50"},
		{"dot:30,doq:30", "udp:40 dot:30 doq:30"},
		{"dot:80,doq:60", "dot:57 doq:43"},
		{"udp:20,dot:60", "udp:20 dot:80"},
		{"udp:0,dot:30", "dot:100"},
		{"dot:1", "udp:100"},
		{"dot:0,doq:2", "udp:98 doq:2"},
		// do53 reads as udp and tcp; only udp counts here.
		{"do53:20,dot:60", "udp:20 dot:80"},
		// An explicit udp wins over do53.
		{"do53:20,udp:100,dot:60", "udp:40 dot:60"},
		// tcp is never drawn.
		{"tcp:100,dot:30", "udp:70 dot:30"},
		// A weight above 100 reads as 100.
		{"dot:200", "dot:100"},
		// doh needs no dohpath in an oots signal.
		{"dot:20,doq:40,doh:40", "dot:20 doq:40 doh:40"},
	} {
		if got := sharesOf(t, c.oots); got != c.want {
			t.Errorf("oots=%q: %s, want %s", c.oots, got, c.want)
		}
	}
}

func TestOOTSWeights(t *testing.T) {
	raw, skipped := ootsWeights(&dns.SVCBOots{Oots: []dns.SVCBOotsEntry{
		{Proto: "dot", Weight: 30}, {Proto: "h3", Weight: 50},
		{Proto: "doq", Weight: 250}, {Proto: "do53", Weight: 70},
	}})
	if fmt.Sprint(raw) != "map[do53:70 doq:100 dot:30]" ||
		strings.Join(skipped, ",") != `oots token "h3"` {
		t.Errorf("raw %v, skipped %v", raw, skipped)
	}
}

// Records are combined as imr combineOOTSEndpoints combines them: a
// transport named twice takes weight and endpoint from the lower priority,
// then "." before a target; the record that loses it still gives the others
// it names.
func TestOOTSCombine(t *testing.T) {
	o := "_dns.ns1.example.test."
	s := readSig(rrs(t,
		o+` 60 IN SVCB 2 . oots="dot:10,doh:40" dohpath=/dns-query{?dns}`,
		o+` 60 IN SVCB 1 dot.example.test. oots="dot:30" port=8853`,
		o+` 60 IN SVCB 1 . oots="doq:20"`,
		o+` 60 IN SVCB 1 doq.example.test. oots="doq:90"`,
	), rrs(t,
		"dot.example.test. 60 IN A 192.0.2.8",
		"doq.example.test. 60 IN A 192.0.2.9",
	), o, "", "")
	var got []string
	for _, e := range s.eps {
		got = append(got, fmt.Sprintf("%s:%d@%s:%d", e.kind, e.weight,
			strings.TrimSuffix(e.target, "."), e.port))
	}
	want := "udp:-1@:0 dot:30@dot.example.test:8853 " +
		"doq:20@_dns.ns1.example.test:853 doh:40@_dns.ns1.example.test:443"
	if strings.Join(got, " ") != want {
		t.Errorf("endpoints\n got %s\nwant %s", strings.Join(got, " "), want)
	}
}

// An auth server's endpoints are in SvcPriority order, as the records give
// them, so that dog's choice between equal shares keeps the first.
func TestAuthEndpointsInPriorityOrder(t *testing.T) {
	o := "_dns.ns1.example.test."
	s := readSig(rrs(t,
		o+` 60 IN SVCB 2 . oots="dot:50"`,
		o+` 60 IN SVCB 1 . oots="doq:50"`,
	), nil, o, "", "")
	var got []string
	for _, e := range s.eps {
		got = append(got, e.kind)
	}
	if strings.Join(got, " ") != "udp doq dot" {
		t.Errorf("endpoints %v, want udp, then doq (priority 1), then dot", got)
	}
}

// What an auth-style signal leaves out, and why.
func TestOOTSEndpointsIgnored(t *testing.T) {
	o := "_dns.ns1.example.test."
	s := readSig(rrs(t,
		o+` 60 IN SVCB 1 . oots="do53:50,doh:30,dot:1,tcp:20,foo:5"`,
		o+` 60 IN SVCB 1 udp.example.test. oots="do53:100" port=5353`,
		o+` 60 IN SVCB 1 . alpn=dot`,
	), nil, o, "", "")
	want := []string{`oots token "foo"`, "do53 with a target or port",
		"record without oots", "tcp:20 (optional only)", "dot:1 not used"}
	if strings.Join(s.ignored, "|") != strings.Join(want, "|") {
		t.Errorf("ignored\n got %q\nwant %q", s.ignored, want)
	}
	// do53:50 gave udp:50, at "." on the port the server was asked on (53
	// here); the explicit tcp:20 won over it. doh, with no dohpath, is
	// used.
	if len(s.eps) != 2 || s.eps[0].kind != KindUDP || s.eps[0].weight != 50 ||
		s.eps[0].port != 53 || !s.eps[0].dot || s.udp != 50 || s.offered != 1 ||
		s.eps[1].kind != KindDoH {
		t.Errorf("signal %+v", s)
	}
}

// doh in an oots signal with no dohpath goes to Config.DoHPath, default
// /dns-query, as tdns-imr does (it reads no dohpath), and gets its share. A
// record's own dohpath wins. alpn h2 still needs one.
func TestOOTSDoHWithoutDohpath(t *testing.T) {
	o := "_dns.ns1.example.test."
	for _, c := range []struct{ doh, rec, want string }{
		{"", ` . oots="doh:40"`, "/dns-query"},
		{"/q", ` . oots="doh:40"`, "/q"},
		{"/q", ` . oots="doh:40" dohpath=/own{?dns}`, "/own{?dns}"},
	} {
		s := readSig(rrs(t, o+" 60 IN SVCB 1"+c.rec), nil, o, c.doh, "")
		if len(s.eps) != 2 || s.eps[1].kind != KindDoH ||
			s.eps[1].path != c.want || s.eps[1].port != 443 {
			t.Errorf("DoHPath %q, %s: %+v", c.doh, c.rec, s.eps)
		}
	}
	if got := sharesOf(t, "doh:40"); got != "udp:60 doh:40" {
		t.Errorf("doh:40: %s, want udp:60 doh:40", got)
	}
	s := readSig(rrs(t, "_dns.resolver.arpa. 60 IN SVCB 1 . alpn=h2"),
		nil, "_dns.resolver.arpa.", "", "")
	if len(s.eps) != 0 {
		t.Errorf("alpn h2 without dohpath used: %+v", s.eps)
	}
}

// SVCB has ordinary CNAME processing: the records at the end of the chain
// are the signal.
func TestReadSignalFollowsCNAME(t *testing.T) {
	answer := rrs(t,
		"_dns.r.example. 60 IN CNAME _dns.mid.example.",
		"_dns.mid.example. 60 IN CNAME _dns.edge.example.",
		"_dns.edge.example. 60 IN SVCB 1 dot.example. alpn=dot",
	)
	s := readSig(answer, nil, "_dns.r.example.", "", "")
	if s.style != styleResolver || len(s.eps) != 1 || s.eps[0].target != "dot.example." ||
		s.cname != "" {
		t.Errorf("signal %+v", s)
	}

	// A chain that ends at a name with no SVCB in the answer returns that
	// name, for the caller to ask.
	s = readSig(answer[:2], nil, "_dns.r.example.", "", "")
	if s.cname != "_dns.edge.example." || s.records != 0 || s.style != "" {
		t.Errorf("CNAME only: %+v", s)
	}
}

// A record that is not usable does not decide the style: an oots record with
// a mandatory key it cannot honour leaves the resolver-style record beside it
// to be used, and why it was skipped is kept.
func TestUnusableRecordDoesNotDecideStyle(t *testing.T) {
	o := "_dns.resolver.arpa."
	answer := rrs(t,
		o+` 60 IN SVCB 1 a.example. oots="dot:50" mandatory=key65000 key65000=x`,
		o+" 60 IN SVCB 2 b.example. alpn=dot",
	)
	s := readSig(answer, nil, o, "", "")
	if s.style != styleResolver || len(s.eps) != 1 || s.eps[0].target != "b.example." ||
		!strings.Contains(strings.Join(s.ignored, ","), "mandatory key65000") {
		t.Errorf("signal %+v", s)
	}
}

// An RRset with a record that has oots ignores its records without oots
// (R10), even when the oots offers nothing once do53 is dropped from its
// target: there is no signal, and why is kept. An oots that offers only a
// transport too light to draw (dot:1) is auth-style: udp only.
func TestInapplicableOOTSLeavesResolverStyle(t *testing.T) {
	o := "_dns.resolver.arpa."
	answer := rrs(t,
		o+` 60 IN SVCB 1 other.example. oots="do53:50"`,
		o+" 60 IN SVCB 2 encrypted.example. alpn=dot ipv4hint=192.0.2.1",
	)
	s := readSig(answer, nil, o, "", "")
	if s.style != "" || len(s.eps) != 0 ||
		strings.Join(s.ignored, ",") != "do53 with a target or port,record without oots" {
		t.Errorf("signal %+v", s)
	}

	n := "_dns.ns.example."
	answer = rrs(t,
		n+` 60 IN SVCB 1 . oots="dot:1"`,
		n+" 60 IN SVCB 2 encrypted.example. alpn=dot",
	)
	s = readSig(answer, nil, n, "", "")
	if s.style != styleAuth || len(s.eps) != 1 || s.eps[0].kind != KindUDP ||
		!strings.Contains(strings.Join(s.ignored, ","), "dot:1 not used") {
		t.Errorf("dot:1: %+v", s)
	}
}

// oots tokens are read lowercased, as tdns-imr reads them; a skipped one is
// named as it was spelled.
func TestOOTSTokensLowercased(t *testing.T) {
	raw, skipped := ootsWeights(&dns.SVCBOots{Oots: []dns.SVCBOotsEntry{
		{Proto: "DoT", Weight: 30}, {Proto: "UDP", Weight: 70},
		{Proto: "Future", Weight: 5},
	}})
	if fmt.Sprint(raw) != "map[dot:30 udp:70]" ||
		strings.Join(skipped, ",") != `oots token "Future"` {
		t.Errorf("raw %v, skipped %v", raw, skipped)
	}
}

// A transport at several addresses keeps its part of the whole: with
// udp:1,dot:2 udp may have 1% at most, at three addresses as at one.
func TestShareKeepsTransportTotals(t *testing.T) {
	ip := func(s string) net.IP { return net.ParseIP(s) }
	d := &run{res: &Result{Addrs: []net.IP{ip("192.0.2.1")}, Endpoints: []Endpoint{
		{Transport: KindUDP, IP: ip("192.0.2.1"), Weight: 1},
		{Transport: KindUDP, IP: ip("192.0.2.2"), Weight: 1},
		{Transport: KindUDP, IP: ip("192.0.2.3"), Weight: 1},
		{Transport: KindDoT, IP: ip("192.0.2.4"), Weight: 2},
	}}}
	d.shareOOTS(1, 1)
	pool := ootsShares(map[string]uint8{KindDoT: 2}, 1)
	sum := map[string]int{}
	for _, e := range d.res.Endpoints {
		sum[e.Transport] += e.Share
	}
	if len(d.res.Endpoints) != 4 ||
		sum[KindUDP]*pool[KindDoT] != sum[KindDoT]*pool[KindUDP] {
		t.Errorf("shares %v, want them in the ratio of %v", sum, pool)
	}
	if pct := d.res.Percent(); pct[0]+pct[1]+pct[2] > 1 {
		t.Errorf("udp has %v%%, above its 1%%", pct[:3])
	}
}

// Address counts whose least common multiple is large made the exact split
// overflow a 32-bit int (CodeRabbit's case: udp:1,dot:20,doq:20,doh:20 at
// 101, 97, 103 and 107 addresses). The shares now stay under MaxShareTotal,
// every endpoint keeps one, and each transport keeps its part of the whole.
func TestShareStaysUnderMaxShareTotal(t *testing.T) {
	counts := []struct {
		kind string
		n    int
	}{{KindUDP, 101}, {KindDoT, 97}, {KindDoQ, 103}, {KindDoH, 107}}
	enc := map[string]uint8{KindDoT: 20, KindDoQ: 20, KindDoH: 20}
	d := &run{res: &Result{Addrs: []net.IP{net.ParseIP("192.0.2.1")}}}
	for i, c := range counts {
		for j := range c.n {
			d.res.Endpoints = append(d.res.Endpoints, Endpoint{Transport: c.kind,
				IP: net.IPv4(10, byte(i), byte(j>>8), byte(j)), Weight: int(enc[c.kind])})
		}
	}
	d.shareOOTS(1, 3)
	pool := ootsShares(enc, 1)
	var total, poolTotal int64
	sum := map[string]int64{}
	for _, e := range d.res.Endpoints {
		if e.Share <= 0 {
			t.Fatalf("endpoint %+v has no share", e)
		}
		sum[e.Transport] += int64(e.Share)
		total += int64(e.Share)
	}
	for _, w := range pool {
		poolTotal += int64(w)
	}
	if len(d.res.Endpoints) != 408 || total > MaxShareTotal || total > math.MaxInt32 {
		t.Fatalf("%d endpoints, shares add up to %d, want 408 under %d",
			len(d.res.Endpoints), total, MaxShareTotal)
	}
	for k, w := range pool {
		got, want := float64(sum[k])/float64(total), float64(w)/float64(poolTotal)
		if math.Abs(got-want) > 1e-5 {
			t.Errorf("%s has %.6f of the whole, want %.6f", k, got, want)
		}
	}
	pct := d.res.Percent()
	udp := 0
	for i, e := range d.res.Endpoints {
		if e.Transport == KindUDP {
			udp += pct[i]
		}
	}
	if udp > 1 {
		t.Errorf("udp has %d%%, above its 1%%", udp)
	}
}

// Within the bound, the split is still exact; reducing the weights by their
// common divisor keeps it so for address counts whose least common multiple
// is far above what the unreduced weights would allow.
func TestShareExactUnderTheBound(t *testing.T) {
	d := &run{res: &Result{Addrs: []net.IP{net.ParseIP("192.0.2.1")}}}
	for i, c := range []struct {
		kind string
		n    int
	}{{KindDoT, 7}, {KindDoQ, 8}, {KindDoH, 9}} {
		for j := range c.n {
			d.res.Endpoints = append(d.res.Endpoints, Endpoint{Transport: c.kind,
				IP: net.IPv4(10, byte(i), 0, byte(j)), Weight: 40})
		}
	}
	d.shareOOTS(-1, 3)
	sum, each := map[string]int{}, map[string]int{}
	for _, e := range d.res.Endpoints {
		sum[e.Transport] += e.Share
		if s, ok := each[e.Transport]; ok && s != e.Share {
			t.Errorf("%s endpoints have shares %d and %d, want them equal",
				e.Transport, s, e.Share)
		}
		each[e.Transport] = e.Share
	}
	if len(d.res.Endpoints) != 24 || sum[KindDoT] != sum[KindDoQ] || sum[KindDoQ] != sum[KindDoH] {
		t.Errorf("transport totals %v, want them equal", sum)
	}
}

// The scale is the smallest that splits exactly: with dot:40,doq:60 the
// reduced weights are 2:3, and at 512 and 501 addresses 167 per dot address
// and 256 per doq address keep that ratio (CodeRabbit's case), where the
// least common multiple of the counts alone would pass MaxShareTotal and
// round.
func TestShareSmallestExactScale(t *testing.T) {
	d := &run{res: &Result{Addrs: []net.IP{net.ParseIP("192.0.2.1")}}}
	for i, c := range []struct {
		kind string
		n, w int
	}{{KindDoT, 512, 40}, {KindDoQ, 501, 60}} {
		for j := range c.n {
			d.res.Endpoints = append(d.res.Endpoints, Endpoint{Transport: c.kind,
				IP: net.IPv4(10, byte(i), byte(j>>8), byte(j)), Weight: c.w})
		}
	}
	d.shareOOTS(0, 2)
	want := map[string]int{KindDoT: 167, KindDoQ: 256}
	for _, e := range d.res.Endpoints {
		if e.Share != want[e.Transport] {
			t.Fatalf("%s endpoint has share %d, want %d", e.Transport, e.Share,
				want[e.Transport])
		}
	}
	if len(d.res.Endpoints) != 1013 {
		t.Errorf("%d endpoints, want 1013", len(d.res.Endpoints))
	}
}

// Percent counts in big integers, so large shares neither overflow the sum
// nor the scaling.
func TestPercentLargeShares(t *testing.T) {
	for _, c := range []struct {
		shares []int
		want   []int
	}{
		{[]int{math.MaxInt, 1}, []int{100, 0}},
		{[]int{math.MaxInt / 3, math.MaxInt / 3, math.MaxInt / 3}, []int{33, 33, 33}},
		{[]int{math.MaxInt32, 1}, []int{100, 0}},
		{[]int{MaxShareTotal, MaxShareTotal, MaxShareTotal}, []int{33, 33, 33}},
	} {
		r := &Result{}
		for _, s := range c.shares {
			r.Endpoints = append(r.Endpoints, Endpoint{Share: s})
		}
		if got := r.Percent(); !slices.Equal(got, c.want) {
			t.Errorf("Percent of %v = %v, want %v", c.shares, got, c.want)
		}
	}
}
