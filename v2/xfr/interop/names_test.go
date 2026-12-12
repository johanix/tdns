package interop

import (
	"strings"
	"testing"

	"github.com/miekg/dns"
)

const oddZone = "names.test."

// oddLines is content that is legal and uncommon. The fake signatures and keys
// are well-formed and prove nothing: no secondary validates a zone it serves.
func oddLines() []string {
	label63 := strings.Repeat("x", 63)
	// 255 octets on the wire: three labels of 63, one of 50, and names.test.
	longName := strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 63) + "." + strings.Repeat("d", 50) + "." + oddZone
	in := func(name, rest string) string { return name + "." + oddZone + " 300 IN " + rest }
	return []string{
		oddZone + " 3600 IN NS ns1.names.test.",
		oddZone + " 3600 IN NS NS2.Names.Test.",
		oddZone + " 3600 IN DNSKEY 257 3 13 mdsswUyr3DPW132mOi8V9xESWE8jTo0dxCjjnopKl+GqJxpVXckHAeF+KkxLbxILfDLUT0rAK9iUzy1L53eKGQ==",
		oddZone + " 3600 IN CSYNC 66 3 A NS AAAA",
		in("ns1", "A 192.0.2.1"),
		in("NS2", "A 192.0.2.2"),

		"MiXeD-CaSe.Names.Test. 300 IN A 192.0.2.3",
		"UPPER.NAMES.TEST. 300 IN CNAME MiXeD-CaSe.Names.Test.",
		in(`a\.b`, "A 192.0.2.4"), // a dot inside one label
		in(`a.b`, "A 192.0.2.5"),  // and the two labels that look like it
		in(`sp\032ace`, `TXT "space in the label"`),
		in(`0/25`, "A 192.0.2.6"),
		in(`nul\000byte`, "A 192.0.2.7"),
		in(`high\195\165bit`, "A 192.0.2.8"),
		in(`\255\128`, "A 192.0.2.9"),
		in(`quo\"te`, "A 192.0.2.10"),
		in(`semi\;colon`, "A 192.0.2.11"),
		in(`par\(en\)`, "A 192.0.2.12"),
		in(`at\@`, "A 192.0.2.13"),
		in(`do\$lar`, "A 192.0.2.14"),
		in(`back\\slash`, "A 192.0.2.15"),
		in(label63, "A 192.0.2.16"),
		longName + " 300 IN A 192.0.2.17",

		in("*.wild", "A 192.0.2.20"),
		in("*.wild", "MX 10 mail.names.test."),
		in("specific.wild", `TXT "not the wildcard"`),
		in("a.*.mid", "A 192.0.2.21"),
		in("deep.empty.non.terminal", "A 192.0.2.22"),

		in("sub", "NS ns.sub.names.test."),
		in("sub", "NS ns2.example.net."),
		in("sub", "DS 12345 13 2 49FD46E6C4B45C55D4AC49FD46E6C4B45C55D4AC49FD46E6C4B45C55D4AC0102"),
		in("ns.sub", "A 192.0.2.53"),
		in("ns.sub", "AAAA 2001:db8::53"),
		in("occluded.sub", `TXT "below the cut and not glue"`),

		in("dn", "DNAME example.org."),
		in("caa", `CAA 0 issue "ca.example.net"`),
		in("sshfp", "SSHFP 4 2 123456789abcdef67890123456789abcdef67890123456789abcdef123456789"),
		in("naptr", `NAPTR 100 10 "u" "E2U+sip" "!^.*$!sip:info@example.com!" .`),
		in("loc", "LOC 51 30 12.748 N 0 7 39.611 W 0.00m 1m 10000m 10m"),
		in("hinfo", `HINFO "PC Intel" "Linux"`),
		in("rp", "RP Admin.Names.Test. txt.names.test."),
		in("afsdb", "AFSDB 1 afs.names.test."),
		in("uri", `URI 10 1 "ftp://ftp1.example.com/public"`),
		in("svcb", `SVCB 1 . alpn="h2,h3" port=8443 ipv4hint=192.0.2.1 ipv6hint=2001:db8::1`),
		in("https", "HTTPS 0 svc.names.test."),
		in("spf", `SPF "v=spf1 -all"`),
		in("kx", "KX 10 kx.names.test."),
		in("cert", "CERT 1 1 1 AQIDBAUGBwgJCgsMDQ4PEA=="),
		in("dhcid", "DHCID AAIBY2/AuCccgoJbsaxcQc9TUapptP69lOjxfNuVAA2kjEA="),
		in("ipseckey", "IPSECKEY 10 1 2 192.0.2.38 AQNRU3mG7TVTO2BkR47usntb102uFJtugbo6BSGvgqt4AQ=="),
		in("eui48", "EUI48 00-00-5e-00-53-2a"),
		in("eui64", "EUI64 00-00-5e-ef-10-00-00-2a"),
		in("openpgpkey", "OPENPGPKEY mQENBFXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX"),
		in("_443._tcp", "TLSA 3 1 1 d2abde240d7cd3ee6b4b28c54df034b97983a1d16e8a410e4561cb106618e971"),
		in("smimea", "SMIMEA 3 0 0 3082010a0282010100"),
		in("unknown", `TYPE64000 \# 4 0a000001`),
		in("txt", `TXT "quote\"and\\slash" "\000\001\255" "" ";not a comment"`),
		in("nullmx", "MX 0 ."),
		in("_sip._tcp", "SRV 0 0 0 ."),

		in("signed", "A 192.0.2.30"),
		in("signed", "RRSIG A 13 3 300 20370101000000 20260101000000 12345 names.test. AQIDBAUGBwgJCgsMDQ4PEA=="),
		in("signed", "NSEC spf.names.test. A RRSIG NSEC"),
		in("signed", "RRSIG NSEC 13 3 300 20370101000000 20260101000000 12345 names.test. AQIDBAUGBwgJCgsMDQ4PEA=="),
	}
}

func asks(t *testing.T, s *secondary, name string, qtype uint16) *dns.Msg {
	t.Helper()
	m, err := query(s.addr(), name, qtype)
	if err != nil {
		t.Fatalf("%s: %s %s: %v", s.Label, name, dns.TypeToString[qtype], err)
	}
	return m
}

func TestOddContent(t *testing.T) {
	r := newPair(t, oddZone, "", nil)
	lines := oddLines()
	serial := r.publish(lines)
	r.start()
	r.converged(serial, lines)

	// Behaviour that depends on how the secondary read what it got.
	for _, s := range r.secondaries() {
		if m := asks(t, s, "any.wild.names.test.", dns.TypeA); len(m.Answer) != 1 || m.Answer[0].Header().Name != "any.wild.names.test." {
			t.Errorf("%s: no wildcard synthesis: %v", s.Label, m)
		}
		m := asks(t, s, "host.sub.names.test.", dns.TypeA)
		if m.Authoritative || len(m.Ns) == 0 || m.Ns[0].Header().Rrtype != dns.TypeNS || len(m.Extra) < 2 {
			t.Errorf("%s: no referral with glue below the cut: %v", s.Label, m)
		}
		if m := asks(t, s, `a\.b.names.test.`, dns.TypeA); len(m.Answer) != 1 || m.Answer[0].(*dns.A).A.String() != "192.0.2.4" {
			t.Errorf("%s: the dot in a label: %v", s.Label, m)
		}
		if m := asks(t, s, "mixed-case.names.test.", dns.TypeA); len(m.Answer) != 1 {
			t.Errorf("%s: mixed case owner not found: %v", s.Label, m)
		} else {
			t.Logf("%s answers for MiXeD-CaSe with owner %s", s.Label, m.Answer[0].Header().Name)
		}
	}

	change := func(what string, next []string) {
		t.Helper()
		t.Log(what)
		mark := r.p.rec.mark()
		bindAt := r.bind.logAt()
		serial = r.publish(next)
		lines = next
		r.converged(serial, lines)
		sent(t, r.p, mark, "delta", r.secondaries()...)
		logShows(t, r.bind, bindAt, bindIncremental)
	}

	// Every third line out, with the apex NS kept.
	var fewer []string
	for i, l := range lines {
		if i%3 != 2 || strings.HasPrefix(l, oddZone+" ") {
			fewer = append(fewer, l)
		}
	}
	change("every third record removed", fewer)
	change("and put back", oddLines())

	// Change the data under the odd names.
	var changed []string
	for _, l := range lines {
		l = strings.Replace(l, " 300 IN A 192.0.2.", " 300 IN A 198.51.100.", 1)
		l = strings.Replace(l, `"space in the label"`, `"still a space"`, 1)
		l = strings.Replace(l, "NSEC spf.names.test.", "NSEC srv.names.test.", 1)
		l = strings.Replace(l, "RRSIG A 13 3 300 20370101000000", "RRSIG A 13 3 300 20370201000000", 1)
		l = strings.Replace(l, "SVCB 1 . alpn=", "SVCB 2 . alpn=", 1)
		changed = append(changed, l)
	}
	change("data changed under the odd names", changed)

	// Owner names in another spelling, the data as it was.
	var recased []string
	for _, l := range lines {
		l = strings.Replace(l, "MiXeD-CaSe.Names.Test. 300 IN A", "mixed-case.names.test. 300 IN A", 1)
		l = strings.Replace(l, "UPPER.NAMES.TEST.", "Upper.names.test.", 1)
		recased = append(recased, l)
	}
	change("owners in another case", recased)
	for _, s := range r.secondaries() {
		if m := asks(t, s, "mixed-case.names.test.", dns.TypeA); len(m.Answer) != 1 {
			t.Errorf("%s: the recased name is gone: %v", s.Label, m)
		}
	}

	change("delegation, wildcard and DNAME gone", without(t, lines, matching(lines, "sub.names.test.", "*.wild.", "dn.names.test.")...))
	for _, s := range r.secondaries() {
		if m := asks(t, s, "any.wild.names.test.", dns.TypeA); m.Rcode != dns.RcodeNameError {
			t.Errorf("%s: the wildcard still answers: %v", s.Label, m)
		}
		if m := asks(t, s, "host.sub.names.test.", dns.TypeA); m.Rcode != dns.RcodeNameError {
			t.Errorf("%s: the delegation is still there: %v", s.Label, m)
		}
	}
}

// matching is the lines that contain any of parts.
func matching(lines []string, parts ...string) []string {
	var out []string
	for _, l := range lines {
		for _, p := range parts {
			if strings.Contains(l, p) {
				out = append(out, l)
				break
			}
		}
	}
	return out
}
