package edns0

import (
	"strings"
	"testing"

	"github.com/miekg/dns"
)

// erLocal is the Report-Channel option (RFC 9567 §6.1) as an EDNS0_LOCAL,
// the agent domain in wire format: the form a message built without the
// fork's native type carries.
func erLocal(t *testing.T, domain string) *dns.EDNS0_LOCAL {
	t.Helper()
	buf := make([]byte, 255)
	n, err := dns.PackDomainName(dns.Fqdn(domain), buf, 0, nil, false)
	if err != nil {
		t.Fatalf("pack %q: %v", domain, err)
	}
	return &dns.EDNS0_LOCAL{Code: EDNS0_ER_OPTION_CODE, Data: buf[:n]}
}

func optWith(options ...dns.EDNS0) *dns.OPT {
	m := new(dns.Msg)
	m.SetEdns0(1232, true)
	opt := m.IsEdns0()
	opt.Option = append(opt.Option, options...)
	return opt
}

// The Report-Channel option is read in both forms: the fork's native
// EDNS0_REPORTING, which is what a received option 18 unpacks as, and an
// EDNS0_LOCAL with code 18. Reading only the second missed every option that
// came off the wire.
func TestTheReportChannelOptionIsReadInBothForms(t *testing.T) {
	for _, tc := range []struct {
		name string
		opt  dns.EDNS0
	}{
		{"native", &dns.EDNS0_REPORTING{Code: dns.EDNS0REPORTING, AgentDomain: "agent.example."}},
		{"local", erLocal(t, "agent.example.")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opt := optWith(tc.opt)
			if agent, found := ExtractEdns0EROption(opt); !found || agent != "agent.example." {
				t.Errorf("ExtractEdns0EROption = %q, %v; want agent.example.", agent, found)
			}
			if !HasEROption(opt) {
				t.Error("HasEROption = false")
			}
			m := new(dns.Msg)
			m.SetQuestion("example.", dns.TypeA)
			m.Extra = append(m.Extra, opt)
			mo, err := ExtractFlagsAndEDNS0Options(m)
			if err != nil || !mo.HasEROption || mo.ErAgentDomain != "agent.example." {
				t.Errorf("ExtractFlagsAndEDNS0Options: has=%v agent=%q err=%v", mo.HasEROption, mo.ErAgentDomain, err)
			}
			RemoveEROption(opt)
			if HasEROption(opt) || len(opt.Option) != 0 {
				t.Errorf("after RemoveEROption: %v", opt.Option)
			}
		})
	}
}

// What AddEROption puts in the OPT survives the wire and reads back. It
// refuses a second option in either form, and a name that is not one.
func TestAddEROptionRoundTripsAndRefusesDuplicates(t *testing.T) {
	m := new(dns.Msg)
	m.SetQuestion("example.", dns.TypeA)
	m.SetEdns0(1232, true)
	if err := AddEROption(m.IsEdns0(), "agent.example"); err != nil {
		t.Fatalf("AddEROption: %v", err)
	}
	buf, err := m.Pack()
	if err != nil {
		t.Fatalf("pack: %v", err)
	}
	wire := new(dns.Msg)
	if err := wire.Unpack(buf); err != nil {
		t.Fatalf("unpack: %v", err)
	}
	if agent, found := ExtractEdns0EROption(wire.IsEdns0()); !found || agent != "agent.example." {
		t.Errorf("off the wire: %q, %v; want agent.example.", agent, found)
	}

	if err := AddEROption(optWith(erLocal(t, "agent.example.")), "other.example."); err == nil {
		t.Error("a second option was added beside one in the EDNS0_LOCAL form")
	}
	if err := AddEROption(optWith(&dns.EDNS0_REPORTING{Code: dns.EDNS0REPORTING, AgentDomain: "agent.example."}), "other.example."); err == nil {
		t.Error("a second option was added beside a native one")
	}
	long := strings.Repeat(strings.Repeat("a", 63)+".", 5)
	if err := AddEROption(optWith(), long); err == nil {
		t.Errorf("a %d-octet name was added", len(long))
	}
}

// A malformed option is not taken for an agent domain.
func TestAMalformedReportChannelOptionIsNotRead(t *testing.T) {
	for _, o := range []dns.EDNS0{
		&dns.EDNS0_LOCAL{Code: EDNS0_ER_OPTION_CODE},
		&dns.EDNS0_LOCAL{Code: EDNS0_ER_OPTION_CODE, Data: []byte{5, 'a'}},
		&dns.EDNS0_REPORTING{Code: dns.EDNS0REPORTING},
	} {
		if agent, found := ExtractEdns0EROption(optWith(o)); found {
			t.Errorf("%#v read as agent domain %q", o, agent)
		}
	}
}

// The limit on the agent domain is its wire length, 255 octets, not the
// length of its presentation form, where an escaped octet takes four
// characters. Two labels of 63 escaped octets take 129 octets on the wire
// and 506 characters written out; they are read in either form. A name over
// 255 octets on the wire is not.
func TestTheReportChannelLimitIsTheWireLength(t *testing.T) {
	escaped := strings.Repeat(strings.Repeat(`\001`, 63)+".", 2)
	for _, tc := range []struct {
		name string
		opt  dns.EDNS0
	}{
		{"native", &dns.EDNS0_REPORTING{Code: dns.EDNS0REPORTING, AgentDomain: escaped}},
		{"local", erLocal(t, escaped)},
	} {
		if agent, found := ExtractEdns0EROption(optWith(tc.opt)); !found || agent != escaped {
			t.Errorf("%s: ExtractEdns0EROption = %q, %v; want the %d-character name", tc.name, agent, found, len(escaped))
		}
	}
	long := strings.Repeat(strings.Repeat("a", 63)+".", 5)
	if agent, found := ExtractEdns0EROption(optWith(&dns.EDNS0_REPORTING{Code: dns.EDNS0REPORTING, AgentDomain: long})); found {
		t.Errorf("a name over 255 wire octets read as agent domain %q", agent)
	}
}
