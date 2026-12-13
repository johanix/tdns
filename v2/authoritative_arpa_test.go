package tdns

import (
	"context"
	"slices"
	"strings"
	"testing"

	edns0 "github.com/johanix/tdns/v2/edns0"
	"github.com/miekg/dns"
	"github.com/mitchellh/mapstructure"
	"gopkg.in/yaml.v3"
)

// arpaServer makes the process a tdns-auth whose global Conf has the
// service and listeners blocks the test sets in setup, published as the
// runtime-config snapshot the signal's readers use. Everything is put back
// when the test ends.
func arpaServer(t *testing.T, setup func(c *Config)) {
	t.Helper()
	keepLiveConfig(t)
	savedType, savedService, savedListeners := Globals.App.Type, Conf.Service, Conf.Listeners
	t.Cleanup(func() {
		Globals.App.Type, Conf.Service, Conf.Listeners = savedType, savedService, savedListeners
	})
	Globals.App.Type = AppTypeAuth
	Conf.Service.Transport = TransportConf{}
	Conf.Service.Identities = nil
	Conf.Listeners = ListenersConf{}
	setup(&Conf)
	// A fresh snapshot, so that no earlier test's DoH values are kept as
	// the ones the listeners started with.
	liveConfig.Store(&RuntimeConfig{})
	Conf.publishRuntimeConfig()
}

// askArpa asks DefaultQueryHandler qname/qtype with the DO bit set.
func askArpa(t *testing.T, qname string, qtype uint16) *dns.Msg {
	t.Helper()
	req := new(dns.Msg)
	req.SetQuestion(qname, qtype)
	req.SetEdns0(1232, true)
	return askMsg(t, req)
}

// checkLocal checks what every answer at or under authoritative.arpa has:
// NOERROR, AA set, RA clear, nothing in authority, and no DNSSEC record
// anywhere, although the query set DO.
func checkLocal(t *testing.T, m *dns.Msg) {
	t.Helper()
	if m.Rcode != dns.RcodeSuccess || !m.Authoritative || m.RecursionAvailable || len(m.Ns) != 0 {
		t.Fatalf("rcode %s AA %v RA %v authority %v, want NOERROR, AA, no RA, no authority",
			dns.RcodeToString[m.Rcode], m.Authoritative, m.RecursionAvailable, m.Ns)
	}
	for _, rr := range append(append([]dns.RR{}, m.Answer...), m.Extra...) {
		switch rr.Header().Rrtype {
		case dns.TypeRRSIG, dns.TypeNSEC, dns.TypeNSEC3, dns.TypeDNSKEY:
			t.Fatalf("a DNSSEC record in an unsigned answer: %s", rr)
		}
	}
}

// The answer is what the server serves at _dns.<identity> for the first
// identity whose _dns owner is in a zone hosted here: the operator's records
// as provisioned, owner changed to the name as asked, TargetName, SvcParams
// and TTL kept. An identity not at home here is passed over, and the
// signal laid out from service.transport is not used.
func TestAuthoritativeArpaAnswersTheIdentitysServedSignal(t *testing.T) {
	const z = "arpa.sig.example."
	signalTestZone(t, z, z+`	3600	IN	NS	ns1.`+z+`
ns1.`+z+`	3600	IN	A	127.0.0.1
_dns.ns1.`+z+`	300	IN	SVCB	1 . oots="dot:30"
_dns.ns1.`+z+`	300	IN	SVCB	1 dot.elsewhere.example. port=8853 oots="doq:20"
`, "127.0.0.1:53")
	arpaServer(t, func(c *Config) {
		c.Service.Identities = []string{"ns9.not-here.example.", "ns1." + z}
		c.Service.Transport = TransportConf{Type: "svcb", Signal: "doh:50"}
	})

	const asked = "_DNS.Authoritative.ARPA."
	m := askArpa(t, asked, dns.TypeSVCB)
	checkLocal(t, m)
	if len(m.Answer) != 2 {
		t.Fatalf("answer %v, want the two provisioned records", m.Answer)
	}
	var texts []string
	for _, rr := range m.Answer {
		h := rr.Header()
		if h.Name != asked || h.Ttl != 300 || h.Rrtype != dns.TypeSVCB {
			t.Errorf("record %s: want owner %s, TTL 300, SVCB", rr, asked)
		}
		texts = append(texts, rr.String())
	}
	all := strings.Join(texts, "\n")
	for _, want := range []string{`1 . oots="dot:30"`, `1 dot.elsewhere.example. port="8853" oots="doq:20"`} {
		if !strings.Contains(all, want) {
			t.Errorf("answer\n%s\nlacks %s", all, want)
		}
	}
	if strings.Contains(all, "doh") {
		t.Errorf("answer\n%s\nholds the signal laid out from service.transport", all)
	}
	// The zone's own records are untouched by the owner change.
	if got := askArpa(t, "_dns.ns1."+z, dns.TypeSVCB); len(got.Answer) == 0 ||
		!strings.HasPrefix(got.Answer[0].Header().Name, "_dns.ns1.") {
		t.Errorf("the identity's own answer after the arpa answer: %v", got.Answer)
	}
}

// With no identity at home in a zone hosted here, the answer is laid out
// from service.transport, as the signal pass lays out what it writes: with
// the alpn, the DoH path and the h3 the DoH listeners started with, not
// those a later reload decoded.
func TestAuthoritativeArpaLaysOutTheSignalWithoutAServedIdentity(t *testing.T) {
	arpaServer(t, func(c *Config) {
		c.Service.Identities = []string{"ns1.not-here.example."}
		c.Service.Transport = TransportConf{Type: "svcb", Signal: "doh:50,dot:10",
			Ports: map[string]uint16{"doh": 8443}}
		c.Listeners.DoHPath = "/custom"
		c.Listeners.Ports.DoH = []uint16{8443}
		c.Listeners.Ports.DoHH3 = []uint16{8443}
	})
	// What a reload that changes the listeners decodes, and the snapshot
	// it then publishes.
	Conf.Listeners.DoHPath = "/new"
	Conf.Listeners.Ports.DoHH3 = nil
	Conf.publishRuntimeConfig()

	m := askArpa(t, authoritativeArpaOwner, dns.TypeSVCB)
	checkLocal(t, m)
	var texts []string
	for _, rr := range m.Answer {
		if rr.Header().Name != authoritativeArpaOwner || rr.Header().Ttl != 10800 {
			t.Errorf("record %s: want owner %s and the signal's TTL 10800", rr, authoritativeArpaOwner)
		}
		texts = append(texts, rr.String())
	}
	all := strings.Join(texts, "\n")
	for _, want := range []string{`1 . oots="dot:10"`,
		`1 . alpn="h2,h3" port="8443" dohpath="/custom{?dns}" oots="doh:50"`} {
		if !strings.Contains(all, want) {
			t.Errorf("answer\n%s\nlacks %s", all, want)
		}
	}
	if len(m.Answer) != 2 {
		t.Errorf("answer\n%s\nwant two records", all)
	}
}

// Every other question at or under authoritative.arpa gets NODATA, and so
// does the signal when service.transport publishes none.
func TestAuthoritativeArpaNodata(t *testing.T) {
	arpaServer(t, func(c *Config) {
		c.Service.Transport = TransportConf{Type: "svcb", Signal: "dot:10"}
	})
	for _, q := range []struct {
		name  string
		qtype uint16
	}{
		{authoritativeArpaOwner, dns.TypeA},
		{authoritativeArpaOwner, dns.TypeHTTPS},
		{authoritativeArpa, dns.TypeSOA},
		{authoritativeArpa, dns.TypeSVCB},
		{"_dns.x." + authoritativeArpa, dns.TypeSVCB},
		{"foo." + authoritativeArpa, dns.TypeDS},
	} {
		m := askArpa(t, q.name, q.qtype)
		checkLocal(t, m)
		if len(m.Answer) != 0 {
			t.Errorf("%s %s: answer %v, want NODATA", q.name, dns.TypeToString[q.qtype], m.Answer)
		}
	}

	for _, typ := range []string{"none", ""} {
		Conf.Service.Transport.Type = typ
		Conf.publishRuntimeConfig()
		m := askArpa(t, authoritativeArpaOwner, dns.TypeSVCB)
		checkLocal(t, m)
		if len(m.Answer) != 0 {
			t.Errorf("type %q: answer %v, want NODATA", typ, m.Answer)
		}
	}
}

// With the option off, and on any app but tdns-auth, authoritative.arpa is
// not served locally: the query goes the way it went before, here to
// REFUSED, as no zone hosted here covers it.
func TestAuthoritativeArpaOffAnswersAsBefore(t *testing.T) {
	off := false
	arpaServer(t, func(c *Config) {
		c.Service.Transport = TransportConf{Type: "svcb", Signal: "dot:10", AuthoritativeArpa: &off}
	})
	if m := askArpa(t, authoritativeArpaOwner, dns.TypeSVCB); m.Rcode != dns.RcodeRefused || len(m.Answer) != 0 {
		t.Fatalf("option off: rcode %s answer %v, want REFUSED as before", dns.RcodeToString[m.Rcode], m.Answer)
	}

	on := true
	Conf.Service.Transport.AuthoritativeArpa = &on
	Conf.publishRuntimeConfig()
	if !Conf.answersAuthoritativeArpa(authoritativeArpaOwner) {
		t.Fatalf("authoritative-arpa: true does not turn it on")
	}
	Globals.App.Type = AppTypeAgent
	if Conf.answersAuthoritativeArpa(authoritativeArpaOwner) {
		t.Fatalf("an agent answers authoritative.arpa")
	}
	Globals.App.Type = AppTypeAuth
	if Conf.answersAuthoritativeArpa("authoritative.arpa.example.") || Conf.answersAuthoritativeArpa("arpa.") {
		t.Fatalf("a name outside authoritative.arpa is answered as it")
	}
}

// service.transport.authoritative-arpa decodes from the config file: absent
// is on, false off, true on, and the key is not reported unused.
func TestAuthoritativeArpaOptionDecodes(t *testing.T) {
	for _, tc := range []struct {
		line string
		want bool
	}{
		{"", true},
		{"    authoritative-arpa: false\n", false},
		{"    authoritative-arpa: true\n", true},
	} {
		var raw map[string]interface{}
		text := "service:\n  name: T\n  transport:\n    type: svcb\n    signal: \"dot:10\"\n" + tc.line
		if err := yaml.Unmarshal([]byte(text), &raw); err != nil {
			t.Fatalf("yaml: %v", err)
		}
		conf := &Config{}
		md := &mapstructure.Metadata{}
		if err := decodeConfigMap(raw, conf, md); err != nil {
			t.Fatalf("%q: decode: %v", tc.line, err)
		}
		if got := conf.Service.Transport.authoritativeArpaOn(); got != tc.want {
			t.Errorf("%q: on %v, want %v", tc.line, got, tc.want)
		}
		if slices.ContainsFunc(md.Unused, func(u string) bool { return strings.Contains(strings.ToLower(u), "authoritative-arpa") }) {
			t.Errorf("%q: the key is reported unused: %v", tc.line, md.Unused)
		}
	}
}

// An identity whose _dns owner is in a hosted root zone is at home here: the
// root is the zone for every name no other hosted zone holds (FindZoneOrRoot),
// so its records are the answer, not the signal laid out from
// service.transport.
func TestAuthoritativeArpaFindsTheIdentityInAHostedRoot(t *testing.T) {
	root := testZone(t, ".", `.	3600	IN	SOA	a.root.test. hostmaster.root.test. 1 7200 1800 604800 7200
.	3600	IN	NS	a.root.test.
a.root.test.	3600	IN	A	127.0.0.1
_dns.ns1.root.test.	300	IN	SVCB	1 . oots="dot:30"
`)
	registerZones(t, root)
	arpaServer(t, func(c *Config) {
		c.Service.Identities = []string{"ns1.root.test."}
		c.Service.Transport = TransportConf{Type: "svcb", Signal: "doh:50"}
	})

	m := askArpa(t, authoritativeArpaOwner, dns.TypeSVCB)
	checkLocal(t, m)
	if len(m.Answer) != 1 || !strings.Contains(m.Answer[0].String(), `1 . oots="dot:30"`) {
		t.Fatalf("answer %v, want the root zone's record for the identity", m.Answer)
	}
}

// A query for authoritative.arpa that carries a KeyState option is answered
// locally, before the option is looked at: no KeyState option is attached
// and nothing is signed, although a childsync zone hosted here, with an
// UPDATE Receiver key to sign with, is a parent of the name.
func TestAuthoritativeArpaIgnoresKeyState(t *testing.T) {
	prevKdb := Conf.Internal.KeyDB
	t.Cleanup(func() { Conf.Internal.KeyDB = prevKdb })
	kdb := newTestKeyDB(t)
	Conf.Internal.KeyDB = kdb
	arpa := testZone(t, "arpa.", `arpa.	3600	IN	SOA	ns.arpa. hostmaster.arpa. 1 7200 1800 604800 7200
arpa.	3600	IN	NS	ns.arpa.
ns.arpa.	3600	IN	A	127.0.0.1
`)
	registerZones(t, arpa)
	arpa.KeyDB = kdb
	arpa.Options = map[ZoneOption]bool{OptChildSync: true}
	// With the UPDATE Receiver's key the KeyState option would be attached
	// and signed: without one it is left off (fail closed), and the test
	// would pass whether the option was looked at or not.
	keyStateReceiver(t, kdb, arpa.ZoneName)
	arpaServer(t, func(c *Config) {
		c.Service.Transport = TransportConf{Type: "svcb", Signal: "dot:10"}
	})

	m := askKeyStateFor(t, authoritativeArpaOwner, dns.TypeSVCB, 4711)
	checkLocal(t, m)
	if len(m.Answer) == 0 {
		t.Fatalf("answer %v, want the signal", m.Answer)
	}
	if _, found := edns0.ExtractKeyStateOption(m.IsEdns0()); found {
		t.Errorf("the local answer carries a KeyState option")
	}
	if keyStateSig0(m) != nil {
		t.Errorf("the local answer is SIG(0)-signed")
	}
}

// A tdns-auth with no zones has no DefaultQueryHandler, and gets
// AuthoritativeArpaQueryHandler in its place: it answers authoritative.arpa
// and passes every other query on, and these too with the option off, so
// they go as they went before.
func TestAuthoritativeArpaOnAZonelessAuth(t *testing.T) {
	arpaServer(t, func(c *Config) {
		c.Service.Transport = TransportConf{Type: "svcb", Signal: "dot:10"}
	})
	zoneless := &Config{}
	h := queryHandlerFor(zoneless)
	if h == nil {
		t.Fatal("a zone-less tdns-auth gets no query handler")
	}
	ask := func(qname string) (*fakeRW, error) {
		req := new(dns.Msg)
		req.SetQuestion(qname, dns.TypeSVCB)
		rw := &fakeRW{remote: udpAddr("127.0.0.1")}
		err := h(context.Background(), &DnsQueryRequest{ResponseWriter: rw, Msg: req, Qname: qname, Qtype: dns.TypeSVCB})
		return rw, err
	}
	rw, err := ask(authoritativeArpaOwner)
	if err != nil || rw.written == nil || len(rw.written.Answer) == 0 {
		t.Fatalf("authoritative.arpa: err %v, reply %v; want the signal", err, rw.written)
	}
	checkLocal(t, rw.written)
	if rw, err := ask("_dns.ns1.example."); err != ErrNotHandled || rw.written != nil {
		t.Errorf("another name: err %v, reply %v; want it passed on", err, rw.written)
	}
	off := false
	Conf.Service.Transport.AuthoritativeArpa = &off
	Conf.publishRuntimeConfig()
	if rw, err := ask(authoritativeArpaOwner); err != ErrNotHandled || rw.written != nil {
		t.Errorf("option off: err %v, reply %v; want it passed on", err, rw.written)
	}

	// Only tdns-auth: another zone-less app gets no handler, and one with
	// zones gets DefaultQueryHandler, which answers it itself.
	Globals.App.Type = AppTypeImr
	if queryHandlerFor(zoneless) != nil {
		t.Errorf("a zone-less tdns-imr gets a query handler")
	}
}
