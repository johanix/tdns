package xfr_test

import (
	"io"
	"log"
	"sync/atomic"
	"testing"
	"time"

	"github.com/johanix/tdns/v2/xfr"
	"github.com/miekg/dns"
)

// serveAccepting is serve over TCP, with a dns.Server that lets every request
// through to the handler: miekg's default MsgAcceptFunc rejects UPDATE and a
// count of questions other than one before any handler.
func serveAccepting(t *testing.T, server *xfr.Server) string {
	t.Helper()
	sock := listen(t)
	sock.udp.Close()
	srv := &dns.Server{Listener: sock.tcp,
		MsgAcceptFunc: func(dns.Header) dns.MsgAcceptAction { return dns.MsgAccept }}
	server.Install(srv)
	started := make(chan struct{})
	srv.NotifyStartedFunc = func() { close(started) }
	go func() { _ = srv.ActivateAndServe() }()
	<-started
	t.Cleanup(func() { _ = srv.Shutdown() })
	return sock.addr
}

func TestDefaultHandler(t *testing.T) {
	s := xfr.NewServer(xfr.ServerConfig{Security: keys, Logger: log.New(io.Discard, "", 0)})
	// A primary nobody may transfer, and a secondary nobody may NOTIFY that has
	// no version yet. Run is not called: the secondary never loads.
	pz, err := s.AddZone(xfr.ZoneConfig{Name: zone})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pz.Publish(rrs(t, "example. 3600 IN SOA ns.example. host.example. 1 3600 600 86400 300",
		"example. 3600 IN NS ns.example.", "a.example. 60 IN A 192.0.2.1")); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddZone(xfr.ZoneConfig{Name: "sec.", Upstreams: []xfr.PeerConf{{Addr: "192.0.2.1"}},
		AllowNotify: []xfr.AclEntry{{Prefix: "127.0.0.1/32", Key: xfr.BLOCKED}}}); err != nil {
		t.Fatal(err)
	}
	addr := serveAccepting(t, s)

	// The default handler answers NXDOMAIN, which xfr never does.
	var got atomic.Int32
	s.SetDefaultHandler(dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		got.Add(1)
		m := new(dns.Msg)
		m.SetRcode(r, dns.RcodeNameError)
		_ = w.WriteMsg(m)
	}))

	query := func(name string, qtype uint16) func() *dns.Msg {
		return func() *dns.Msg { m := new(dns.Msg); m.SetQuestion(name, qtype); return m }
	}
	cases := []struct {
		what  string
		msg   func() *dns.Msg
		rcode int // xfr's answer; -1: the default handler's
	}{
		{"a name inside a zone", query("a.example.", dns.TypeA), -1},
		{"another type at the apex", query(zone, dns.TypeNS), -1},
		{"a name in no zone", query("other.", dns.TypeSOA), -1},
		{"another class", func() *dns.Msg {
			m := query("version.bind.", dns.TypeTXT)()
			m.Question[0].Qclass = dns.ClassCHAOS
			return m
		}, -1},
		{"two questions", func() *dns.Msg {
			m := query("a.example.", dns.TypeA)()
			m.Question = append(m.Question, m.Question[0])
			return m
		}, -1},
		{"no question", func() *dns.Msg { m := new(dns.Msg); m.Id = dns.Id(); return m }, -1},
		{"an UPDATE", func() *dns.Msg { m := new(dns.Msg); m.SetUpdate(zone); return m }, -1},
		{"a NOTIFY for a primary", func() *dns.Msg { m := new(dns.Msg); m.SetNotify(zone); return m }, -1},

		{"SOA at the apex", query(zone, dns.TypeSOA), dns.RcodeSuccess},
		{"an AXFR the ACL denies", query(zone, dns.TypeAXFR), dns.RcodeRefused},
		{"an IXFR the ACL denies", query(zone, dns.TypeIXFR), dns.RcodeRefused},
		{"a NOTIFY the ACL denies", func() *dns.Msg { m := new(dns.Msg); m.SetNotify("sec."); return m }, dns.RcodeRefused},
		{"SOA of a secondary with no version", query("sec.", dns.TypeSOA), dns.RcodeServerFailure},
	}
	c := &dns.Client{Net: "tcp", Timeout: 5 * time.Second}
	for _, tc := range cases {
		before := got.Load()
		resp, _, err := c.Exchange(tc.msg(), addr)
		if err != nil {
			t.Errorf("%s: %v", tc.what, err)
			continue
		}
		reached := got.Load() > before
		switch {
		case tc.rcode < 0 && (!reached || resp.Rcode != dns.RcodeNameError):
			t.Errorf("%s: %s, want the default handler's NXDOMAIN", tc.what, dns.RcodeToString[resp.Rcode])
		case tc.rcode >= 0 && reached:
			t.Errorf("%s reached the default handler", tc.what)
		case tc.rcode >= 0 && resp.Rcode != tc.rcode:
			t.Errorf("%s: %s, want %s", tc.what, dns.RcodeToString[resp.Rcode], dns.RcodeToString[tc.rcode])
		}
	}

	// A signed request reaches the handler only with a good signature, and
	// its reply is signed.
	signed := &dns.Client{Net: "tcp", Timeout: 5 * time.Second, TsigSecret: map[string]string{keyName: secret}}
	m := query("a.example.", dns.TypeA)()
	m.SetTsig(keyName, dns.HmacSHA256, 300, time.Now().Unix())
	before := got.Load()
	resp, _, err := signed.Exchange(m, addr)
	switch {
	case err != nil:
		t.Errorf("signed query: %v", err)
	case got.Load() == before || resp.Rcode != dns.RcodeNameError:
		t.Errorf("signed query: %s, want the default handler's NXDOMAIN", dns.RcodeToString[resp.Rcode])
	case resp.IsTsig() == nil:
		t.Error("the default handler's reply to a signed query is not signed")
	}
	forged := &dns.Client{Net: "tcp", Timeout: 5 * time.Second,
		TsigSecret: map[string]string{keyName: "Zm9yZ2VkZm9yZ2VkZm9yZ2VkZm9yZ2VkZm9yZ2Vk"}}
	m = query("a.example.", dns.TypeA)()
	m.SetTsig(keyName, dns.HmacSHA256, 300, time.Now().Unix())
	before = got.Load()
	// The client cannot verify the reply's signature either, so err is set
	// whatever the reply; there must be one.
	resp, _, err = forged.Exchange(m, addr)
	if got.Load() != before {
		t.Error("a query with a bad signature reached the default handler")
	}
	switch {
	case resp == nil:
		t.Errorf("a query with a bad signature got no reply (%v), want NOTAUTH", err)
	case resp.Rcode != dns.RcodeNotAuth:
		t.Errorf("a query with a bad signature: %s, want NOTAUTH", dns.RcodeToString[resp.Rcode])
	}

	// Without a default handler, xfr refuses what it does not answer.
	s.SetDefaultHandler(nil)
	resp, _, err = c.Exchange(query("a.example.", dns.TypeA)(), addr)
	switch {
	case err != nil:
		t.Errorf("after removing the default handler: %v", err)
	case resp.Rcode != dns.RcodeRefused:
		t.Errorf("after removing the default handler: %s, want REFUSED", dns.RcodeToString[resp.Rcode])
	}
}
