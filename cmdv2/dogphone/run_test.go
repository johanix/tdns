/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package main

import (
	"encoding/json"
	"net"
	"testing"
	"time"

	"github.com/johanix/tdns/v2/dog/dogjson"
	"github.com/miekg/dns"
)

// serve answers every query over UDP with the records, and returns the port.
// With no records it never answers, and says on seen that it was asked.
func serve(t *testing.T, seen chan<- struct{}, rrs ...string) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	started := make(chan struct{})
	s := &dns.Server{PacketConn: pc, NotifyStartedFunc: func() { close(started) },
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
			if len(rrs) == 0 {
				seen <- struct{}{}
				return
			}
			r := new(dns.Msg)
			r.SetReply(q)
			for _, rr := range rrs {
				r.Answer = append(r.Answer, mustRR(t, rr))
			}
			_ = w.WriteMsg(r)
		})}
	go func() { _ = s.ActivateAndServe() }()
	<-started
	t.Cleanup(func() { _ = s.Shutdown() })
	_, port, _ := net.SplitHostPort(pc.LocalAddr().String())
	return port
}

func mustRR(t *testing.T, s string) dns.RR {
	t.Helper()
	rr, err := dns.NewRR(s)
	if err != nil {
		t.Error(err)
	}
	return rr
}

func runJSON(t *testing.T, id uint64, rq Request, resolvers ...string) dogjson.Response {
	t.Helper()
	b, err := json.Marshal(rq)
	if err != nil {
		t.Error(err)
	}
	return runs.run(id, b, resolvers)
}

func TestRunGivesTheAnswerInParts(t *testing.T) {
	port := serve(t, nil,
		"example.net. 300 IN MX 10 mail.example.net.",
		"example.net. 300 IN RRSIG MX 200 2 300 20270101000000 20261201000000 4711 example.net. AAAA")
	id := runs.new()
	resp := runJSON(t, id, Request{Args: []string{"example.net", "MX", "+do"}, Port: port}, "127.0.0.1")
	if resp.Error != "" || resp.Answer == nil {
		t.Fatalf("response %+v", resp)
	}
	a := resp.Answer
	if a.Rcode != "NOERROR" || a.Zone != "example.net." || a.Transport != "Do53" ||
		len(a.Sections) != 1 || len(a.Sections[0].Records) != 2 {
		t.Fatalf("answer %+v", a)
	}
	mx, sig := a.Sections[0].Records[0], a.Sections[0].Records[1].Signature
	if mx.Data != "10 mail.example.net." || mx.Target != "mail.example.net." || mx.TTL != 300 {
		t.Errorf("MX record %+v", mx)
	}
	if sig == nil || sig.Covers != "MX" || sig.Algorithm != "MLDSA65" || sig.KeyTag != 4711 ||
		sig.Expires != time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC).Unix() {
		t.Errorf("signature %+v", sig)
	}
	if resp := runJSON(t, id, Request{}); resp.Error == "" {
		t.Error("the id could be used again")
	}
}

func TestCancel(t *testing.T) {
	seen := make(chan struct{}, 10)
	port := serve(t, seen)
	rq := Request{Args: []string{"@127.0.0.1", "example.net"}, Port: port}

	id := runs.new()
	done := make(chan dogjson.Response)
	go func() { done <- runJSON(t, id, rq) }()
	<-seen
	runs.cancel(id)
	select {
	case resp := <-done:
		if !resp.Cancelled || resp.Error != "" {
			t.Errorf("response %+v, want cancelled", resp)
		}
	case <-time.After(time.Second):
		t.Fatal("still running a second after the cancel")
	}

	// Before the run has started, and after it has ended.
	id = runs.new()
	runs.cancel(id)
	if resp := runJSON(t, id, rq); !resp.Cancelled {
		t.Errorf("response %+v, want cancelled", resp)
	}
	runs.cancel(id)
	if len(runs.live) != 0 {
		t.Errorf("%d runs left in the table", len(runs.live))
	}
}

func TestErrors(t *testing.T) {
	for _, rq := range []Request{
		{Args: []string{"example.net"}}, // no resolver
		{Args: []string{"@127.0.0.1", "example.net", "+nosuchoption"}},
	} {
		if resp := runJSON(t, runs.new(), rq); resp.Error == "" || resp.Answer != nil || resp.Warnings == nil {
			t.Errorf("%q: response %+v, want an error", rq.Args, resp)
		}
	}
	if resp := runs.run(runs.new(), []byte("{"), nil); resp.Error == "" || resp.Warnings == nil {
		t.Errorf("broken JSON: response %+v, want an error", resp)
	}
}

func TestPickResolver(t *testing.T) {
	list := []string{"fe80::1%en0", "192.0.2.1", "2001:db8::1"}
	for _, c := range []struct {
		v4, v6 bool
		want   string
	}{{false, false, "192.0.2.1"}, {true, false, "192.0.2.1"}, {false, true, "2001:db8::1"}} {
		if got, err := pickResolver(list, c.v4, c.v6); err != nil || got != c.want {
			t.Errorf("-4 %v, -6 %v: %q, %v, want %q", c.v4, c.v6, got, err, c.want)
		}
	}
	if got, err := pickResolver(list[:1], false, false); err == nil {
		t.Errorf("only a link-local resolver: %q, want an error", got)
	}
}
