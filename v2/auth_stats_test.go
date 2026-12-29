/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package tdns

import (
	"bytes"
	"context"
	"encoding/json"
	"maps"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	"github.com/johanix/tdns/v2/edns0"
	"github.com/miekg/dns"
)

func statsAt(level string) *AuthStats {
	return newAuthStats(AuthEngineConf{Stats: AuthStatsConf{Level: level}})
}

// answering is a handler that answers with rcode.
func answering(rcode int) func(dns.ResponseWriter, *dns.Msg) {
	return func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetRcode(r, rcode)
		_ = w.WriteMsg(m)
	}
}

// Every query is counted once by transport and once by response code or as
// not answered, NOTIFY and UPDATE not at all.
func TestAuthStatsBasicCounts(t *testing.T) {
	s := statsAt("basic")
	udp := func() dns.ResponseWriter { return &fakeRW{remote: udpFrom("192.0.2.1")} }
	h2 := newDoHResponseWriter(new(bytes.Buffer), withRemote(dohRequestOver(2), "192.0.2.1:4443"), queryMsg())
	h3 := newDoHResponseWriter(new(bytes.Buffer), withRemote(dohRequestOver(3), "192.0.2.1:4443"), queryMsg())
	countAuthQueries(s, ctDo53UDP, answering(dns.RcodeSuccess))(udp(), queryMsg())
	countAuthQueries(s, ctDo53TCP, answering(dns.RcodeFormatError))(udp(), queryMsg())
	countAuthQueries(s, ctDoT, answering(dns.RcodeServerFailure))(udp(), queryMsg())
	countAuthQueries(s, ctDoQ, answering(dns.RcodeNameError))(udp(), queryMsg())
	countAuthQueries(s, ctDoH, answering(dns.RcodeNotImplemented))(h2, queryMsg())
	countAuthQueries(s, ctDoH, answering(dns.RcodeRefused))(h3, queryMsg())
	countAuthQueries(s, ctDoQ, answering(dns.RcodeBadVers))(udp(), queryMsg())
	countAuthQueries(s, ctDoQ, answering(dns.RcodeNotAuth))(udp(), queryMsg())
	countAuthQueries(s, ctDoQ, func(dns.ResponseWriter, *dns.Msg) {})(udp(), queryMsg())

	served := 0
	other := countAuthQueries(s, ctDoT, func(dns.ResponseWriter, *dns.Msg) { served++ })
	other(udp(), new(dns.Msg).SetNotify("example.test."))
	other(udp(), new(dns.Msg).SetUpdate("example.test."))
	other(udp(), new(dns.Msg)) // no question
	if served != 3 {
		t.Errorf("the handler ran %d times for the messages that are not counted, want 3", served)
	}

	rep := s.Counters(false)
	if rep.Queries != 9 || rep.NoReply != 1 || rep.Truncated != 0 || rep.Since.IsZero() {
		t.Errorf("report %+v, want 9 queries, 1 without a reply", rep)
	}
	for name, want := range map[string]uint64{"do53/udp": 1, "do53/tcp": 1, "dot": 1, "doq": 4, "doh/2": 1, "doh/3": 1} {
		if rep.Transports[name] != want {
			t.Errorf("%s: %d, want %d", name, rep.Transports[name], want)
		}
	}
	for _, name := range AuthCounterRcodes {
		if rep.Rcodes[name] != 1 {
			t.Errorf("%s: %d, want 1", name, rep.Rcodes[name])
		}
	}
}

// A zone transfer writes many messages and is one query. A reply written
// already packed counts by its header.
func TestAuthStatsOneReplyPerQuery(t *testing.T) {
	s := statsAt("basic")
	w := &fakeRW{remote: udpFrom("192.0.2.1")}
	countAuthQueries(s, ctDo53TCP, func(w dns.ResponseWriter, r *dns.Msg) {
		answering(dns.RcodeSuccess)(w, r)
		answering(dns.RcodeServerFailure)(w, r)
	})(w, queryMsg())
	countAuthQueries(s, ctDoQ, func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetRcode(r, dns.RcodeRefused)
		m.Truncated = true
		packed, _ := m.Pack()
		_, _ = w.Write(packed)
	})(w, queryMsg())
	rep := s.Counters(false)
	if rep.Rcodes["NOERROR"] != 1 || rep.Rcodes["SERVFAIL"] != 0 || rep.Rcodes["REFUSED"] != 1 || rep.Truncated != 1 || rep.NoReply != 0 {
		t.Errorf("report %+v, want one NOERROR, one REFUSED with TC", rep)
	}
}

// A reply that the Do53 chain truncates is counted as sent, with TC. A request whose TSIG fails is not counted.
func TestAuthStatsCountsTruncatedOverDo53(t *testing.T) {
	s := statsAt("basic")
	big := func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		for range 40 {
			m.Answer = append(m.Answer, &dns.TXT{
				Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeTXT, Class: dns.ClassINET},
				Txt: []string{strings.Repeat("x", 200)},
			})
		}
		_ = w.WriteMsg(m)
	}
	h := do53Handler(false, big, func(h func(dns.ResponseWriter, *dns.Msg)) func(dns.ResponseWriter, *dns.Msg) {
		return countAuthQueries(s, ctDo53UDP, h)
	})
	h(&fakeRW{remote: udpFrom("192.0.2.1")}, queryMsg())
	signed := queryMsg()
	signed.SetTsig("key.example.", dns.HmacSHA256, 300, time.Now().Unix())
	h(&fakeRW{remote: udpFrom("192.0.2.1"), tsigStatus: dns.ErrSig}, signed)
	if rep := s.Counters(false); rep.Queries != 1 || rep.Truncated != 1 || rep.Rcodes["NOERROR"] != 1 {
		t.Errorf("report %+v, want one query, answered NOERROR with TC", rep)
	}
}

// Off, the handler gets the listener's own writer and nothing is allocated.
func TestAuthStatsOffCostsNothing(t *testing.T) {
	s := statsAt("off")
	if s.cur.Load() != nil || s.Counters(false) != nil {
		t.Fatal("off, yet something is collected")
	}
	w, q := &fakeRW{remote: udpFrom("192.0.2.1")}, queryMsg()
	var got dns.ResponseWriter
	h := countAuthQueries(s, ctDo53UDP, func(w dns.ResponseWriter, _ *dns.Msg) { got = w })
	if n := testing.AllocsPerRun(1000, func() { h(w, q) }); n != 0 {
		t.Errorf("%v allocations per query, want none", n)
	}
	if got != dns.ResponseWriter(w) {
		t.Errorf("the handler got a %T, want the listener's writer", got)
	}
}

// Two copies on one cache line would make cores compete for it.
func TestAuthCounterCopyIsACacheLine(t *testing.T) {
	if n := unsafe.Sizeof(authCounterCopy{}); n != 128 {
		t.Errorf("a copy of the counters is %d bytes, want 128", n)
	}
	if a := uintptr(unsafe.Pointer(statsAt("basic").cur.Load().basic)) % 128; a != 0 {
		t.Errorf("the counters start %d bytes into a cache line", a)
	}
}

// Only tdns-auth has statistics.
func TestAuthStatsFor(t *testing.T) {
	saved := Globals.App.Type
	t.Cleanup(func() { Globals.App.Type = saved })
	conf := &Config{}
	conf.AuthEngine.ClientStats.Enabled = true
	Globals.App.Type = AppTypeAuth
	s := authStatsFor(conf)
	if st := s.State(); st != (AuthStatsState{Level: "basic", ConfigLevel: "basic", ClientStats: true, ConfigClientStats: true}) {
		t.Errorf("state %+v, want basic, the default, with client-stats", st)
	}
	if n := s.clientRows().rows; n != DefaultAuthClientStatsSlots {
		t.Errorf("%d client rows, want %d", n, DefaultAuthClientStatsSlots)
	}
	Globals.App.Type = AppTypeAgent
	if authStatsFor(conf) != nil {
		t.Error("tdns-agent has statistics it has no command to read")
	}
}

// Changing one part keeps the counters of the other, and setting what is
// already set keeps its own.
func TestAuthStatsSet(t *testing.T) {
	s := statsAt("basic")
	h := countAuthQueries(s, ctDoT, answering(dns.RcodeSuccess))
	ask := func() { h(&fakeRW{remote: tcpFrom("192.0.2.1")}, queryMsg()) }
	basic, off, on, no := "basic", "off", true, false
	set := func(level *string, clients *bool) {
		t.Helper()
		if err := s.Set(level, clients); err != nil {
			t.Fatal(err)
		}
	}
	ask()
	set(&basic, &on)
	ask()
	if rep := s.Counters(false); rep.Queries != 2 {
		t.Errorf("%d queries, want 2: turning client-stats on must not reset them", rep.Queries)
	}
	set(&off, nil)
	ask()
	if n := reportTotal(s.clientRows().Snapshot(nil, false)); n != 2 || s.Counters(false) != nil {
		t.Errorf("%d queries per client, want 2, and no server counters", n)
	}
	set(nil, &no)
	if s.cur.Load() != nil {
		t.Error("everything off, yet something is collected")
	}
	set(&basic, nil)
	if rep := s.Counters(false); rep.Queries != 0 {
		t.Errorf("%d queries, want a new period after off", rep.Queries)
	}
	for _, bad := range []string{"", "zone", "on"} {
		if s.Set(&bad, nil) == nil {
			t.Errorf("level %q accepted", bad)
		}
	}
	if s.Set(nil, nil) == nil {
		t.Error("nothing to set, and no error")
	}
	if st := s.State(); st.Level != "basic" || st.ConfigLevel != "basic" {
		t.Errorf("state %+v after refused changes", st)
	}
}

// A reload applies only what has changed in the config, and leaves the rest
// as it was set at run time.
func TestAuthStatsReload(t *testing.T) {
	type conf struct {
		level   string
		clients bool
		slots   int
	}
	basic, off, on, no := "basic", "off", true, false
	for _, tc := range []struct {
		name       string
		start      conf
		setLevel   *string
		setClients *bool
		reload     conf
		level      string
		rows       int
	}{
		{"same config keeps the level that was set", conf{level: "off"}, &basic, nil, conf{level: "off"}, "basic", 0},
		{"basic written out is the default", conf{}, &off, nil, conf{level: "basic"}, "off", 0},
		{"another level is applied", conf{level: "basic"}, &off, nil, conf{level: "off"}, "off", 0},
		{"a level that changes to the one set", conf{level: "off"}, &basic, nil, conf{level: "basic"}, "basic", 0},
		{"same config keeps client-stats", conf{}, nil, &on, conf{}, "basic", 8},
		{"client-stats turned off stays off", conf{clients: true}, nil, &no, conf{clients: true}, "basic", 0},
		{"client-stats changed in the config", conf{clients: true}, nil, nil, conf{}, "basic", 0},
		{"more slots", conf{clients: true}, nil, nil, conf{clients: true, slots: 16}, "basic", 16},
		{"more slots, with client-stats turned off", conf{clients: true}, nil, &no, conf{clients: true, slots: 16}, "basic", 0},
	} {
		ae := func(c conf) (a AuthEngineConf) {
			a.Stats.Level, a.ClientStats.Enabled, a.Tuning.ClientStatsSlots = c.level, c.clients, c.slots
			return a
		}
		s := newAuthStats(ae(tc.start))
		if tc.setLevel != nil || tc.setClients != nil {
			if err := s.Set(tc.setLevel, tc.setClients); err != nil {
				t.Fatal(err)
			}
		}
		s.Reload(ae(tc.reload))
		if s.level != tc.level || s.rows != tc.rows {
			t.Errorf("%s: level %s with %d rows, want %s with %d", tc.name, s.level, s.rows, tc.level, tc.rows)
		}
	}
}

// The config, as the daemon reads it: "off" without quotes is a level, a key
// taken out goes back to the default on a reload, and an unknown level is
// refused.
func TestAuthStatsConfig(t *testing.T) {
	prev := Globals.App.Type
	Globals.App.Type = AppTypeAuth
	t.Cleanup(func() { Globals.App.Type = prev })
	read := func(conf *Config, text string) error {
		t.Helper()
		if err := os.WriteFile(conf.Internal.CfgFile, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
		m, _, err := LoadRawConfigMap(conf.Internal.CfgFile)
		if err != nil {
			t.Fatal(err)
		}
		if err := decodeConfigMap(m, conf, nil); err != nil {
			return err
		}
		return conf.AuthEngine.Stats.Validate()
	}
	conf := &Config{}
	conf.Internal.CfgFile = writeCfg(t, "")
	if err := read(conf, "authengine:\n   stats:\n      level: off\n"); err != nil || conf.AuthEngine.Stats.Level != "off" {
		t.Errorf("level: off read as %q (%v)", conf.AuthEngine.Stats.Level, err)
	}
	if err := read(conf, "authengine:\n   stats:\n      level: basic\n   client-stats:\n      enabled: true\n"); err != nil || conf.AuthEngine.Stats.Level != "basic" {
		t.Errorf("level: basic read as %q (%v)", conf.AuthEngine.Stats.Level, err)
	}
	if err := read(conf, "authengine:\n   options: []\n"); err != nil || conf.AuthEngine.Stats.Level != "" || conf.AuthEngine.ClientStats.Enabled {
		t.Errorf("keys taken out: %+v %+v (%v), want the defaults", conf.AuthEngine.Stats, conf.AuthEngine.ClientStats, err)
	}
	if err := read(conf, "authengine:\n   stats:\n      level: all\n"); err == nil || !strings.Contains(err.Error(), "authengine.stats.level") {
		t.Errorf("level: all: err = %v, want it refused under its own key", err)
	}
}

// The daemon's own reload: a refused one changes nothing, one with the same
// level leaves what was set at run time, and one with another level applies
// it.
func TestAuthStatsFullReload(t *testing.T) {
	keepLiveConfig(t)
	prev := Globals.App.Type
	Globals.App.Type = AppTypeAuth
	t.Cleanup(func() { Globals.App.Type = prev })
	conf := &Config{}
	conf.Internal.KeyDB = newTestKeyDB(t)
	conf.Internal.ApiAccess = &apiAccessHolder{}
	conf.Internal.ServerErrors = NewServerErrorRegistry()
	s := statsAt("off")
	conf.Internal.authStats.Store(s)
	basic := "basic"
	if err := s.Set(&basic, nil); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	base := "service:\n   name: tdns-auth\napiserver:\n   socket: /var/run/tdns/tdns-auth.sock\n" +
		"db:\n   file: " + filepath.Join(dir, "tdns.db") + "\nlog:\n   file: " + filepath.Join(dir, "tdns.log") +
		"\nlisteners:\n   addresses: [ 127.0.0.1:5399 ]\n   transports: [ do53 ]\n"
	for _, tc := range []struct {
		name, text    string
		refused       bool
		level, config string
	}{
		{"same level", "authengine:\n   stats:\n      level: off\n", false, "basic", "off"},
		{"level taken out", "", false, "basic", "basic"},
		{"another level", "authengine:\n   stats:\n      level: off\n", false, "off", "off"},
		{"refused", "   imr-debug-address: \"192.0.2.1:5353\"\nauthengine:\n   stats:\n      level: basic\n", true, "off", "off"},
	} {
		conf.Internal.CfgFile = writeCfg(t, base+tc.text)
		if _, err := conf.ReloadConfig(); (err != nil) != tc.refused {
			t.Fatalf("%s: err = %v", tc.name, err)
		}
		if st := s.State(); st.Level != tc.level || st.ConfigLevel != tc.config {
			t.Errorf("%s: %+v, want level %s and config %s", tc.name, st, tc.level, tc.config)
		}
	}
}

// Queries are answered while the level changes and the counters are reset.
// Run with -race. At one level and without resets, no query is missed.
func TestAuthStatsUnderLoad(t *testing.T) {
	s := statsAt("basic")
	zones := []*ZoneData{{ZoneName: "a.example."}, {ZoneName: "b.example."}, nil}
	h := countAuthQueries(s, ctDo53UDP, func(w dns.ResponseWriter, r *dns.Msg) {
		if zd := zones[rand.IntN(len(zones))]; zd != nil {
			s.noteZone(w, zd)
		}
		answering(dns.RcodeSuccess)(w, r)
	})
	const goroutines, each = 8, 2000
	load := func() {
		var wg sync.WaitGroup
		for range goroutines {
			wg.Go(func() {
				for range each {
					h(&fakeRW{remote: udpFrom("192.0.2.1")}, queryMsg())
				}
			})
		}
		wg.Wait()
	}
	for _, level := range []string{"basic", "zones"} {
		if err := s.Set(&level, nil); err != nil {
			t.Fatal(err)
		}
		load()
		if rep := s.Counters(true); rep.Queries != goroutines*each || rep.Rcodes["NOERROR"] != goroutines*each {
			t.Errorf("%s: %d queries and %d NOERROR, want %d", level, rep.Queries, rep.Rcodes["NOERROR"], goroutines*each)
		}
	}

	done := make(chan struct{})
	var changes sync.WaitGroup
	changes.Go(func() {
		for i := 0; ; i++ {
			select {
			case <-done:
				return
			default:
			}
			level, clients := authStatsLevels[i%3], i%3 == 0
			_ = s.Set(&level, &clients)
			s.counters(i%5 == 0, true, nil)
			s.State()
		}
	})
	load()
	close(done)
	changes.Wait()
}

func TestAuthStatsLevelAPI(t *testing.T) {
	conf := &Config{}
	call := func(sp StatsPost) StatsResponse {
		t.Helper()
		body, _ := json.Marshal(sp)
		rec := httptest.NewRecorder()
		APIstats(conf)(rec, httptest.NewRequest(http.MethodPost, "/stats", bytes.NewReader(body)))
		var resp StatsResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("decode: %v (%s)", err, rec.Body.String())
		}
		return resp
	}
	if resp := call(StatsPost{Command: "queries"}); !resp.Error {
		t.Error("counters not started, yet no error")
	}
	s := statsAt("off")
	conf.Internal.authStats.Store(s)
	for _, cmd := range []string{"queries", "client-transports", "level"} {
		resp := call(StatsPost{Command: cmd})
		if resp.Error || resp.State == nil || resp.State.Level != "off" || resp.Queries != nil || resp.ClientTransports != nil {
			t.Errorf("%s when off: %+v, want only the state", cmd, resp)
		}
	}
	basic, bad, on := "basic", "all", true
	resp := call(StatsPost{Command: "set-level", Level: &basic, ClientStats: &on})
	if resp.Error || *resp.State != (AuthStatsState{Level: "basic", ConfigLevel: "off", ClientStats: true}) {
		t.Errorf("set-level: %+v (state %+v)", resp, resp.State)
	}
	if resp := call(StatsPost{Command: "set-level", Level: &bad}); !resp.Error {
		t.Error("set-level to a level that does not exist: no error")
	}
	countAuthQueries(s, ctDoT, answering(dns.RcodeSuccess))(&fakeRW{remote: tcpFrom("192.0.2.1")}, queryMsg())
	if resp := call(StatsPost{Command: "queries", Reset: true}); resp.Queries == nil || resp.Queries.Queries != 1 || !resp.Queries.Reset {
		t.Errorf("queries: %+v", resp.Queries)
	}
	if resp := call(StatsPost{Command: "queries"}); resp.Queries.Queries != 0 {
		t.Errorf("after the reset: %+v", resp.Queries)
	}
	if resp := call(StatsPost{Command: "queries", Zones: []string{""}}); !resp.Error {
		t.Error("queries for a zone with no name: no error")
	}
	zones := "zones"
	call(StatsPost{Command: "set-level", Level: &zones})
	countAuthQueries(s, ctDoT, func(w dns.ResponseWriter, r *dns.Msg) {
		s.noteZone(w, &ZoneData{ZoneName: "a.example."})
	})(&fakeRW{remote: tcpFrom("192.0.2.1")}, queryMsg())
	for _, tc := range []struct {
		sp   StatsPost
		rows int
	}{{StatsPost{}, 0}, {StatsPost{ByZone: true}, 1}, {StatsPost{Zones: []string{"a.example."}}, 1}, {StatsPost{Zones: []string{"b.example."}}, 0}} {
		tc.sp.Command = "queries"
		if resp := call(tc.sp); resp.Queries == nil || resp.Queries.Queries != 1 || len(resp.Queries.Zones) != tc.rows {
			t.Errorf("%+v: %+v, want 1 query and %d zones", tc.sp, resp.Queries, tc.rows)
		}
	}
	if resp := call(StatsPost{Command: "client-transports"}); resp.ClientTransports == nil || resp.ClientTransports.Clients != 1 {
		t.Errorf("client-transports: %+v", resp.ClientTransports)
	}
	for cmd, want := range map[string]ApiRole{"level": RoleReadOnly, "queries": RoleReadOnly, "set-level": RoleReadWrite} {
		if got := RequiredApiRole("/api/v1/stats", cmd); got != want {
			t.Errorf("%s needs %v, want %v", cmd, got, want)
		}
	}
}

// A query counts for the zone the handler finds its name in, through the
// writers of the Do53 chain too, and a DS query at a zone's apex for the
// parent if that is here. The zones and "no zone" add up to the total.
func TestAuthStatsZones(t *testing.T) {
	authApp(t)
	parent := adoptParent(t, Conf.Internal.KeyDB) // parent.example.
	receiver, _ := keyStateReceiver(t, Conf.Internal.KeyDB, parent.ZoneName)
	const childName = "alpha.parent.example."
	child := testZone(t, childName, keyStateChildZone)
	failing := &ZoneData{ZoneName: "failing.example."} // holds nothing: SERVFAIL
	idle := &ZoneData{ZoneName: "idle.example."}
	registerZones(t, child, failing, idle)

	s := statsAt("zones")
	Conf.Internal.authStats.Store(s)
	t.Cleanup(func() { Conf.Internal.authStats.Store(nil) })
	h := do53Handler(false, createAuthDnsHandler(context.Background(), &Config{Internal: InternalConf{InternalDnsConf: InternalDnsConf{
		QueryHandlers: map[uint16][]QueryHandlerFunc{0: {DefaultQueryHandler}}}}}),
		func(h func(dns.ResponseWriter, *dns.Msg)) func(dns.ResponseWriter, *dns.Msg) {
			return countAuthQueries(s, ctDo53UDP, h)
		})
	askFor := func(name string, qtype uint16, keyState bool) *dns.Msg {
		t.Helper()
		q := new(dns.Msg).SetQuestion(name, qtype)
		if keyState {
			edns0.AttachKeyStateToResponse(q, &edns0.KeyStateOption{KeyID: 4242, KeyState: edns0.KeyStateInquiryKey})
		}
		w := &fakeRW{remote: udpFrom("192.0.2.1")}
		h(w, q)
		if w.written == nil {
			t.Fatalf("%s %s: no reply", name, dns.TypeToString[qtype])
		}
		return w.written
	}
	askFor(childName, dns.TypeSOA, false)
	askFor("NS.Alpha.Parent.Example.", dns.TypeA, false)
	askFor("nx.alpha.parent.example.", dns.TypeA, false)
	askFor(childName, dns.TypeDS, false)         // the parent's
	askFor("parent.example.", dns.TypeDS, false) // no parent here: its own
	askFor("www.failing.example.", dns.TypeA, false)
	askFor("www.elsewhere.test.", dns.TypeA, false)
	// The reply to this one goes through a writer of its own, without Unwrap.
	wantKeyStateAnswer(t, askFor(childName, dns.TypeKEY, true), 4242, receiver)

	rep := s.counters(false, true, nil)
	got := map[string]uint64{"no zone": rep.NoZone.Queries}
	var names []string
	for _, z := range rep.Zones {
		got[z.Zone] = z.Queries
		names = append(names, z.Zone)
	}
	want := map[string]uint64{childName: 4, "parent.example.": 2, "failing.example.": 1, "no zone": 1}
	if !maps.Equal(got, want) || !slices.IsSorted(names) {
		t.Errorf("queries by zone %v (in the order %v), want %v, sorted", got, names, want)
	}
	if rep.Queries != 8 || rep.Transports["do53/udp"] != 8 || rep.Rcodes["NXDOMAIN"] != 1 || rep.Rcodes["SERVFAIL"] != 1 || rep.Rcodes["REFUSED"] != 1 {
		t.Errorf("the server's counters do not add up its zones': %+v", rep.AuthCounters)
	}
	if rep.NoZone.Rcodes["REFUSED"] != 1 {
		t.Errorf("no zone: %+v, want the REFUSED one", rep.NoZone)
	}
	if rep := s.Counters(false); rep.Zones != nil || rep.NoZone == nil || rep.Queries != 8 {
		t.Errorf("without asking for zones: %+v", rep)
	}

	// Zones by name: one with queries, one without, one that is not here.
	rep = s.counters(false, true, []string{"ALPHA.parent.example.", "idle.example.", "elsewhere.test."})
	if len(rep.Zones) != 2 || rep.Zones[0].Zone != childName || rep.Zones[0].Queries != 4 || rep.Zones[1].Zone != "idle.example." || rep.Zones[1].Queries != 0 {
		t.Errorf("zones by name: %+v", rep.Zones)
	}

	// A removed zone stays in the sum until the reset, which clears it all.
	Zones.Remove("failing.example.")
	if rep := s.counters(true, true, nil); rep.Queries != 8 || len(rep.Zones) != 3 {
		t.Errorf("after a zone was removed: %d queries in %d zones, want 8 in 3", rep.Queries, len(rep.Zones))
	}
	if rep := s.counters(false, true, nil); rep.Queries != 0 || len(rep.Zones) != 0 || rep.NoZone == nil {
		t.Errorf("after the reset: %+v", rep)
	}

	// At basic nothing is counted per zone, and changing to it starts anew.
	basic := "basic"
	if err := s.Set(&basic, nil); err != nil {
		t.Fatal(err)
	}
	askFor(childName, dns.TypeSOA, false)
	if rep := s.counters(false, true, nil); rep.Queries != 1 || rep.NoZone != nil || rep.Zones != nil {
		t.Errorf("at basic: %+v", rep)
	}
}

// A reply says what is collected and has the report of it, also when that
// changes while the reply is made.
func TestAuthStatsReplyAgreesWithItself(t *testing.T) {
	conf := &Config{}
	s := statsAt("off")
	conf.Internal.authStats.Store(s)
	done := make(chan struct{})
	var changes sync.WaitGroup
	changes.Go(func() {
		for i := 0; ; i++ {
			select {
			case <-done:
				return
			default:
			}
			level, clients := authStatsLevels[i%3], i%2 == 0
			_ = s.Set(&level, &clients)
		}
	})
	defer changes.Wait()
	defer close(done)
	h := APIstats(conf)
	for i := range 2000 {
		cmd := []string{"queries", "client-transports"}[i%2]
		rec := httptest.NewRecorder()
		h(rec, httptest.NewRequest(http.MethodPost, "/stats", strings.NewReader(`{"command":"`+cmd+`"}`)))
		var resp StatsResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil || resp.State == nil {
			t.Fatalf("%s: %v (%s)", cmd, err, rec.Body.String())
		}
		if cmd == "queries" && (resp.Queries != nil) != (resp.State.Level != AuthStatsOff) ||
			cmd == "client-transports" && (resp.ClientTransports != nil) != resp.State.ClientStats {
			t.Fatalf("%s: a report, or none, that does not fit the state: %s", cmd, rec.Body.String())
		}
	}
}

// What counting costs a query. "off" must stay within a few ns of "none".
func BenchmarkAuthStats(b *testing.B) {
	reply := new(dns.Msg)
	zd := &ZoneData{ZoneName: "zone.example."}
	handler := func(w dns.ResponseWriter, _ *dns.Msg) { _ = w.WriteMsg(reply) }
	var stats atomic.Pointer[AuthStats]
	inZone := func(w dns.ResponseWriter, _ *dns.Msg) {
		stats.Load().noteZone(w, zd)
		_ = w.WriteMsg(reply)
	}
	q := queryMsg()
	q.SetEdns0(1232, false)
	_ = edns0.AddPrivacyLevelToMessage(q, edns0.PrivacyNone)
	clients := newAuthStats(AuthEngineConf{Stats: AuthStatsConf{Level: "off"}, ClientStats: ImrClientStatsConf{Enabled: true}})
	for _, bc := range []struct {
		name string
		s    *AuthStats
		h    func(dns.ResponseWriter, *dns.Msg)
	}{{"none", nil, handler}, {"off", statsAt("off"), inZone}, {"basic", statsAt("basic"), inZone},
		{"zones", statsAt("zones"), inZone}, {"client-stats", clients, inZone}} {
		h := countAuthQueries(bc.s, ctDo53UDP, bc.h)
		b.Run(bc.name, func(b *testing.B) {
			stats.Store(bc.s)
			b.ReportAllocs()
			b.RunParallel(func(pb *testing.PB) {
				// Two writers with Unwrap around the listener's, as on Do53.
				var w dns.ResponseWriter = discardWriter{&fakeRW{remote: udpFrom("192.0.2.1")}}
				w = &truncatingResponseWriter{ResponseWriter: &truncatingResponseWriter{ResponseWriter: w}}
				for pb.Next() {
					h(w, q)
				}
			})
		})
	}
}

type discardWriter struct{ dns.ResponseWriter }

func (discardWriter) WriteMsg(*dns.Msg) error { return nil }
