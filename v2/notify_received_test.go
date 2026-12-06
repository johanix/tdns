/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package tdns

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// withFreshNotifyRecord gives the test a record of its own, and puts the
// server's back afterwards.
func withFreshNotifyRecord(t *testing.T) *notifyRecord {
	t.Helper()
	r := newNotifyRecord(time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC))
	saved := notifyRecordPtr.Swap(r)
	t.Cleanup(func() { notifyRecordPtr.Store(saved) })
	return r
}

func u32(v uint32) *uint32 { return &v }

// The record counts what each zone accepted and keeps the last one; it counts
// refusals per source, keeping the first and last time, and the reason,
// detail and serial of the last one; it shows the sources most recently seen
// first.
func TestNotifyRecordCountsAndOrders(t *testing.T) {
	r := newNotifyRecord(time.Unix(1000, 0))
	t0 := time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)

	r.accepted("example.com.", "192.0.2.1", u32(1), t0)
	r.accepted("Example.COM", "192.0.2.2", nil, t0.Add(time.Second))
	r.refused("example.com.", "198.51.100.7", NotifyRefusedACL, "first refusal", u32(5), t0.Add(2*time.Second))
	r.refused("example.com.", "2001:db8::7", NotifyRefusedTSIG, "tsig refusal", nil, t0.Add(3*time.Second))
	r.refused("example.com.", "198.51.100.7", NotifyRefusedOther, "second refusal", u32(6), t0.Add(4*time.Second))
	// A second refusal at the very same instant: the sequence, not the
	// clock, decides which was seen last.
	r.refused("example.com.", "2001:db8::7", NotifyRefusedTSIG, "tsig again", nil, t0.Add(4*time.Second))

	rep := r.report(nil)
	if !rep.Since.Equal(time.Unix(1000, 0)) {
		t.Errorf("since %v, want when the record started", rep.Since)
	}
	if len(rep.Zones) != 1 {
		t.Fatalf("zones %+v, want one (the name folded)", rep.Zones)
	}
	z := rep.Zones[0]
	if z.Zone != "example.com." || z.AcceptedCount != 2 {
		t.Errorf("zone %q accepted %d, want example.com. and 2", z.Zone, z.AcceptedCount)
	}
	if z.Accepted == nil || z.Accepted.Source != "192.0.2.2" || z.Accepted.Serial != nil || !z.Accepted.Time.Equal(t0.Add(time.Second)) {
		t.Errorf("last accepted %+v, want the second one (192.0.2.2, no serial)", z.Accepted)
	}
	if len(z.Refused) != 2 {
		t.Fatalf("refused %+v, want two sources", z.Refused)
	}
	if z.Refused[0].Source != "2001:db8::7" || z.Refused[1].Source != "198.51.100.7" {
		t.Errorf("order %s, %s; want the source seen last first", z.Refused[0].Source, z.Refused[1].Source)
	}
	v4 := z.Refused[1]
	if v4.Count != 2 || !v4.First.Equal(t0.Add(2*time.Second)) || !v4.Last.Equal(t0.Add(4*time.Second)) {
		t.Errorf("198.51.100.7: %+v, want count 2, first and last kept", v4)
	}
	if v4.Reason != NotifyRefusedOther || v4.Detail != "second refusal" || v4.Serial == nil || *v4.Serial != 6 {
		t.Errorf("198.51.100.7: %+v, want the last refusal's reason, detail and serial", v4)
	}
	if v6 := z.Refused[0]; v6.Count != 2 || v6.Serial != nil || v6.Detail != "tsig again" {
		t.Errorf("2001:db8::7: %+v", v6)
	}

	// The report is a copy: changing it changes nothing in the record.
	*z.Refused[1].Serial = 99
	z.Accepted.Source = "203.0.113.1"
	again := r.report(nil).Zones[0]
	if *again.Refused[1].Serial != 6 || again.Accepted.Source != "192.0.2.2" {
		t.Error("the report shares memory with the record")
	}
}

// At most 16 refused sources per zone: a new one evicts the source seen least
// recently, and a source seen again is no longer the least recent.
func TestNotifyRecordEvictsLeastRecentlySeen(t *testing.T) {
	r := newNotifyRecord(time.Now())
	t0 := time.Now()
	src := func(i int) string { return fmt.Sprintf("192.0.2.%d", i) }
	for i := 1; i <= maxNotifyRefusedSources; i++ {
		r.refused("example.com.", src(i), NotifyRefusedACL, "", nil, t0)
	}
	// Seen again: 192.0.2.1 is now the most recent, 192.0.2.2 the least.
	r.refused("example.com.", src(1), NotifyRefusedACL, "", nil, t0)
	r.refused("example.com.", src(17), NotifyRefusedACL, "", nil, t0)

	z := r.report(nil).Zones[0]
	if len(z.Refused) != maxNotifyRefusedSources {
		t.Fatalf("%d sources kept, want %d", len(z.Refused), maxNotifyRefusedSources)
	}
	kept := map[string]uint64{}
	for _, e := range z.Refused {
		kept[e.Source] = e.Count
	}
	if _, ok := kept[src(2)]; ok {
		t.Error("192.0.2.2, the source seen least recently, was not evicted")
	}
	if kept[src(1)] != 2 || kept[src(17)] != 1 {
		t.Errorf("kept %v: want 192.0.2.1 (count 2) and the new 192.0.2.17", kept)
	}
	if z.Refused[0].Source != src(17) || z.Refused[1].Source != src(1) {
		t.Errorf("order starts %s, %s; want the newest first", z.Refused[0].Source, z.Refused[1].Source)
	}
	// The other zone's sources are its own.
	r.refused("example.net.", src(2), NotifyRefusedACL, "", nil, t0)
	if rep := r.report([]string{"example.net."}); len(rep.Zones) != 1 || len(rep.Zones[0].Refused) != 1 {
		t.Errorf("example.net.: %+v", rep.Zones)
	}
}

// Many writers and readers at once; run with -race.
func TestNotifyRecordConcurrent(t *testing.T) {
	r := newNotifyRecord(time.Now())
	zones := []string{"example.com.", "example.net.", "a.example.com."}
	var wg sync.WaitGroup
	const workers, each = 8, 500
	for w := range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range each {
				z := zones[(w+i)%len(zones)]
				if i%2 == 0 {
					r.accepted(z, "192.0.2.1", u32(uint32(i)), time.Now())
				} else {
					r.refused(z, fmt.Sprintf("198.51.100.%d", i%40), NotifyRefusedACL, "x", u32(uint32(i)), time.Now())
				}
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for range 200 {
			rep := r.report(nil)
			for _, z := range rep.Zones {
				if len(z.Refused) > maxNotifyRefusedSources {
					t.Errorf("%s: %d refused sources", z.Zone, len(z.Refused))
				}
			}
		}
	}()
	wg.Wait()
	var accepted uint64
	for _, z := range r.report(nil).Zones {
		accepted += z.AcceptedCount
	}
	if accepted != workers*each/2 {
		t.Errorf("accepted %d, want %d", accepted, workers*each/2)
	}
}

// The zones filter: names are matched as DNS names (case, trailing dot), and
// the zones come back sorted.
func TestNotifyRecordReportFilter(t *testing.T) {
	r := newNotifyRecord(time.Now())
	for _, z := range []string{"example.net.", "b.example.com.", "example.com."} {
		r.accepted(z, "192.0.2.1", nil, time.Now())
	}
	var names []string
	for _, z := range r.report(nil).Zones {
		names = append(names, z.Zone)
	}
	if !sort.StringsAreSorted(names) || len(names) != 3 {
		t.Errorf("zones %v, want all three sorted", names)
	}
	got := r.report([]string{"EXAMPLE.net", "b.example.com.", "unknown.example.com."})
	if len(got.Zones) != 2 || got.Zones[0].Zone != "b.example.com." || got.Zones[1].Zone != "example.net." {
		t.Errorf("filtered %+v, want b.example.com. and example.net.", got.Zones)
	}
	if empty := r.report([]string{"unknown.example.com."}); empty.Zones == nil || len(empty.Zones) != 0 {
		t.Errorf("no match: %+v, want an empty (not null) list", empty.Zones)
	}
	r.forget("EXAMPLE.com.")
	if len(r.report(nil).Zones) != 2 {
		t.Error("forget did not drop the zone")
	}
}

// The JSON a client reads, field by field.
func TestNotifyReceivedJSONShape(t *testing.T) {
	t0 := time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)
	resp := StatsResponse{
		AppName: "tdns-auth",
		Time:    t0,
		NotifyReceived: &NotifyReceivedReport{
			Since: t0,
			Zones: []NotifyZoneRecord{
				{
					Zone:          "example.com.",
					Accepted:      &NotifyAccepted{Time: t0, Source: "192.0.2.1", Serial: u32(7)},
					AcceptedCount: 3,
					Refused: []NotifyRefused{{
						Source: "198.51.100.7", Count: 2, First: t0, Last: t0,
						Reason: "acl", Detail: "source 198.51.100.7 not permitted by allow-notify", Serial: u32(7),
					}},
				},
				{Zone: "example.net.", AcceptedCount: 0, Refused: []NotifyRefused{{Source: "2001:db8::1", Count: 1, First: t0, Last: t0, Reason: "tsig"}}},
			},
		},
	}
	b, err := json.Marshal(resp)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"AppName":"tdns-auth","Time":"2026-12-06T10:00:00Z","Error":false,"ErrorMsg":"",` +
		`"notify_received":{"since":"2026-12-06T10:00:00Z","zones":[` +
		`{"zone":"example.com.","accepted":{"time":"2026-12-06T10:00:00Z","source":"192.0.2.1","serial":7},"accepted_count":3,` +
		`"refused":[{"source":"198.51.100.7","count":2,"first":"2026-12-06T10:00:00Z","last":"2026-12-06T10:00:00Z","reason":"acl",` +
		`"detail":"source 198.51.100.7 not permitted by allow-notify","serial":7}]},` +
		`{"zone":"example.net.","accepted_count":0,"refused":[{"source":"2001:db8::1","count":1,"first":"2026-12-06T10:00:00Z","last":"2026-12-06T10:00:00Z","reason":"tsig"}]}]}}`
	if string(b) != want {
		t.Errorf("JSON\n got %s\nwant %s", b, want)
	}

	// The request side: the command and the filter.
	b, _ = json.Marshal(StatsPost{Command: "notify-received", Zones: []string{"example.com."}})
	if string(b) != `{"Command":"notify-received","zones":["example.com."]}` {
		t.Errorf("request JSON %s", b)
	}
	var sp StatsPost
	if err := json.Unmarshal([]byte(`{"Command":"notify-received"}`), &sp); err != nil || sp.Command != "notify-received" || sp.Zones != nil {
		t.Errorf("a request without zones: %+v %v", sp, err)
	}
}

// notifyRig is a zone in Zones and a way to send it NOTIFY(SOA)s through the
// responder.
type notifyRig struct {
	zd     *ZoneData
	zonech chan ZoneRefresher
}

func newNotifyRig(t *testing.T, zone string) *notifyRig {
	t.Helper()
	zd := &ZoneData{
		ZoneName:  zone,
		ZoneType:  Secondary,
		ZoneStore: MapZone,
		Upstreams: []PeerConf{{Addr: "192.0.2.1:53", Key: NOKEY}},
		Options:   map[ZoneOption]bool{},
	}
	Zones.Set(zone, zd)
	t.Cleanup(func() { Zones.Remove(zone) })
	return &notifyRig{zd: zd, zonech: make(chan ZoneRefresher, 8)}
}

func notifySOA(zone string, serial *uint32, tsigKey string) *dns.Msg {
	m := new(dns.Msg)
	m.SetNotify(zone)
	if serial != nil {
		m.Answer = []dns.RR{&dns.SOA{
			Hdr:    dns.RR_Header{Name: zone, Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: 3600},
			Ns:     "ns.example.com.", Mbox: "hostmaster.example.com.", Serial: *serial,
			Refresh: 3600, Retry: 600, Expire: 86400, Minttl: 300,
		}}
	}
	if tsigKey != "" {
		m.SetTsig(dns.CanonicalName(tsigKey), dns.HmacSHA256, 300, time.Now().Unix())
	}
	return m
}

func (rig *notifyRig) send(ctx context.Context, t *testing.T, from string, m *dns.Msg, tsigStatus error) *dns.Msg {
	t.Helper()
	w := &fakeRW{remote: udpAddr(from), tsigStatus: tsigStatus}
	dnr := DnsNotifyRequest{ResponseWriter: w, Msg: m, Qname: m.Question[0].Name}
	if err := NotifyResponder(ctx, &dnr, rig.zonech, nil); err != nil {
		t.Fatalf("NotifyResponder: %v", err)
	}
	if w.written == nil {
		t.Fatal("no reply written")
	}
	return w.written
}

// Every way the responder refuses a NOTIFY(SOA) for a zone it has is
// recorded, with its reason code and the text that was logged; an accepted
// one is recorded as accepted; one for an unknown zone is not recorded.
func TestNotifyResponderRecordsEveryRefusalPath(t *testing.T) {
	rec := withFreshNotifyRecord(t)
	const zone = "example.com."
	rig := newNotifyRig(t, zone)
	ctx := context.Background()

	refusedFrom := func(src string) *NotifyRefused {
		t.Helper()
		for _, z := range rec.report([]string{zone}).Zones {
			for i := range z.Refused {
				if z.Refused[i].Source == src {
					return &z.Refused[i]
				}
			}
		}
		return nil
	}

	// Accepted: from the primary, with the serial it carried.
	if r := rig.send(ctx, t, "192.0.2.1", notifySOA(zone, u32(2026120601), ""), nil); r.Rcode != dns.RcodeSuccess {
		t.Fatalf("NOTIFY from the primary: rcode %s", dns.RcodeToString[r.Rcode])
	}
	z := rec.report(nil).Zones[0]
	if z.AcceptedCount != 1 || z.Accepted.Source != "192.0.2.1" || z.Accepted.Serial == nil || *z.Accepted.Serial != 2026120601 {
		t.Errorf("accepted %+v", z)
	}

	// acl: a source that is not a primary (the empty allow-notify default).
	if r := rig.send(ctx, t, "198.51.100.7", notifySOA(zone, u32(2026120602), ""), nil); r.Rcode != dns.RcodeRefused {
		t.Errorf("NOTIFY from a non-primary: rcode %s, want REFUSED", dns.RcodeToString[r.Rcode])
	}
	if e := refusedFrom("198.51.100.7"); e == nil || e.Reason != NotifyRefusedACL ||
		e.Detail != "source 198.51.100.7 not permitted by allow-notify" || e.Serial == nil || *e.Serial != 2026120602 {
		t.Errorf("acl refusal recorded as %+v", e)
	}

	// acl, IPv6: the source is kept without the port.
	rig.send(ctx, t, "2001:db8::7", notifySOA(zone, nil, ""), nil)
	if e := refusedFrom("2001:db8::7"); e == nil || e.Reason != NotifyRefusedACL || e.Serial != nil {
		t.Errorf("IPv6 acl refusal recorded as %+v", e)
	}

	// tsig: the allow-notify requires a key and the NOTIFY is unsigned.
	rig.zd.mu.Lock()
	rig.zd.AllowNotify = []AclEntry{{Prefix: "203.0.113.0/24", Key: "notify-key."}}
	rig.zd.mu.Unlock()
	if r := rig.send(ctx, t, "203.0.113.5", notifySOA(zone, nil, ""), nil); r.Rcode != dns.RcodeNotAuth {
		t.Errorf("unsigned NOTIFY where a key is required: rcode %s, want NOTAUTH", dns.RcodeToString[r.Rcode])
	}
	if e := refusedFrom("203.0.113.5"); e == nil || e.Reason != NotifyRefusedTSIG || !strings.Contains(e.Detail, "TSIG required") {
		t.Errorf("unsigned refusal recorded as %+v", e)
	}
	// tsig: signed, but the MAC did not verify.
	rig.send(ctx, t, "203.0.113.6", notifySOA(zone, nil, "notify-key."), errors.New("bad signature"))
	if e := refusedFrom("203.0.113.6"); e == nil || e.Reason != NotifyRefusedTSIG || !strings.Contains(e.Detail, "verification failed") {
		t.Errorf("bad-MAC refusal recorded as %+v", e)
	}
	// tsig: signed with a key the ACL does not name.
	rig.send(ctx, t, "203.0.113.7", notifySOA(zone, nil, "other-key."), nil)
	if e := refusedFrom("203.0.113.7"); e == nil || e.Reason != NotifyRefusedTSIG {
		t.Errorf("wrong-key refusal recorded as %+v", e)
	}
	// Signed with the right key: accepted.
	if r := rig.send(ctx, t, "203.0.113.8", notifySOA(zone, nil, "notify-key."), nil); r.Rcode != dns.RcodeSuccess {
		t.Errorf("signed NOTIFY with the right key: rcode %s", dns.RcodeToString[r.Rcode])
	}
	if z := rec.report(nil).Zones[0]; z.AcceptedCount != 2 || z.Accepted.Source != "203.0.113.8" {
		t.Errorf("accepted %+v, want the signed one counted", z.Accepted)
	}

	// acl: BLOCKED.
	rig.zd.mu.Lock()
	rig.zd.AllowNotify = []AclEntry{{Prefix: "0.0.0.0/0", Key: BLOCKED}}
	rig.zd.mu.Unlock()
	rig.send(ctx, t, "192.0.2.1", notifySOA(zone, nil, ""), nil)
	if e := refusedFrom("192.0.2.1"); e == nil || e.Reason != NotifyRefusedACL {
		t.Errorf("BLOCKED refusal recorded as %+v", e)
	}
	rig.zd.mu.Lock()
	rig.zd.AllowNotify = nil
	rig.zd.mu.Unlock()

	// other: the zone is in error state (from the primary, so it passes the ACL).
	rig.zd.SetError(ConfigError, "broken for the test")
	if r := rig.send(ctx, t, "192.0.2.1", notifySOA(zone, nil, ""), nil); r.Rcode != dns.RcodeServerFailure {
		t.Errorf("NOTIFY to a zone in error state: rcode %s, want SERVFAIL", dns.RcodeToString[r.Rcode])
	}
	if e := refusedFrom("192.0.2.1"); e == nil || e.Reason != NotifyRefusedOther || !strings.Contains(e.Detail, "error state") || e.Count != 2 {
		t.Errorf("error-state refusal recorded as %+v (the source's second refusal)", e)
	}
	rig.zd.SetError(NoError, "")

	// other: the server is shutting down.
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	rig.zonech = make(chan ZoneRefresher) // nobody reads: only ctx.Done is ready
	rig.send(cancelled, t, "192.0.2.1", notifySOA(zone, nil, ""), nil)
	if e := refusedFrom("192.0.2.1"); e == nil || e.Reason != NotifyRefusedOther || !strings.Contains(e.Detail, "shutting down") {
		t.Errorf("shutdown refusal recorded as %+v", e)
	}

	// An unknown zone is not recorded, and neither is a name inside a zone.
	rig.send(ctx, t, "198.51.100.9", notifySOA("unknown.example.net.", nil, ""), nil)
	rig.send(ctx, t, "198.51.100.9", notifySOA("www.example.com.", nil, ""), nil)
	rep := rec.report(nil)
	if len(rep.Zones) != 1 || rep.Zones[0].Zone != zone {
		t.Errorf("zones %+v, want only %s", rep.Zones, zone)
	}
	if refusedFrom("198.51.100.9") != nil {
		t.Error("a NOTIFY for an unknown zone or an interior name was recorded")
	}
}

// /stats notify-received: the record, filtered by zone; a bad zone name is an
// error, and an unknown command still is.
func TestNotifyReceivedStatsAPI(t *testing.T) {
	rec := withFreshNotifyRecord(t)
	rec.accepted("example.com.", "192.0.2.1", u32(1), time.Now())
	rec.refused("example.net.", "198.51.100.7", NotifyRefusedACL, "nope", nil, time.Now())

	call := func(body string) StatsResponse {
		t.Helper()
		w := httptest.NewRecorder()
		APIstats(&Config{})(w, httptest.NewRequest(http.MethodPost, "/stats", strings.NewReader(body)))
		var resp StatsResponse
		if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
			t.Fatalf("decode: %v (%s)", err, w.Body.String())
		}
		return resp
	}

	resp := call(`{"Command":"notify-received"}`)
	if resp.Error || resp.NotifyReceived == nil || len(resp.NotifyReceived.Zones) != 2 {
		t.Fatalf("all zones: %+v", resp)
	}
	if resp.ClientTransports != nil {
		t.Error("notify-received answered with a client-transports report too")
	}
	resp = call(`{"Command":"notify-received","zones":["EXAMPLE.NET."]}`)
	if resp.Error || len(resp.NotifyReceived.Zones) != 1 || resp.NotifyReceived.Zones[0].Zone != "example.net." {
		t.Errorf("filtered: %+v", resp.NotifyReceived)
	}
	if resp := call(`{"Command":"notify-received","zones":[""]}`); !resp.Error || !strings.Contains(resp.ErrorMsg, "invalid zone name") {
		t.Errorf("empty zone name: %+v", resp)
	}
	if resp := call(`{"Command":"notify-recieved"}`); !resp.Error || !strings.Contains(resp.ErrorMsg, "unknown stats command") {
		t.Errorf("unknown command: %+v, want an error", resp)
	}
}

// notify-received needs only read-only, like client-transports, so a
// read-only client and a read-write one both get it, and the admin socket too.
func TestNotifyReceivedRoles(t *testing.T) {
	if got := RequiredApiRole("/api/v1/stats", "notify-received"); got != RoleReadOnly {
		t.Errorf("notify-received needs %v, want read-only", got)
	}
	if got := RequiredApiRole("/api/v1/stats", "NOTIFY-RECEIVED"); got != RoleReadOnly {
		t.Errorf("NOTIFY-RECEIVED needs %v: the command is matched lower-cased", got)
	}

	rec := withFreshNotifyRecord(t)
	rec.accepted("example.com.", "192.0.2.1", nil, time.Now())
	certs, pins := clientCerts(t, "anna", "bob")
	access := "clients:\n" +
		"  - {name: anna, pin: " + pins["anna"] + ", role: read-only}\n" +
		"  - {name: bob, pin: " + pins["bob"] + ", role: read-write}\n"
	e := newAuthEnv(t, access, certs)
	// The real router registers /stats for tdns-auth only; the test router
	// takes it the same way, behind the same middleware.
	e.rtr.HandleFunc("/api/v1/stats", APIstats(e.conf)).Methods("POST")

	body := `{"Command":"notify-received","zones":["example.com."]}`
	for _, who := range []string{"anna", "bob"} {
		st, got := e.call(t, "/api/v1/stats", who, body)
		var resp StatsResponse
		if err := json.Unmarshal([]byte(got), &resp); st != 200 || err != nil || resp.Error || resp.NotifyReceived == nil || len(resp.NotifyReceived.Zones) != 1 {
			t.Errorf("%s: %d %q", who, st, got)
		}
	}
	st, got := e.callSocket(t, "/api/v1/stats", body)
	var resp StatsResponse
	if st != 200 || json.Unmarshal([]byte(got), &resp) != nil || resp.NotifyReceived == nil {
		t.Errorf("admin socket: %d %q", st, got)
	}
}

// The report survives a round trip through JSON unchanged, as a client
// decodes it.
func TestNotifyReceivedRoundTrip(t *testing.T) {
	rec := newNotifyRecord(time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC))
	t0 := time.Date(2026, 12, 6, 10, 1, 0, 0, time.UTC)
	rec.accepted("example.com.", "192.0.2.1", u32(3), t0)
	rec.refused("example.com.", "2001:db8::1", NotifyRefusedTSIG, "TSIG required but request is unsigned", u32(4), t0)
	rep := rec.report(nil)
	var buf bytes.Buffer
	if err := json.NewEncoder(&buf).Encode(rep); err != nil {
		t.Fatal(err)
	}
	var back NotifyReceivedReport
	if err := json.NewDecoder(&buf).Decode(&back); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(rep, back) {
		t.Errorf("round trip\n got %+v\nwant %+v", back, rep)
	}
}
