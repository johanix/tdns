/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package cli

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	tdns "github.com/johanix/tdns/v2"
	"github.com/spf13/cobra"
)

// `stats client-transports` posts client-transports to /stats on its own
// daemon, with the filter and reset it was given, and returns the report;
// a daemon-side error comes back as an error.
func TestAuthClientTransportsGoesToItsOwnDaemon(t *testing.T) {
	withCleanRoleRegistry(t)
	RegisterRole("auth2", "auth2")

	// The handler runs on the server's goroutine; the test reads after.
	type seen struct {
		mu    sync.Mutex
		posts []tdns.StatsPost
	}
	posts := func(s *seen) []tdns.StatsPost {
		s.mu.Lock()
		defer s.mu.Unlock()
		return append([]tdns.StatsPost(nil), s.posts...)
	}
	serve := func(s *seen, reply tdns.StatsResponse) *httptest.Server {
		return httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/api/v1/stats" {
				http.NotFound(w, r)
				return
			}
			var sp tdns.StatsPost
			_ = json.NewDecoder(r.Body).Decode(&sp)
			s.mu.Lock()
			s.posts = append(s.posts, sp)
			s.mu.Unlock()
			_ = json.NewEncoder(w).Encode(reply)
		}))
	}
	rep := tdns.AuthQueryStatsReport{
		Since:      time.Unix(0, 0),
		MaxClients: 1,
		Clients:    1,
		Rows: []tdns.ImrClientStatsRow{{
			Client: "192.0.2.1",
			Counts: map[string]uint64{"dot": 3},
			Total:  3,
		}},
		Others: map[string]uint64{"do53/udp": 5},
	}
	var canon, inst seen
	sCanon := serve(&canon, tdns.StatsResponse{AppName: "tdns-auth", Error: true, ErrorMsg: "the query counters have not started"})
	sInst := serve(&inst, tdns.StatsResponse{AppName: "tdns-auth", ClientTransports: &rep})
	defer sCanon.Close()
	defer sInst.Close()

	savedClients := tdns.Globals.ApiClients
	tdns.Globals.ApiClients = map[string]*tdns.ApiClient{
		"auth":  tdns.NewClientWithOptions("auth", sCanon.URL+"/api/v1", tdns.ClientOptions{Pins: []string{tdns.SPKISHA256(sCanon.Certificate())}}),
		"auth2": tdns.NewClientWithOptions("auth2", sInst.URL+"/api/v1", tdns.ClientOptions{Pins: []string{tdns.SPKISHA256(sInst.Certificate())}}),
	}
	t.Cleanup(func() { tdns.Globals.ApiClients = savedClients })

	got, err := fetchAuthClientTransports("auth2", []string{"192.0.2.0/24"}, true)
	if err != nil {
		t.Fatalf("auth2: %v", err)
	}
	if !reflect.DeepEqual(got.Rows, rep.Rows) {
		t.Errorf("auth2 report rows %+v, want %+v", got.Rows, rep.Rows)
	}
	want := tdns.StatsPost{Command: "client-transports", Clients: []string{"192.0.2.0/24"}, Reset: true}
	if ip, cp := posts(&inst), posts(&canon); len(ip) != 1 || !reflect.DeepEqual(ip[0], want) || len(cp) != 0 {
		t.Errorf("auth2: instance saw %+v, canonical saw %+v; want exactly %+v on the instance", ip, cp, want)
	}
	out := formatAuthQueryStats(got, "addr", false, false)
	for _, want := range []string{"1 of 1 client rows taken", "192.0.2.1", "(other clients)", "TOTAL"} {
		if !strings.Contains(out, want) {
			t.Errorf("table lacks %q:\n%s", want, out)
		}
	}
	// The TOTAL row adds the client's row and the others': 3 DoT, 5 Do53/UDP.
	var total []string
	for _, l := range strings.Split(out, "\n") {
		if f := strings.Fields(l); len(f) > 0 && f[0] == "TOTAL" && len(f) == 7 {
			total = f
		}
	}
	if strings.Join(total, " ") != "TOTAL 5 0 3 0 0 8" {
		t.Errorf("TOTAL row %q does not add the rows and the others:\n%s", total, out)
	}

	if _, err := fetchAuthClientTransports("auth", nil, false); err == nil || !strings.Contains(err.Error(), "have not started") {
		t.Errorf("auth (counters off): err %v, want the daemon's refusal", err)
	}
	if cp := posts(&canon); len(cp) != 1 {
		t.Errorf("canonical saw %d posts, want 1", len(cp))
	}
}

// Both auth trees have the command: the canonical one and an instance's.
func TestAuthTreesHaveStatsClientTransports(t *testing.T) {
	for name, tree := range map[string]*cobra.Command{
		"canonical": AuthCmd,
		"instance":  NewAuthTree("auth2", "auth2"),
	} {
		found, _, err := tree.Find([]string{"stats", "client-transports"})
		if err != nil || found.Name() != "client-transports" {
			t.Errorf("%s auth tree: stats client-transports not found (%v)", name, err)
		}
	}
}

// Without per-client rows the table says so and shows every query under
// "(all clients)".
func TestFormatAuthQueryStatsWithoutRows(t *testing.T) {
	out := formatAuthQueryStats(tdns.AuthQueryStatsReport{Others: map[string]uint64{"dot": 2}}, "addr", false, false)
	for _, want := range []string{"no per-client rows", "authengine.client-stats", "(all clients)", "TOTAL"} {
		if !strings.Contains(out, want) {
			t.Errorf("table lacks %q:\n%s", want, out)
		}
	}
}
