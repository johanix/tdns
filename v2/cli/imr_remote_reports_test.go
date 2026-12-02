/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */
package cli

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	tdns "github.com/johanix/tdns/v2"
	"github.com/johanix/tdns/v2/cache"
	core "github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
	"github.com/spf13/cobra"
)

var updateRemoteGolden = updateShellGolden

// remoteImr serves the daemon's real /imr handler over TLS, backed by a
// resolver with a forward zone, a stub zone and fillReportCache's state, and
// points the imr and auth API clients at it. The process is tdns-cli: no cache
// of its own.
func remoteImr(t *testing.T) *tdns.Imr {
	t.Helper()
	policy, limits := cache.GetBackoffPolicy(), cache.GetTTLLimits()
	ic := tdns.ImrEngineConf{
		Forward: []tdns.ImrForwardConf{{Zone: "fwd.example.", Upstreams: []tdns.ImrUpstreamConf{
			{Addr: "192.0.2.1", Port: 853, Transport: "dot", TLSServerName: "dns.example.net"},
		}}},
		Stubs: []tdns.ImrStubConf{{Zone: "stub.example.", Servers: []cache.AuthServer{
			{Name: "ns.stub.example.", Addrs: []string{"192.0.2.98"}},
		}}},
	}
	off := false
	ic.Testing.Priming = &off
	imr, err := tdns.NewImr(context.Background(), ic, tdns.ImrOptions{})
	if err != nil {
		t.Fatalf("NewImr: %v", err)
	}
	fillReportCache(t, imr.Cache)
	imr.Cache.Set("www.example.", dns.TypeA, &cache.CachedRRset{
		Name: "www.example.", RRtype: dns.TypeA, Ttl: 60, Expiration: time.Now().Add(time.Hour),
		Context: cache.ContextAnswer, State: cache.ValidationStateSecure,
		RRset: &core.RRset{Name: "www.example.", Class: dns.ClassINET, RRtype: dns.TypeA, RRs: []dns.RR{&dns.A{
			Hdr: dns.RR_Header{Name: "www.example.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
			A:   net.ParseIP("192.0.2.80"),
		}}},
	})

	imr.Cache.Set("nx.example.", dns.TypeA, &cache.CachedRRset{
		Name: "nx.example.", RRtype: dns.TypeA, Rcode: dns.RcodeNameError, Ttl: 30, Expiration: time.Now().Add(time.Hour),
		Context: cache.ContextNXDOMAIN, State: cache.ValidationStateInsecure,
	})

	conf := &tdns.Config{}
	tdns.LoadImrTuningDefaults(&conf.Imr.Tuning)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/imr" {
			http.NotFound(w, r)
			return
		}
		conf.APIimr()(w, r)
	}))
	saved := struct {
		clients map[string]*tdns.ApiClient
		app     tdns.AppType
		imr     *tdns.Imr
		cache   *cache.RRsetCacheT
	}{tdns.Globals.ApiClients, tdns.Globals.App.Type, tdns.Globals.ImrEngine, Conf.Internal.RRsetCache}
	t.Cleanup(func() {
		srv.Close()
		tdns.Globals.ApiClients, tdns.Globals.App.Type, tdns.Globals.ImrEngine, Conf.Internal.RRsetCache = saved.clients, saved.app, saved.imr, saved.cache
		cache.SetBackoffPolicy(policy)
		cache.SetTTLLimits(limits)
	})
	tdns.Globals.ApiClients = map[string]*tdns.ApiClient{}
	for _, key := range []string{getClientKeyFromParent("imr"), getClientKeyFromParent("auth")} {
		tdns.Globals.ApiClients[key] = tdns.NewClientWithOptions(key, srv.URL+"/api/v1", tdns.ClientOptions{Pins: []string{tdns.SPKISHA256(srv.Certificate())}})
	}
	tdns.Globals.App.Type = tdns.AppTypeCli
	tdns.Globals.ImrEngine = imr
	Conf.Internal.RRsetCache = nil
	return imr
}

var remoteVolatileRE = regexp.MustCompile(`retry in [0-9.]+[smhd]|\| [0-9hms]+ \||Expires in: [0-9hms]+`)

// What tdns-cli prints for the /imr reports, pinned so that building the
// daemon's answers from the shared report functions changes nothing.
func TestImrRemoteReportsGolden(t *testing.T) {
	remoteImr(t)
	imrTree, authImr := NewImrTree("imr", "imr"), NewImrSubtree("auth")
	run := func(tree *cobra.Command, path string, args ...string) func() {
		return func() {
			c := mustFindCmd(t, tree, path)
			c.SetContext(context.Background())
			c.Run(c, args)
		}
	}
	cases := []struct {
		name string
		run  func()
	}{
		{"imr stats transport-stats", run(imrTree, "stats transport-stats")},
		{"imr stats transport-stats suffix org", run(imrTree, "stats transport-stats suffix", "org")},
		{"imr stats transport-stats nonesuch", run(imrTree, "stats transport-stats", "nonesuch.")},
		{"imr forward list", run(imrTree, "forward list")},
		{"imr forward status", run(imrTree, "forward status")},
		{"imr stub list", run(imrTree, "stub list")},
		{"imr stub status", run(imrTree, "stub status")},
		{"auth imr dump-tuning", run(authImr, "dump-tuning")},
		{"auth imr dump-zone-backoffs a.example", run(authImr, "dump-zone-backoffs", "a.example")},
		{"auth imr dump-zone-backoffs nonesuch", run(authImr, "dump-zone-backoffs", "nonesuch.")},
		{"auth imr query", run(authImr, "query", "www.example.", "A")},
		{"auth imr query miss", run(authImr, "query", "none.example.", "a")},
		{"auth imr query negative", run(authImr, "query", "nx.example.", "A")},
		{"auth imr show www", func() {
			c := mustFindCmd(t, authImr, "show")
			c.SetContext(context.Background())
			_ = c.Flags().Set("id", "www.example.")
			c.Run(c, nil)
		}},
		{"auth imr show nx", func() {
			c := mustFindCmd(t, authImr, "show")
			c.SetContext(context.Background())
			_ = c.Flags().Set("id", "nx.example")
			c.Run(c, nil)
		}},
		{"auth imr show nothing", func() {
			c := mustFindCmd(t, authImr, "show")
			c.SetContext(context.Background())
			_ = c.Flags().Set("id", "none.example.")
			c.Run(c, nil)
		}},
	}
	var got strings.Builder
	for _, tc := range cases {
		out := remoteVolatileRE.ReplaceAllString(captureStdout(t, tc.run), "<volatile>")
		fmt.Fprintf(&got, "### %s\n%s\n", tc.name, out)
	}
	path := filepath.Join("testdata", "imr_remote_reports.golden")
	if *updateRemoteGolden {
		if err := os.WriteFile(path, []byte(got.String()), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%v (run with -update-shell-golden to create it)", err)
	}
	if got.String() != string(want) {
		t.Errorf("tdns-cli output differs from %s:\n--- got\n%s--- want\n%s", path, got.String(), want)
	}
}

// "stats transport-stats" prints the same matrix in tdns-imr's shell, from the
// live cache, as tdns-cli prints from the daemon's answer, after the one line
// of the daemon's message.
func TestImrTransportStatsShellMatchesRemote(t *testing.T) {
	imr := remoteImr(t)
	c := mustFindCmd(t, NewImrTree("imr", "imr"), "stats transport-stats")
	c.SetContext(context.Background())
	remote := captureStdout(t, func() { c.Run(c, nil) })

	tdns.Globals.App.Type = tdns.AppTypeImr
	Conf.Internal.RRsetCache = imr.Cache
	local := captureStdout(t, func() { c.Run(c, nil) })

	msg, rest, _ := strings.Cut(remote, "\n")
	if !strings.HasPrefix(msg, "Transport stats for ") || rest != local {
		t.Errorf("shell and tdns-cli differ:\n--- tdns-cli\n%s--- shell\n%s", remote, local)
	}
}
