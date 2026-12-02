/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */
package cli

import (
	"fmt"
	"io"
	"log"
	"os"
	"strings"
	"sync"
	"testing"

	tdns "github.com/johanix/tdns/v2"
	cache "github.com/johanix/tdns/v2/cache"
)

// In tdns-imr's shell the auth-server dumps run in-process with the resolver,
// over the shared instances that referrals glue and address lookups update
// meanwhile. They used to read Addrs and Src without the server's lock: under
// -race this test reported data races on both.
func TestAuthServerDumpsReadSharedServerSafely(t *testing.T) {
	savedCache, savedVerbose, savedStdout := Conf.Internal.RRsetCache, tdns.Globals.Verbose, os.Stdout
	t.Cleanup(func() {
		Conf.Internal.RRsetCache, tdns.Globals.Verbose, os.Stdout = savedCache, savedVerbose, savedStdout
	})
	rc := cache.NewRRsetCache(log.New(io.Discard, "", 0), false, false)
	Conf.Internal.RRsetCache = rc
	tdns.Globals.Verbose = false

	const (
		zone   = "dump.test."
		nsname = "ns1.dump.test."
		dumps  = 100
	)
	srv := rc.GetOrCreateAuthServer(nsname)
	srv.SetAddrs([]string{"192.0.2.1"})
	if err := rc.AddServers(zone, map[string]*cache.AuthServer{cache.ServerKey(nsname): srv}); err != nil {
		t.Fatalf("AddServers: %v", err)
	}

	out, err := os.CreateTemp(t.TempDir(), "dump")
	if err != nil {
		t.Fatalf("CreateTemp: %v", err)
	}
	defer out.Close()
	os.Stdout = out // the dumps print there

	// Glue for nsname from another referral, and an address lookup, each
	// setting the addresses and where they came from (Src), until the dumps
	// are done. The writer writes at least once before it stops, so
	// -race has a write to set against the dumps' reads, however the two
	// goroutines were scheduled.
	stop, wrote := make(chan struct{}), make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; ; i++ {
			srv.SetAddrs([]string{"192.0.2.1"})
			srv.AddAddr(fmt.Sprintf("198.51.100.%d", i%250+1))
			srv.ForceSetSrc([]string{"glue", "answer"}[i%2])
			if i == 0 {
				close(wrote)
			}
			select {
			case <-stop:
				return
			default:
			}
		}
	}()
	for i := 0; i < dumps; i++ {
		dumpAuthServersCmd.Run(dumpAuthServersCmd, nil)
		dumpZoneServersCmd.Run(dumpZoneServersCmd, []string{zone})
	}
	<-wrote
	close(stop)
	wg.Wait()

	b, err := os.ReadFile(out.Name())
	if err != nil {
		t.Fatalf("read dump: %v", err)
	}
	for _, want := range []string{"Zone: " + zone, "Server: " + nsname, "Addresses: [192.0.2.1"} {
		if !strings.Contains(string(b), want) {
			t.Errorf("dump does not show %q", want)
		}
	}
}
