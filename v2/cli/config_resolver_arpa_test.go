/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */
package cli

import (
	"testing"

	tdns "github.com/johanix/tdns/v2"
	"github.com/johanix/tdns/v2/cache"
)

// `config check` warns about a forward zone or stub zone at or below
// resolver.arpa, which the daemon drops (RFC 9462: the resolver answers that
// zone itself), and says nothing about a forward or stub zone elsewhere, the
// root included.
func TestConfigCheckImrResolverArpaZones(t *testing.T) {
	stub := func(zone string) tdns.ImrStubConf {
		return tdns.ImrStubConf{Zone: zone, Servers: []cache.AuthServer{{Name: "ns.example.", Addrs: []string{"192.0.2.1"}}}}
	}
	fwd := func(zone string) tdns.ImrForwardConf {
		return tdns.ImrForwardConf{Zone: zone}
	}
	for _, tc := range []struct {
		name          string
		forward, stub []string
		fwdWarn       int
		stubWarn      int
	}{
		{"elsewhere", []string{".", "fwd.example."}, []string{"stub.example."}, 0, 0},
		{"resolver.arpa", []string{"resolver.arpa"}, []string{"Resolver.ARPA."}, 1, 1},
		{"below it", []string{".", "_dns.resolver.arpa."}, []string{"x.resolver.arpa", "stub.example."}, 1, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &tdns.Config{}
			cfg.Listeners.Addresses = []string{"127.0.0.1:53"}
			cfg.Listeners.Transports = []string{"do53"}
			for _, z := range tc.forward {
				cfg.Imr.Forward = append(cfg.Imr.Forward, fwd(z))
			}
			for _, z := range tc.stub {
				cfg.Imr.Stubs = append(cfg.Imr.Stubs, stub(z))
			}
			rep := newCCReport()
			checkImrEngine(cfg, rep)
			for _, c := range []struct {
				check string
				want  int
			}{{"forward", tc.fwdWarn}, {"stub", tc.stubWarn}} {
				levels := levelsFor(rep, "IMR engine", c.check)
				if len(levels) != c.want {
					t.Errorf("%s: levels %v, want %d warning(s)", c.check, levels, c.want)
				}
				for _, l := range levels {
					if l != ccWARN {
						t.Errorf("%s: level %v, want a warning", c.check, l)
					}
				}
			}
		})
	}
}
