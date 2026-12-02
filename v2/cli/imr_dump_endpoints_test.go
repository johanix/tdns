/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */
package cli

import (
	"testing"

	cache "github.com/johanix/tdns/v2/cache"
	core "github.com/johanix/tdns/v2/core"
)

// The dump shows a transport sent to another host with that host, and a port
// at the server's own name on the ports line.
func TestFormatSignalTargets(t *testing.T) {
	as := cache.NewAuthServer("ns.example.")
	as.SetTransportSignal(nil, nil, nil, &cache.ReceivedSignal{
		Source:  "oots",
		Ports:   map[core.Transport]uint16{core.TransportDoT: 1234, core.TransportDoQ: 1235},
		Targets: map[core.Transport]string{core.TransportDoT: "dot-ns.example.", core.TransportDo53TCP: "tcp-ns.example."},
	})
	if got, want := formatSignalTargets(as.Signal()), "tcp=tcp-ns.example. dot=dot-ns.example.:1234"; got != want {
		t.Errorf("targets %q, want %q", got, want)
	}
	if got, want := formatAuthServerPorts(as.Signal()), "doq:1235"; got != want {
		t.Errorf("ports %q, want %q", got, want)
	}
}

// A verbose server entry shows the one signal snapshot it was given, even
// when the server has installed another since. Each line used to read the
// signal the server held as the line was printed, so a signal installed
// while the entry was printed showed one signal's weights beside another's
// transports, ports and validation state.
func TestVerboseServerEntryShowsOneSignal(t *testing.T) {
	as := cache.NewAuthServer("ns.example.")
	as.InstallSignal(nil, cache.BuildSignal(cache.SignalSpec{
		Source:  "oots",
		Weights: map[core.Transport]uint8{core.TransportDoT: 30},
		Ports:   map[core.Transport]uint16{core.TransportDoT: 1234},
		Targets: map[core.Transport]string{core.TransportDo53TCP: "tcp-ns.example."},
		Via:     cache.SignalViaReferral,
		Path:    []cache.SignalHop{{Owner: "_dns.ns.example.", State: cache.ValidationStateSecure}},
	}))
	sig := as.Signal()
	as.InstallSignal(nil, cache.BuildSignal(cache.SignalSpec{
		Source:  "oots",
		List:    []core.Transport{core.TransportDoQ},
		Ports:   map[core.Transport]uint16{core.TransportDoQ: 1235},
		Targets: map[core.Transport]string{core.TransportDoQ: "doq-ns.example."},
		Via:     cache.SignalViaReferral,
		Path:    []cache.SignalHop{{Owner: "_dns.ns.example.", State: cache.ValidationStateInsecure}},
	}))

	got := captureStdout(t, func() { printServerSignal(as, sig) })
	want := "    ALPN: [do53 dot doh doq]\n" +
		"    Transports: [dot:30 udp:100 tcp:100]\n" +
		"    Signal ports: dot:1234\n" +
		"    Signal validation: secure (via referral: _dns.ns.example. secure)\n" +
		"    Signal targets: tcp=tcp-ns.example.\n"
	if got != want {
		t.Errorf("verbose entry from the DoT snapshot:\n%s\nwant:\n%s", got, want)
	}
}
