package tdns

import (
	"slices"
	"strings"
	"testing"
)

// Reload atomicity of service.transport (CodeRabbit on #1118, issue #1135).
// A reload decodes service.transport and service.identities into the live
// Config before it validates, clearing service.transport first, and puts the
// running values back only after it refuses the file.

// keepLiveConfig puts the published runtime-config snapshot back when the
// test ends, so that no other test reads this one's.
func keepLiveConfig(t *testing.T) {
	t.Helper()
	prev := liveConfig.Load()
	t.Cleanup(func() { liveConfig.Store(prev) })
}

// A refused reload that also changed service.identities leaves the running
// identities, beside the running service.transport.
func TestARefusedReloadKeepsTheIdentities(t *testing.T) {
	keepLiveConfig(t)
	conf := &Config{}
	conf.Internal.KeyDB = newTestKeyDB(t)
	conf.Service.Identities = []string{"ns1.running.example."}
	conf.Service.Transport = TransportConf{Type: "svcb", Signal: "dot:50"}
	// The identities and the signal are decoded; the debug address is then
	// refused (it must be loopback), after the decode.
	conf.Internal.CfgFile = writeCfg(t, `service:
   identities: [ ns1.refused.example. ]
   transport:
      type: svcb
      signal: "dot:20"
listeners:
   imr-debug-address: "192.0.2.1:5353"
`)
	conf.publishRuntimeConfig()

	if _, err := conf.ReloadConfig(); err == nil || !strings.Contains(err.Error(), "imr-debug-address") {
		t.Fatalf("the reload was not refused for its debug address: %v", err)
	}
	if conf.Service.Transport.Signal != "dot:50" {
		t.Errorf("the refused reload left service.transport.signal %q", conf.Service.Transport.Signal)
	}
	if !slices.Equal(conf.Service.Identities, []string{"ns1.running.example."}) {
		t.Errorf("the refused reload left service.identities %v", conf.Service.Identities)
	}
	got := conf.transportSignalConfig()
	if got.Service.Transport.Signal != "dot:50" || !slices.Equal(got.Service.Identities, []string{"ns1.running.example."}) {
		t.Errorf("the readers see signal %q and identities %v after a refused reload", got.Service.Transport.Signal, got.Service.Identities)
	}
}

// A refused reload that also changed listeners.addresses leaves the running
// addresses, and a later publish of the runtime-config snapshot (a
// single-zone reload publishes one) does not hand the refused ones to the
// signal readers: the pass matches them against the nameservers' addresses
// to find this server's names.
func TestARefusedReloadKeepsTheListenerAddresses(t *testing.T) {
	keepLiveConfig(t)
	const z = "reloadaddr.sig.example."
	const owner = "_dns.ns1." + z
	zd, conf := signalTestZone(t, z, z+`	3600	IN	NS	ns1.`+z+`
ns1.`+z+`	3600	IN	A	127.0.0.1
`, "127.0.0.1:53")
	conf.Internal.KeyDB = newTestKeyDB(t)
	conf.Service.Identities = []string{"ns1." + z}
	conf.Service.Transport.Signal = "dot:50"
	conf.publishRuntimeConfig()
	// The addresses are decoded; the debug address is then refused (it must
	// be loopback), after the decode.
	conf.Internal.CfgFile = writeCfg(t, `listeners:
   addresses: [ "192.0.2.9:53" ]
   imr-debug-address: "192.0.2.1:5353"
`)

	if _, err := conf.ReloadConfig(); err == nil || !strings.Contains(err.Error(), "imr-debug-address") {
		t.Fatalf("the reload was not refused for its debug address: %v", err)
	}
	if !slices.Equal(conf.Listeners.Addresses, []string{"127.0.0.1:53"}) {
		t.Errorf("the refused reload left listeners.addresses %v", conf.Listeners.Addresses)
	}
	conf.publishRuntimeConfig()
	if got := conf.transportSignalConfig().Listeners.Addresses; !slices.Equal(got, []string{"127.0.0.1:53"}) {
		t.Fatalf("after a refused reload and a later publish the readers see listener addresses %v", got)
	}
	runTransportSignalPass(zd, conf)
	if got := svcbRecords(zd, owner); len(got) != 1 || !strings.Contains(got[0].String(), "dot:50") {
		t.Fatalf("the first-load pass after the refused reload stored %v, want the signal for ns1.%s", got, z)
	}
}

// While a reload has service.transport cleared or holds a refused value, the
// preview through the API and a zone's first-load pass read what was last
// accepted, not the live Config.
func TestTheSignalReadersSeeTheAcceptedConfigDuringAReload(t *testing.T) {
	keepLiveConfig(t)
	const z = "reloadwin.sig.example."
	const owner = "_dns.ns1." + z
	zd, conf := signalTestZone(t, z, z+`	3600	IN	NS	ns1.`+z+`
ns1.`+z+`	3600	IN	A	127.0.0.1
`, "127.0.0.1:53")
	conf.Service.Identities = []string{"ns1." + z}
	conf.Service.Transport.Signal = "dot:50"
	conf.publishRuntimeConfig()

	// What decodeConfigMap leaves while a reload runs: service.transport
	// cleared, and the identities of the file being read.
	conf.Service.Transport = TransportConf{}
	conf.Service.Identities = []string{"ns9.refused.example."}

	resp := configAPI(t, conf, ConfigPost{Command: "transport-signal"})
	if resp.Error || len(resp.TransportSignal) != 1 || resp.TransportSignal[0].Owner != owner ||
		!strings.Contains(strings.Join(resp.TransportSignal[0].Records, "\n"), "dot:50") {
		t.Fatalf("the preview during a reload: %+v, want the accepted signal for ns1.%s", resp, z)
	}
	if resp := configAPI(t, conf, ConfigPost{Command: "status"}); !slices.Equal(resp.Identities, []string{"ns1." + z}) {
		t.Errorf("config status during a reload reports identities %v", resp.Identities)
	}

	runTransportSignalPass(zd, conf)
	if got := svcbRecords(zd, owner); len(got) != 1 || !strings.Contains(got[0].String(), "dot:50") {
		t.Fatalf("the first-load pass during a reload stored %v, want the accepted signal", got)
	}
}

// The readers' copy shares nothing with the snapshot: a reader that changes
// it changes no later reader's.
func TestTheSignalReadersCopyIsTheirOwn(t *testing.T) {
	keepLiveConfig(t)
	conf := &Config{}
	conf.Service.Identities = []string{"ns1.example."}
	conf.Service.Transport = TransportConf{Type: "svcb", Signal: "dot:50", Ports: map[string]uint16{"dot": 8853}}
	conf.publishRuntimeConfig()

	c := conf.transportSignalConfig()
	c.Service.Identities[0] = "changed."
	c.Service.Transport.Ports["dot"] = 1
	again := conf.transportSignalConfig()
	if again.Service.Identities[0] != "ns1.example." || again.Service.Transport.Ports["dot"] != 8853 {
		t.Fatalf("a reader's change reached the snapshot: %v %v", again.Service.Identities, again.Service.Transport.Ports)
	}
}

// The record that carries doh publishes listeners.doh-path as its dohpath,
// not the default path, on both paths a reader takes, a zone's first-load
// pass and the preview. It is the path the DoH listeners started with: a
// later snapshot of the same Config, as a reload publishes one, keeps it,
// since the listeners go on answering on it until a restart.
func TestTheSignalReadersSeeTheDoHPathTheListenersStartedWith(t *testing.T) {
	keepLiveConfig(t)
	const z = "dohpath.sig.example."
	const owner = "_dns.ns1." + z
	zd, conf := signalTestZone(t, z, z+`	3600	IN	NS	ns1.`+z+`
ns1.`+z+`	3600	IN	A	127.0.0.1
`, "127.0.0.1:53")
	conf.Service.Identities = []string{"ns1." + z}
	conf.Service.Transport = TransportConf{Type: "svcb", Signal: "doh:50", Ports: map[string]uint16{"doh": 8443}}
	conf.Listeners.DoHPath = "/custom"
	conf.publishRuntimeConfig()
	// What a reload that changes the path decodes, and the snapshot it
	// then publishes.
	conf.Listeners.DoHPath = "/new"
	conf.publishRuntimeConfig()

	const want = `dohpath="/custom{?dns}"`
	resp := configAPI(t, conf, ConfigPost{Command: "transport-signal"})
	if resp.Error || len(resp.TransportSignal) != 1 ||
		!strings.Contains(strings.Join(resp.TransportSignal[0].Records, "\n"), want) {
		t.Fatalf("the preview: %+v, want a record with %s", resp, want)
	}
	runTransportSignalPass(zd, conf)
	if got := svcbRecords(zd, owner); len(got) != 1 || !strings.Contains(got[0].String(), want) {
		t.Fatalf("the first-load pass stored %v, want one record with %s", got, want)
	}
}

// The record that carries doh lists h3 in its alpn when the DoH listeners
// started with its port in listeners.ports.doh-h3, on both paths a reader
// takes, a zone's first-load pass and the preview. A reload that adds or
// drops h3 changes neither the listeners nor the signal: the HTTP/3
// listener and h3 in the signal come and go together, at a restart.
func TestTheSignalReadersSeeTheH3TheListenersStartedWith(t *testing.T) {
	for _, tc := range []struct {
		name          string
		start, reload []uint16 // listeners.ports.doh-h3
		want          string   // the alpn, with the space after it
	}{
		{"h3 at start, dropped by a reload", []uint16{8443}, nil, `alpn="h2,h3" `},
		{"no h3 at start, added by a reload", nil, []uint16{8443}, `alpn="h2" `},
	} {
		t.Run(tc.name, func(t *testing.T) {
			keepLiveConfig(t)
			const z = "dohh3.sig.example."
			const owner = "_dns.ns1." + z
			zd, conf := signalTestZone(t, z, z+`	3600	IN	NS	ns1.`+z+`
ns1.`+z+`	3600	IN	A	127.0.0.1
`, "127.0.0.1:53")
			conf.Service.Identities = []string{"ns1." + z}
			conf.Service.Transport = TransportConf{Type: "svcb", Signal: "doh:50", Ports: map[string]uint16{"doh": 8443}}
			conf.Listeners.Ports.DoH = []uint16{8443}
			conf.Listeners.Ports.DoHH3 = tc.start
			conf.publishRuntimeConfig()
			// What the reload decodes, and the snapshot it then publishes.
			conf.Listeners.Ports.DoHH3 = tc.reload
			conf.publishRuntimeConfig()

			check := func(where string, recs []string) {
				t.Helper()
				text := strings.Join(recs, "\n")
				if len(recs) != 1 || !strings.Contains(text, tc.want) {
					t.Fatalf("%s: %v, want one record with %s", where, recs, tc.want)
				}
			}
			resp := configAPI(t, conf, ConfigPost{Command: "transport-signal"})
			if resp.Error || len(resp.TransportSignal) != 1 {
				t.Fatalf("the preview: %+v", resp)
			}
			check("the preview", resp.TransportSignal[0].Records)
			runTransportSignalPass(zd, conf)
			var stored []string
			for _, rr := range svcbRecords(zd, owner) {
				stored = append(stored, rr.String())
			}
			check("the first-load pass", stored)
		})
	}
}
