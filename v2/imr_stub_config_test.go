package tdns

import (
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// documentedStub is exactly the stub form documented in
// cmdv2/imr/tdns-imr.sample.yaml and guide/config-tdns-imr.md.
const documentedStub = `
stubs:
   - zone:  internal.example.
     servers:
        - name:      ns1.internal.example.
          addrs:     [ 192.0.2.53, 2001:db8::53 ]
          transport: "dot:100"
`

// The stub form shown in the shipped sample config must actually decode. It did
// not: the sample listed `servers:` as bare IP strings while the struct wants
// AuthServer objects, so an operator following the documentation got a daemon
// that refused to start.
func TestImrSampleStubFormDecodes(t *testing.T) {
	var conf struct {
		Stubs []ImrStubConf `yaml:"stubs"`
	}
	if err := yaml.Unmarshal([]byte(documentedStub), &conf); err != nil {
		t.Fatalf("the documented stub form does not decode: %v", err)
	}
	if len(conf.Stubs) != 1 {
		t.Fatalf("want 1 stub, got %d", len(conf.Stubs))
	}
	st := conf.Stubs[0]
	if st.Zone != "internal.example." {
		t.Errorf("zone = %q", st.Zone)
	}
	if len(st.Servers) != 1 {
		t.Fatalf("want 1 server, got %d", len(st.Servers))
	}
	if got := st.Servers[0].Name; got != "ns1.internal.example." {
		t.Errorf("server name = %q", got)
	}
	if got := len(st.Servers[0].Addrs); got != 2 {
		t.Errorf("want 2 addrs, got %d", got)
	}
	if got := st.Servers[0].TransportSignal; got != "dot:100" {
		t.Errorf("transport = %q, want dot:100", got)
	}

	// And through the daemon's own decoder, which config check shares.
	var full Config
	if _, _, _, err := decodeConfigFile(writeCfg(t, "imrengine:\n"+indent(documentedStub)), &full); err != nil {
		t.Fatalf("the daemon's decoder refuses the documented stub form: %v", err)
	}
	if len(full.Imr.Stubs) != 1 || len(full.Imr.Stubs[0].Servers) != 1 ||
		full.Imr.Stubs[0].Servers[0].TransportSignal != "dot:100" {
		t.Errorf("the daemon's decoder read the stubs as %+v, want one server with transport dot:100", full.Imr.Stubs)
	}
}

// indent puts a block of YAML one level (three spaces) deeper.
func indent(s string) string {
	lines := strings.Split(strings.TrimPrefix(s, "\n"), "\n")
	for i, l := range lines {
		if l != "" {
			lines[i] = "   " + l
		}
	}
	return strings.Join(lines, "\n")
}

// The old sample's form must NOT decode, so this test keeps guarding something.
func TestImrBareAddressStubFormIsRejected(t *testing.T) {
	const oldSample = `
stubs:
   - zone:     internal.example.
     servers:  [ 192.0.2.53, 2001:db8::53 ]
`
	var conf struct {
		Stubs []ImrStubConf `yaml:"stubs"`
	}
	if err := yaml.Unmarshal([]byte(oldSample), &conf); err == nil {
		t.Fatal("the bare-address form decoded; the sample and the struct have" +
			" converged and this test is obsolete")
	}
}

// A stub server's alpn: list is gone. A config that still has one is refused,
// naming the zone, the server and what replaces it, on every path that reads
// the imrengine: block: the daemon's load and config check (decodeConfigFile,
// ValidateConfig) and a reload (reloadImrEngineFromFile). Read as an unknown
// key, it would leave the server on do53 alone, a DoT stub in clear text. The
// error gives the transport: that selects as alpn: [ dot ] did, and says that
// Do53 stays the last resort, as it was, unless the query asks for strict
// privacy: TestStubDoTTransportSelectsAsAlpnDot in v2/imr holds it to that.
func TestImrStubAlpnRefused(t *testing.T) {
	refused := []struct {
		name    string
		server  string
		servers []string // the server names the error must name
	}{
		{"alpn", "alpn: [ dot ]", []string{"ns1.internal.example."}},
		{"key in upper case", "ALPN: [ dot ]", []string{"ns1.internal.example."}},
		{"alpn with transport", "alpn: [ dot ]\n             transport: \"dot:100\"", []string{"ns1.internal.example."}},
		{"two servers", "alpn: [ dot ]\n           - name: ns2.internal.example.\n             addrs: [ 192.0.2.54 ]\n             alpn: [ doq ]",
			[]string{"ns1.internal.example.", "ns2.internal.example."}},
	}
	for _, tc := range refused {
		body := "imrengine:\n   stubs:\n      - zone: internal.example.\n        servers:\n" +
			"           - name: ns1.internal.example.\n             addrs: [ 192.0.2.53 ]\n             " + tc.server + "\n"
		check := func(path string, err error) {
			t.Helper()
			if err == nil {
				t.Errorf("%s: %s accepted a stub server with alpn:", tc.name, path)
				return
			}
			msg := err.Error()
			for _, want := range append([]string{"internal.example.", "alpn: is no longer supported",
				`give each transport it lists weight 100 in transport:, e.g. transport: "dot:100" for alpn: [ dot ]`,
				"Do53 stays the last resort", "strict privacy"}, tc.servers...) {
				if !strings.Contains(msg, want) {
					t.Errorf("%s: %s: error %q does not name %s", tc.name, path, msg, want)
				}
			}
		}
		var conf Config
		_, _, _, err := decodeConfigFile(writeCfg(t, body), &conf)
		check("the daemon's decode", err)
		check("config check", ValidateConfig(nil, writeCfg(t, body)))
		_, err = writeImrConfig(t, body).reloadImrEngineFromFile()
		check("a reload", err)
	}

	// The same stub with transport: alone is accepted on each path that
	// decodes only.
	ok := "imrengine:\n   stubs:\n      - zone: internal.example.\n        servers:\n" +
		"           - name: ns1.internal.example.\n             addrs: [ 192.0.2.53 ]\n             transport: \"dot:100\"\n"
	var conf Config
	if _, _, _, err := decodeConfigFile(writeCfg(t, ok), &conf); err != nil {
		t.Errorf("the daemon's decode refused a stub with transport: alone: %v", err)
	}
	block, err := writeImrConfig(t, ok).reloadImrEngineFromFile()
	if err != nil {
		t.Fatalf("a reload refused a stub with transport: alone: %v", err)
	}
	if got := block.Stubs[0].Servers[0].TransportSignal; got != "dot:100" {
		t.Errorf("a reload read transport %q, want dot:100", got)
	}
}
