/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */
package tdns

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/miekg/dns"
)

// The bootstrap SvcParam's wire format
// (draft-ietf-dnsop-delegation-mgmt-via-ddns-03 §"Publishing Supported
// Bootstrap Methods"): one octet per method number, in any order, each once.
func TestBootstrapMethodsRoundTrip(t *testing.T) {
	for _, tc := range []struct {
		methods []string
		wire    []byte
	}{
		{[]string{"at-apex"}, []byte{1}},
		{[]string{"at-apex", "via-ns"}, []byte{1, 2}},
		{[]string{"via-ns", "at-apex"}, []byte{2, 1}},
		{[]string{"at-apex", "via-ns", "unsigned", "manual"}, []byte{1, 2, 3, 4}},
		{[]string{"manual"}, []byte{4}},
		// Each method at most once on the wire, however often it is given.
		{[]string{"at-apex", "at-apex", "manual"}, []byte{1, 4}},
	} {
		wire, err := encodeBootstrapMethods(tc.methods)
		if err != nil {
			t.Fatalf("encode %v: %v", tc.methods, err)
		}
		if !bytes.Equal(wire, tc.wire) {
			t.Fatalf("encode %v = %v, want %v", tc.methods, wire, tc.wire)
		}
		back, err := decodeBootstrapMethods(wire)
		if err != nil {
			t.Fatalf("decode %v: %v", wire, err)
		}
		if got := bootstrapMethodNames(back); !reflect.DeepEqual(got, dedupStrings(tc.methods)) {
			t.Fatalf("round trip of %v gave %v", tc.methods, got)
		}
	}
}

func dedupStrings(in []string) []string {
	var out []string
	seen := map[string]bool{}
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

func TestEncodeBootstrapMethodsRefusesWhatIsNotAMethod(t *testing.T) {
	for _, methods := range [][]string{nil, {}, {"at-ns"}, {"at-apex", "dnssec"}} {
		if wire, err := encodeBootstrapMethods(methods); err == nil {
			t.Errorf("encode %q = %v, want an error", methods, wire)
		}
	}
}

// An empty value, the reserved numbers 0 and 255, and a method listed twice
// make the value malformed; the old ASCII encoding is malformed too, by its
// repeated letters, so a clean break leaves nothing that reads as a method.
func TestDecodeBootstrapMethodsRejectsMalformed(t *testing.T) {
	for name, wire := range map[string][]byte{
		"empty":                  {},
		"reserved 0":             {0},
		"reserved 255":           {1, 255},
		"duplicate":              {1, 2, 1},
		"duplicate unknown":      {7, 7},
		"old ASCII at-apex":      []byte("at-apex"),
		"old ASCII list":         []byte("at-apex,at-ns,manual"),
		"old ASCII unsigned":     []byte("unsigned"),
		"old ASCII manual alone": []byte("manual"),
	} {
		t.Run(name, func(t *testing.T) {
			got, err := decodeBootstrapMethods(wire)
			if !errors.Is(err, errBootstrapSVCBMalformed) {
				t.Fatalf("decode %v = %v, %v; want errBootstrapSVCBMalformed", wire, got, err)
			}
		})
	}
}

// A child MUST ignore methods it does not recognize: they are not an error,
// they are dropped from what the child acts on, and the log shows them as
// their decimal number.
func TestUnknownBootstrapMethodsAreIgnoredAndShownAsNumbers(t *testing.T) {
	got, err := decodeBootstrapMethods([]byte{9, 1, 254, 4})
	if err != nil {
		t.Fatalf("unknown method numbers are not malformed: %v", err)
	}
	if names := bootstrapMethodNames(got); !reflect.DeepEqual(names, []string{"at-apex", "manual"}) {
		t.Fatalf("recognized = %v, want [at-apex manual]", names)
	}
	if s := formatBootstrapMethods(got); s != "9,at-apex,254,manual" {
		t.Fatalf("shown as %q, want 9,at-apex,254,manual", s)
	}
	if s := formatBootstrapMethods([]uint8{1, 2, 3, 4}); s != "at-apex,via-ns,unsigned,manual" {
		t.Fatalf("shown as %q", s)
	}
}

// svcbRR is an SVCB at owner with the given priority and target and,
// unless bootstrap is nil, a bootstrap SvcParam with that value.
func svcbRR(owner string, priority uint16, target string, bootstrap []byte, extra ...dns.SVCBKeyValue) *dns.SVCB {
	rr := &dns.SVCB{
		Hdr:      dns.RR_Header{Name: owner, Rrtype: dns.TypeSVCB, Class: dns.ClassINET, Ttl: 300},
		Priority: priority,
		Target:   target,
		Value:    extra,
	}
	if bootstrap != nil {
		rr.Value = append(rr.Value, &dns.SVCBLocal{KeyCode: dns.SVCBKey(SvcbBootstrapKey), Data: bootstrap})
	}
	return rr
}

// The record "MUST be in ServiceMode with TargetName '.'": a record in
// AliasMode or with another TargetName is ignored, whatever it carries.
func TestReadBootstrapSVCBIgnoresAliasModeAndOtherTargets(t *testing.T) {
	const owner = "updates.parent.example."
	alias := svcbRR(owner, 0, ".", []byte{1})
	elsewhere := svcbRR(owner, 1, "receiver.example.net.", []byte{1, 2})

	for name, rrs := range map[string][]dns.RR{
		"AliasMode":        {alias},
		"other TargetName": {elsewhere},
		"both":             {alias, elsewhere},
	} {
		t.Run(name, func(t *testing.T) {
			_, found, ignored, err := readBootstrapSVCB(rrs)
			if err != nil || found {
				t.Fatalf("found=%v err=%v; the record must be ignored", found, err)
			}
			if ignored != len(rrs) {
				t.Fatalf("ignored %d, want %d", ignored, len(rrs))
			}
		})
	}

	// Beside a usable record they are ignored, and the usable one is read.
	adv, found, ignored, err := readBootstrapSVCB([]dns.RR{alias, svcbRR(owner, 1, ".", []byte{4}), elsewhere})
	if err != nil || !found || ignored != 2 {
		t.Fatalf("found=%v ignored=%d err=%v", found, ignored, err)
	}
	if !reflect.DeepEqual(adv.Methods, []uint8{4}) {
		t.Fatalf("methods = %v, want [4]", adv.Methods)
	}

	// An AliasMode record with a malformed value is ignored, not read: its
	// SvcParams are not the child's to look at.
	if _, found, _, err := readBootstrapSVCB([]dns.RR{svcbRR(owner, 0, ".", []byte{0})}); found || err != nil {
		t.Fatalf("AliasMode, malformed: found=%v err=%v, want ignored", found, err)
	}
}

// A malformed value in a usable record rejects the whole RRset (RFC 9460
// §2.2), the well-formed records beside it included.
func TestReadBootstrapSVCBRejectsAMalformedRRset(t *testing.T) {
	const owner = "updates.parent.example."
	_, found, _, err := readBootstrapSVCB([]dns.RR{svcbRR(owner, 1, ".", []byte{1}), svcbRR(owner, 2, ".", []byte{2, 2})})
	if !errors.Is(err, errBootstrapSVCBMalformed) || found {
		t.Fatalf("found=%v err=%v, want the RRset rejected", found, err)
	}
	if _, found, _, err := readBootstrapSVCB([]dns.RR{svcbRR(owner, 1, ".", []byte{})}); !errors.Is(err, errBootstrapSVCBMalformed) || found {
		t.Fatalf("empty value: found=%v err=%v, want the RRset rejected", found, err)
	}
}

// What the child reads: the methods, numbers it does not know included, and
// the transports, of the most preferred usable record. A record without the
// bootstrap SvcParam announces no methods.
func TestReadBootstrapSVCB(t *testing.T) {
	const owner = "updates.parent.example."
	full := svcbRR(owner, 2, ".", []byte{1, 2, 9},
		&dns.SVCBAlpn{Alpn: []string{"dot", "h2"}}, &dns.SVCBPort{Port: 8853}, &dns.SVCBDoHPath{Template: "/q{?dns}"})
	adv, found, _, err := readBootstrapSVCB([]dns.RR{full, svcbRR(owner, 5, ".", []byte{4})})
	if err != nil || !found {
		t.Fatalf("found=%v err=%v", found, err)
	}
	want := bootstrapAdvert{Methods: []uint8{1, 2, 9}, Alpn: []string{"dot", "h2"}, Port: 8853, DoHPath: "/q{?dns}"}
	if !reflect.DeepEqual(adv, want) {
		t.Fatalf("read %+v, want %+v", adv, want)
	}

	if _, found, _, err := readBootstrapSVCB([]dns.RR{svcbRR(owner, 1, ".", nil, &dns.SVCBAlpn{Alpn: []string{"dot"}})}); found || err != nil {
		t.Fatalf("no bootstrap SvcParam: found=%v err=%v, want not found", found, err)
	}
	if _, found, _, err := readBootstrapSVCB(nil); found || err != nil {
		t.Fatalf("no RRset: found=%v err=%v", found, err)
	}

	// What newBootstrapSVCB writes, the child reads.
	tr := updateReceiverTransports{Alpn: []string{"doq"}, Port: 8853}
	written := mustBootstrapSVCB(t, owner, tr, "via-ns", "unsigned")
	adv, found, _, err = readBootstrapSVCB([]dns.RR{written})
	if err != nil || !found {
		t.Fatalf("found=%v err=%v", found, err)
	}
	if got := bootstrapMethodNames(adv.Methods); !reflect.DeepEqual(got, []string{"via-ns", "unsigned"}) {
		t.Fatalf("methods %v", got)
	}
	if !reflect.DeepEqual(adv.Alpn, tr.Alpn) || adv.Port != tr.Port {
		t.Fatalf("transports %+v, want %+v", adv, tr)
	}
}

// alpn, port and dohpath follow the listeners: one port for all the alpn
// values, so all transports on their default ports publish no port, all on
// one other port publish that port, and otherwise only the transports on
// their default ports are announced. h3 follows when the DoH port announced
// is in listeners.ports.doh-h3.
func TestDeriveUpdateReceiverTransports(t *testing.T) {
	listeners := func(transports []string, ports ListenerPortsConf, dohPath string) ListenersConf {
		return ListenersConf{
			Addresses:  []string{"192.0.2.1:53"},
			CertFile:   "/etc/tdns/certs/server.crt",
			KeyFile:    "/etc/tdns/certs/server.key",
			Transports: transports,
			Ports:      ports,
			DoHPath:    dohPath,
		}
	}
	const dohPath = "/dns-query{?dns}"
	for _, tc := range []struct {
		name string
		l    ListenersConf
		want updateReceiverTransports
	}{
		{"do53 only", listeners([]string{"do53"}, ListenerPortsConf{}, ""), updateReceiverTransports{}},
		{"DoT on its default port", listeners([]string{"do53", "dot"}, ListenerPortsConf{DoT: []uint16{853}}, ""),
			updateReceiverTransports{Alpn: []string{"dot"}}},
		{"DoT with no ports listed listens on 853", listeners([]string{"do53", "dot"}, ListenerPortsConf{}, ""),
			updateReceiverTransports{Alpn: []string{"dot"}}},
		{"DoQ", listeners([]string{"doq"}, ListenerPortsConf{}, ""),
			updateReceiverTransports{Alpn: []string{"doq"}}},
		{"DoH with the default path", listeners([]string{"doh"}, ListenerPortsConf{DoH: []uint16{443}}, ""),
			updateReceiverTransports{Alpn: []string{"h2"}, DoHPath: dohPath}},
		{"DoH with its own path", listeners([]string{"doh"}, ListenerPortsConf{}, "/q"),
			updateReceiverTransports{Alpn: []string{"h2"}, DoHPath: "/q{?dns}"}},
		{"all three on their default ports", listeners([]string{"do53", "doh", "doq", "dot"}, ListenerPortsConf{}, ""),
			updateReceiverTransports{Alpn: []string{"dot", "doq", "h2"}, DoHPath: dohPath}},
		{"DoT and DoQ on one other port", listeners([]string{"dot", "doq"}, ListenerPortsConf{DoT: []uint16{8853}, DoQ: []uint16{8853}}, ""),
			updateReceiverTransports{Alpn: []string{"dot", "doq"}, Port: 8853}},
		{"one transport on another port", listeners([]string{"dot"}, ListenerPortsConf{DoT: []uint16{8853}}, ""),
			updateReceiverTransports{Alpn: []string{"dot"}, Port: 8853}},
		{"all three on one other port", listeners([]string{"dot", "doq", "doh"},
			ListenerPortsConf{DoT: []uint16{5443}, DoQ: []uint16{5443}, DoH: []uint16{5443}}, ""),
			updateReceiverTransports{Alpn: []string{"dot", "doq", "h2"}, Port: 5443, DoHPath: dohPath}},
		{"a shared other port beside the defaults", listeners([]string{"dot", "doh"},
			ListenerPortsConf{DoT: []uint16{853, 8443}, DoH: []uint16{8443}}, ""),
			updateReceiverTransports{Alpn: []string{"dot", "h2"}, Port: 8443, DoHPath: dohPath}},
		{"two shared ports: the lowest", listeners([]string{"dot", "doq"},
			ListenerPortsConf{DoT: []uint16{9853, 8853}, DoQ: []uint16{8853, 9853}}, ""),
			updateReceiverTransports{Alpn: []string{"dot", "doq"}, Port: 8853}},
		{"different ports: only those on their defaults", listeners([]string{"dot", "doq", "doh"},
			ListenerPortsConf{DoT: []uint16{853}, DoQ: []uint16{8853}, DoH: []uint16{8443}}, ""),
			updateReceiverTransports{Alpn: []string{"dot"}}},
		{"different ports, none on its default: nothing", listeners([]string{"dot", "doh"},
			ListenerPortsConf{DoT: []uint16{8853}, DoH: []uint16{8443}}, ""),
			updateReceiverTransports{}},
		{"DoH on its default, DoT elsewhere", listeners([]string{"dot", "doh"},
			ListenerPortsConf{DoT: []uint16{8853}, DoH: []uint16{443}}, "/q"),
			updateReceiverTransports{Alpn: []string{"h2"}, DoHPath: "/q{?dns}"}},
		{"transport names in any case", listeners([]string{"DoT"}, ListenerPortsConf{}, ""),
			updateReceiverTransports{Alpn: []string{"dot"}}},
		{"DoH/3 on 443", listeners([]string{"doh"}, ListenerPortsConf{DoHH3: []uint16{443}}, ""),
			updateReceiverTransports{Alpn: []string{"h2", "h3"}, DoHPath: dohPath}},
		{"DoH/3 after the rest", listeners([]string{"dot", "doh"}, ListenerPortsConf{DoH: []uint16{443}, DoHH3: []uint16{443}}, ""),
			updateReceiverTransports{Alpn: []string{"dot", "h2", "h3"}, DoHPath: dohPath}},
		{"DoH/3 on the shared other port", listeners([]string{"dot", "doh"},
			ListenerPortsConf{DoT: []uint16{8443}, DoH: []uint16{8443}, DoHH3: []uint16{8443}}, ""),
			updateReceiverTransports{Alpn: []string{"dot", "h2", "h3"}, Port: 8443, DoHPath: dohPath}},
		{"DoH/3 on a DoH port not announced: no h3", listeners([]string{"doh"},
			ListenerPortsConf{DoH: []uint16{443, 8443}, DoHH3: []uint16{8443}}, ""),
			updateReceiverTransports{Alpn: []string{"h2"}, DoHPath: dohPath}},
		{"doh-h3 without DoH served: no h3", listeners([]string{"dot"}, ListenerPortsConf{DoHH3: []uint16{443}}, ""),
			updateReceiverTransports{Alpn: []string{"dot"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := deriveUpdateReceiverTransports(tc.l); !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("got %+v, want %+v", got, tc.want)
			}
		})
	}

	// Without a certificate and key the encrypted listeners do not start.
	noCert := listeners([]string{"dot", "doh"}, ListenerPortsConf{}, "")
	noCert.KeyFile = ""
	if got := deriveUpdateReceiverTransports(noCert); !reflect.DeepEqual(got, updateReceiverTransports{}) {
		t.Fatalf("no key file: got %+v, want nothing announced", got)
	}
}

// A certfile or keyfile that is named but missing starts no encrypted
// listener (DnsEngine), so the bootstrap SVCB announces no transport for it.
func TestUpdateReceiverTransportsNotAnnouncedWithMissingCertFiles(t *testing.T) {
	dir := t.TempDir()
	conf := &Config{}
	conf.Internal.ServerErrors = NewServerErrorRegistry()
	conf.Listeners = ListenersConf{
		Addresses:  []string{"192.0.2.1:53"},
		CertFile:   filepath.Join(dir, "server.crt"),
		KeyFile:    filepath.Join(dir, "server.key"),
		Transports: []string{"do53", "dot"},
	}
	conf.validateListenerCerts()
	if got := updateReceiverTransportsFor(conf); !reflect.DeepEqual(got, updateReceiverTransports{}) {
		t.Fatalf("cert and key files missing: got %+v, want nothing announced", got)
	}

	for _, f := range []string{conf.Listeners.CertFile, conf.Listeners.KeyFile} {
		if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	conf.validateListenerCerts()
	want := updateReceiverTransports{Alpn: []string{"dot"}}
	if got := updateReceiverTransportsFor(conf); !reflect.DeepEqual(got, want) {
		t.Fatalf("cert and key files present: got %+v, want %+v", got, want)
	}
}
