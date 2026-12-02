/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package tdns

import (
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	imrcore "github.com/johanix/tdns/v2/imr"
	"github.com/miekg/dns"
	"github.com/quic-go/quic-go"
)

// ddrQuery is the DDR question, _dns.resolver.arpa SVCB, as a stub sends it.
func ddrQuery() *dns.Msg {
	m := new(dns.Msg)
	m.SetQuestion("_dns.resolver.arpa.", dns.TypeSVCB)
	m.SetEdns0(1232, false)
	return m
}

// ddrEndpoints reads the DDR answer: per ALPN, the port and the dohpath.
func ddrEndpoints(t *testing.T, m *dns.Msg) map[string]*dns.SVCB {
	t.Helper()
	out := map[string]*dns.SVCB{}
	for _, rr := range m.Answer {
		sv, ok := rr.(*dns.SVCB)
		if !ok {
			t.Fatalf("answer %v is not an SVCB", rr)
		}
		for _, kv := range sv.Value {
			if a, ok := kv.(*dns.SVCBAlpn); ok {
				for _, id := range a.Alpn {
					out[id] = sv
				}
			}
		}
	}
	return out
}

func svcbPort(sv *dns.SVCB) int {
	for _, kv := range sv.Value {
		if p, ok := kv.(*dns.SVCBPort); ok {
			return int(p.Port)
		}
	}
	return 0
}

// tdns-imr answers _dns.resolver.arpa SVCB with the encrypted listeners it
// actually bound, on the ports the kernel gave them, and each of those
// endpoints answers the question again over its own transport: DoT, DoH over
// HTTP/2 (alpn h2) at the advertised dohpath, and DoQ.
func TestImrDDRAnswersFromTheListenersItRuns(t *testing.T) {
	restoreProcessWideTuning(t)
	prevType := Globals.App.Type
	t.Cleanup(func() { Globals.App.Type = prevType })
	Globals.App.Type = AppTypeImr

	certFile, keyFile := writeTestCert(t, t.TempDir())
	conf := &Config{}
	conf.Internal.ServerErrors = NewServerErrorRegistry()
	conf.Listeners.Addresses = []string{"127.0.0.1:0"}
	conf.Listeners.Transports = []string{"do53", "dot", "doh", "doq"}
	conf.Listeners.Ports = ListenerPortsConf{DoT: []uint16{0}, DoH: []uint16{0}, DoQ: []uint16{0}}
	conf.Listeners.CertFile, conf.Listeners.KeyFile = certFile, keyFile
	conf.Imr.DDR.TargetName = "imr.example.net"

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	imr, err := NewImr(ctx, conf.Imr, ImrOptions{})
	if err != nil {
		t.Fatalf("NewImr: %v", err)
	}
	if err := imr.StartImrEngineListeners(ctx, conf); err != nil {
		t.Fatalf("StartImrEngineListeners: %v", err)
	}

	handler := imr.createImrHandler(ctx, conf)
	cw := &captureWriter{}
	handler(cw, ddrQuery())
	if cw.got == nil || cw.got.Rcode != dns.RcodeSuccess {
		t.Fatalf("DDR answer: %v", cw.got)
	}
	eps := ddrEndpoints(t, cw.got)
	for _, alpn := range []string{"dot", "doq", "h2"} {
		sv := eps[alpn]
		if sv == nil {
			t.Fatalf("no %s record in %v", alpn, cw.got.Answer)
		}
		if sv.Target != "imr.example.net." || svcbPort(sv) == 0 {
			t.Errorf("%s record %v: want target imr.example.net. and the bound port", alpn, sv)
		}
		if !bytes.Contains([]byte(sv.String()), []byte(`ipv4hint="127.0.0.1"`)) {
			t.Errorf("%s record %v: want ipv4hint 127.0.0.1", alpn, sv)
		}
	}

	insecure := &tls.Config{InsecureSkipVerify: true} // the test certificate
	addr := func(alpn string) string { return net.JoinHostPort("127.0.0.1", strconv.Itoa(svcbPort(eps[alpn]))) }
	check := func(via string, m *dns.Msg) {
		t.Helper()
		if m == nil || len(m.Answer) != len(cw.got.Answer) {
			t.Errorf("over %s: %v, want the same %d records", via, m, len(cw.got.Answer))
		}
	}

	// DoT.
	c := &dns.Client{Net: "tcp-tls", Timeout: 5 * time.Second, TLSConfig: &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"dot"}}}
	m, _, err := c.Exchange(ddrQuery(), addr("dot"))
	if err != nil {
		t.Fatalf("DoT exchange at %s: %v", addr("dot"), err)
	}
	check("DoT", m)

	// DoH, at the advertised path, over HTTP/2.
	var path string
	for _, kv := range eps["h2"].Value {
		if p, ok := kv.(*dns.SVCBDoHPath); ok {
			path = p.Template
		}
	}
	if path != "/dns-query{?dns}" {
		t.Fatalf("dohpath %q, want /dns-query{?dns}", path)
	}
	wire, _ := ddrQuery().Pack()
	hc := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: insecure, ForceAttemptHTTP2: true}}
	resp, err := hc.Post("https://"+addr("h2")+"/dns-query", "application/dns-message", bytes.NewReader(wire))
	if err != nil {
		t.Fatalf("DoH POST: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.ProtoMajor != 2 {
		t.Errorf("DoH spoke %s; the record says h2", resp.Proto)
	}
	m = new(dns.Msg)
	if err := m.Unpack(body); err != nil {
		t.Fatalf("DoH answer: %v", err)
	}
	check("DoH", m)

	// DoQ: the advertised port takes a QUIC handshake with ALPN doq.
	qctx, qcancel := context.WithTimeout(ctx, 5*time.Second)
	defer qcancel()
	qc, err := quic.DialAddr(qctx, addr("doq"), &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"doq"}}, nil)
	if err != nil {
		t.Fatalf("DoQ handshake at %s: %v", addr("doq"), err)
	}
	_ = qc.CloseWithError(0, "")
}

// An embedded resolver (tdns-auth, tdns-agent) runs no listeners of its own:
// with target-name set it still answers NODATA, and never looks the name up.
func TestImrDDREmbeddedResolverAnswersNoData(t *testing.T) {
	restoreProcessWideTuning(t)
	prevType := Globals.App.Type
	t.Cleanup(func() { Globals.App.Type = prevType })
	Globals.App.Type = AppTypeAuth

	conf := &Config{}
	conf.Internal.ServerErrors = NewServerErrorRegistry()
	conf.Imr.DDR.TargetName = "imr.example.net"
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	imr, err := NewImr(ctx, conf.Imr, ImrOptions{})
	if err != nil {
		t.Fatalf("NewImr: %v", err)
	}
	if err := imr.StartImrEngineListeners(ctx, conf); err != nil {
		t.Fatalf("StartImrEngineListeners: %v", err)
	}
	cw := &captureWriter{}
	imr.createImrHandler(ctx, conf)(cw, ddrQuery())
	if cw.got == nil || cw.got.Rcode != dns.RcodeSuccess || len(cw.got.Answer) != 0 {
		t.Errorf("embedded resolver: %v, want NODATA", cw.got)
	}
}

// A target-name RFC 9462 section 4 forbids is refused at load and by config
// check, and by NewImr, not first when the listeners start.
func TestImrDDRTargetNameRefusedAtLoad(t *testing.T) {
	for _, target := range []string{".", "resolver.arpa", "_dns.resolver.arpa."} {
		body := "imrengine:\n   ddr:\n      target-name: \"" + target + "\"\n"
		loader := &Config{}
		loader.Internal.CfgFile = writeCfg(t, body)
		if err := loader.ParseConfig(false); err == nil || !strings.Contains(err.Error(), "target-name") {
			t.Errorf("ParseConfig with target-name %q: err %v, want a target-name error", target, err)
		}
		if err := ValidateConfig(nil, writeCfg(t, body)); err == nil || !strings.Contains(err.Error(), "target-name") {
			t.Errorf("ValidateConfig with target-name %q: err %v, want a target-name error", target, err)
		}
	}
	var conf Config
	if _, _, _, err := decodeConfigFile(writeCfg(t, "imrengine:\n   ddr:\n      target-name: imr.example.net\n"), &conf); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if conf.Imr.DDR.Target() != "imr.example.net." {
		t.Fatalf("imrengine.ddr.target-name decoded as %q", conf.Imr.DDR.TargetName)
	}
	restoreProcessWideTuning(t)
	if _, err := NewImr(context.Background(), ImrEngineConf{DDR: imrcore.DDRConf{TargetName: "resolver.arpa"}}, ImrOptions{}); err == nil {
		t.Error("NewImr took target-name resolver.arpa")
	}
}
