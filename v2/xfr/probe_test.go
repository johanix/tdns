package xfr

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// A probe that ran out of time is tried again however the timeout reads.
func TestProbeTimedOut(t *testing.T) {
	closed := fmt.Errorf("read udp: %w", net.ErrClosed)
	for what, c := range map[string]struct {
		network string
		err     error
		spent   bool
		want    bool
	}{
		"read deadline":              {"", os.ErrDeadlineExceeded, false, true},
		"closed at the deadline":     {"", closed, true, true},
		"closed before it":           {"udp", closed, false, false},
		"refused":                    {"", errors.New("connection refused"), false, false},
		"a stream is not a datagram": {"tcp", closed, true, false},
	} {
		if got := probeTimedOut(c.network, c.err, c.spent); got != c.want {
			t.Errorf("%s: %v, want %v", what, got, c.want)
		}
	}
}

// soaUpstream answers every query over UDP with an SOA owned by owner, with
// AA set, as a server that holds the zone does.
func soaUpstream(t *testing.T, owner string) PeerConf {
	t.Helper()
	return soaUpstreamAA(t, owner, true)
}

// soaUpstreamAA is soaUpstream with the AA bit as given.
func soaUpstreamAA(t *testing.T, owner string, aa bool) PeerConf {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	soa := testRRs(t, testSOA(1))[0]
	soa.Header().Name = owner
	started := make(chan struct{})
	srv := &dns.Server{PacketConn: pc, NotifyStartedFunc: func() { close(started) },
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
			m := new(dns.Msg)
			m.SetReply(r)
			m.Authoritative = aa
			m.Answer = []dns.RR{soa}
			_ = w.WriteMsg(m)
		})}
	go func() { _ = srv.ActivateAndServe() }()
	<-started
	t.Cleanup(func() { _ = srv.Shutdown() })
	return PeerConf{Addr: pc.LocalAddr().String()}
}

func probe(t *testing.T, pr Probe) ProbeResult {
	t.Helper()
	res, err := ProbeSOA(context.Background(), pr)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func TestProbeWithoutSecurity(t *testing.T) {
	res := probe(t, Probe{Zone: testZone, Upstreams: []PeerConf{soaUpstream(t, testZone)}, Timeout: time.Second})
	if res.SOA == nil {
		t.Errorf("no SOA: %v", res.LastErr)
	}
}

func TestProbeWithoutTimeout(t *testing.T) {
	res := probe(t, Probe{Zone: testZone, Upstreams: []PeerConf{soaUpstream(t, testZone)}, Security: &Keys{}})
	if res.SOA == nil {
		t.Errorf("no SOA: %v", res.LastErr)
	}
}

// Another zone's SOA says nothing about this one.
func TestProbeChecksTheSOAOwner(t *testing.T) {
	other := soaUpstream(t, "other.")
	res := probe(t, Probe{Zone: testZone, Upstreams: []PeerConf{other}, Security: &Keys{}, Timeout: time.Second})
	if res.SOA != nil || len(res.Unusable) != 1 {
		t.Errorf("SOA of another zone: %v, unusable %v", res.SOA, res.Unusable)
	}
	good := soaUpstream(t, "EXAMPLE.")
	res = probe(t, Probe{Zone: testZone, Upstreams: []PeerConf{other, good}, Security: &Keys{}, Timeout: time.Second})
	if res.SOA == nil || res.Peer.Addr != good.Addr {
		t.Errorf("the next upstream was not asked: %v from %s", res.SOA, res.Peer.Addr)
	}
}

// An SOA without AA is not from a server that holds the zone (a cache, or a
// primary that lost it): it is passed over, and the next upstream is asked.
func TestProbeRequiresAA(t *testing.T) {
	cached := soaUpstreamAA(t, testZone, false)
	res := probe(t, Probe{Zone: testZone, Upstreams: []PeerConf{cached}, Security: &Keys{}, Timeout: time.Second})
	if res.SOA != nil || !res.Answered || len(res.Unusable) != 1 || !errors.Is(res.Unusable[0].Err, errNotAuthoritative) {
		t.Errorf("SOA without AA: %v, answered %v, unusable %v", res.SOA, res.Answered, res.Unusable)
	}
	good := soaUpstream(t, testZone)
	res = probe(t, Probe{Zone: testZone, Upstreams: []PeerConf{cached, good}, Security: &Keys{}, Timeout: time.Second})
	if res.SOA == nil || res.Peer.Addr != good.Addr {
		t.Errorf("the next upstream was not asked: %v from %s", res.SOA, res.Peer.Addr)
	}
}

// A cancelled round is an error, also when no upstream could be asked.
func TestProbeCancelledWithNothingToAsk(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for what, upstreams := range map[string][]PeerConf{
		"no upstreams":            nil,
		"a key that is not there": {{Addr: "127.0.0.1:1", Key: "gone."}},
	} {
		_, err := ProbeSOA(ctx, Probe{Zone: testZone, Upstreams: upstreams, Security: &Keys{}, Timeout: time.Second})
		if !errors.Is(err, context.Canceled) {
			t.Errorf("%s: %v, want context.Canceled", what, err)
		}
	}
}

type dotSecurity struct{ *Keys }

func (dotSecurity) ClientTLSConfigForPeer(PeerConf) (*tls.Config, error) { return &tls.Config{}, nil }

// Each attempt binds its source to a fresh copy of the client.
func TestProbeRetryStartsFromTheSameClient(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	up := PeerConf{Addr: l.Addr().String(), Transport: TransportDoT}
	l.Close() // nothing listens there
	var networks []string
	probe(t, Probe{Zone: testZone, Upstreams: []PeerConf{up}, Security: dotSecurity{&Keys{}},
		Sources: []string{"127.0.0.1"}, Timeout: time.Second, Retries: 2,
		Unanswered: func(network string, _ error, _ bool) bool {
			networks = append(networks, network)
			return true
		}})
	if want := []string{"tcp4-tls", "tcp4-tls", "tcp4-tls"}; !slices.Equal(networks, want) {
		t.Errorf("networks %v, want %v", networks, want)
	}
}

// The lookup of a hostname upstream for the source to bind is part of the
// attempt, and ends with it.
func TestProbeSourceLookupIsWithinTheTimeout(t *testing.T) {
	prev := net.DefaultResolver
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}}
	t.Cleanup(func() { net.DefaultResolver = prev })

	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	start := time.Now()
	_, _ = ProbeSOA(ctx, Probe{Zone: testZone, Upstreams: []PeerConf{{Addr: "upstream.invalid:53"}}, Security: &Keys{},
		Sources: []string{"127.0.0.1"}, Timeout: 200 * time.Millisecond})
	if took := time.Since(start); took > 2*time.Second {
		t.Errorf("an attempt with a timeout of 200ms took %v", took)
	}
}

// The reply to a signed query says nothing unless it is signed with the key
// asked for.
func TestProbeRequiresASignedReply(t *testing.T) {
	const name = "probe-test."
	key := Key{Algorithm: dns.HmacSHA256, Secret: "c2VjcmV0c2VjcmV0c2VjcmV0c2VjcmV0c2VjcmV0c2U="}
	keys := new(Keys)
	if err := keys.Set(name, key); err != nil {
		t.Fatal(err)
	}
	soa := testRRs(t, testSOA(1))[0]
	primary := func(signs bool) PeerConf {
		pc, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		started := make(chan struct{})
		srv := &dns.Server{PacketConn: pc, NotifyStartedFunc: func() { close(started) },
			Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
				m := new(dns.Msg)
				m.SetReply(r)
				m.Authoritative = true
				m.Answer = []dns.RR{soa}
				if tsig := r.IsTsig(); signs && tsig != nil {
					m.SetTsig(tsig.Hdr.Name, tsig.Algorithm, TsigFudge, time.Now().Unix())
				}
				_ = w.WriteMsg(m)
			})}
		if signs {
			srv.TsigSecret = map[string]string{name: key.Secret}
		}
		go func() { _ = srv.ActivateAndServe() }()
		<-started
		t.Cleanup(func() { _ = srv.Shutdown() })
		return PeerConf{Addr: pc.LocalAddr().String(), Key: name}
	}
	silent, signing := primary(false), primary(true)

	res := probe(t, Probe{Zone: testZone, Upstreams: []PeerConf{silent}, Security: keys, Timeout: time.Second})
	if res.SOA != nil || res.Answered || len(res.Failures) != 1 {
		t.Errorf("an unsigned reply: SOA %v, answered %v, failures %v", res.SOA, res.Answered, res.Failures)
	}
	res = probe(t, Probe{Zone: testZone, Upstreams: []PeerConf{silent, signing}, Security: keys, Timeout: time.Second})
	if res.SOA == nil || res.Peer.Addr != signing.Addr {
		t.Errorf("the signed reply: SOA %v from %q, err %v", res.SOA, res.Peer.Addr, res.LastErr)
	}
}

// noTLS is a Security with no TLS settings for anybody.
type noTLS struct{ *Keys }

func (noTLS) ClientTLSConfigForPeer(PeerConf) (*tls.Config, error) { return nil, nil }

// A DoT peer is reached over TLS or not at all.
func TestDoTPeerIsNotReachedInPlaintext(t *testing.T) {
	security := noTLS{new(Keys)}
	up := soaUpstream(t, testZone) // plain UDP
	up.Transport = TransportDoT
	res := probe(t, Probe{Zone: testZone, Upstreams: []PeerConf{up}, Security: security, Timeout: time.Second})
	if res.SOA != nil || len(res.Failures) != 1 {
		t.Errorf("probed in plaintext: SOA %v, failures %v", res.SOA, res.Failures)
	}

	zone := testRRs(t, testSOA(1), "example. 60 IN NS ns.example.", testSOA(1))
	up = tcpUpstream(t, func(w dns.ResponseWriter, r *dns.Msg) { // plain TCP
		m := new(dns.Msg)
		m.SetReply(r)
		m.Authoritative = true
		m.Answer = zone
		_ = w.WriteMsg(m)
	})
	up.Transport = TransportDoT
	if _, _, err := (&Zone{ZoneName: testZone}).AxfrIn(context.Background(), up, Inbound{Security: security}); err == nil {
		t.Error("transferred in plaintext")
	}
}

// An IPv6 address without a port may be written in brackets.
func TestBracketedAddressGetsTheDefaultPort(t *testing.T) {
	res := probe(t, Probe{Zone: testZone, Upstreams: []PeerConf{{Addr: "[2001:db8::1]"}}, Timeout: 100 * time.Millisecond})
	if len(res.Tried) != 1 || res.Tried[0] != "[2001:db8::1]:53" {
		t.Errorf("probed %q", res.Tried)
	}
	z, err := NewServer(ServerConfig{}).AddZone(ZoneConfig{Name: testZone,
		Upstreams: []PeerConf{{Addr: "[2001:db8::1]"}}, Notify: []PeerConf{{Addr: "[2001:db8::2]"}}})
	if err != nil {
		t.Fatal(err)
	}
	if up, down := z.Upstreams[0].Addr, z.Notify[0].Addr; up != "[2001:db8::1]:53" || down != "[2001:db8::2]:53" {
		t.Errorf("upstream %q, downstream %q", up, down)
	}
}

// Binding a client a second time leaves it a network the library can dial.
func TestBindClientSrcTwice(t *testing.T) {
	c := &dns.Client{Net: "tcp-tls"}
	for range 2 {
		if src := BindClientSrc(context.Background(), c, "192.0.2.1:853", []string{"127.0.0.1"}); src == nil || c.Net != "tcp4-tls" {
			t.Fatalf("source %v, network %q", src, c.Net)
		}
	}
}

// A key whose algorithm changes while an earlier upstream is waited for is used
// as it is when the message is signed.
func TestProbeSignsWithTheKeyAsItIs(t *testing.T) {
	const name, secret = "probe-test.", "c2VjcmV0c2VjcmV0c2VjcmV0c2VjcmV0c2VjcmV0c2U="
	keys := new(Keys)
	if err := keys.Set(name, Key{Algorithm: dns.HmacSHA256, Secret: secret}); err != nil {
		t.Fatal(err)
	}
	soa := testRRs(t, testSOA(1))[0]
	primary := func(h dns.HandlerFunc) PeerConf {
		pc, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		started := make(chan struct{})
		srv := &dns.Server{PacketConn: pc, NotifyStartedFunc: func() { close(started) },
			Handler: h, TsigSecret: map[string]string{name: secret}}
		go func() { _ = srv.ActivateAndServe() }()
		<-started
		t.Cleanup(func() { _ = srv.Shutdown() })
		return PeerConf{Addr: pc.LocalAddr().String(), Key: name}
	}
	silent := primary(func(dns.ResponseWriter, *dns.Msg) {
		if err := keys.Set(name, Key{Algorithm: dns.HmacSHA512, Secret: secret}); err != nil {
			t.Error(err)
		}
	})
	signing := primary(func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		m.Authoritative = true
		m.Answer = []dns.RR{soa}
		if tsig := r.IsTsig(); tsig != nil {
			m.SetTsig(tsig.Hdr.Name, tsig.Algorithm, TsigFudge, time.Now().Unix())
		}
		_ = w.WriteMsg(m)
	})
	res := probe(t, Probe{Zone: testZone, Upstreams: []PeerConf{silent, signing}, Security: keys, Timeout: 300 * time.Millisecond})
	if res.SOA == nil {
		t.Errorf("no SOA: %v", res.LastErr)
	}
}
