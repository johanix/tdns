package tdns

import (
	"context"
	"errors"
	"io"
	"log"
	"net"
	"reflect"
	"strings"
	"testing"
	"time"

	cache "github.com/johanix/tdns/v2/cache"
	core "github.com/johanix/tdns/v2/core"
	edns0 "github.com/johanix/tdns/v2/edns0"
	"github.com/miekg/dns"
)

func TestSelectChildBootstrapMethod(t *testing.T) {
	tests := []struct {
		name    string
		adv     []string
		present bool
		willing []string
		want    string
		wantErr string
	}{
		{
			name:    "no SVCB falls back to child strongest",
			willing: []string{"at-apex", "via-ns"},
			want:    "at-apex",
		},
		{
			name:    "unsigned parent vs default child is empty",
			adv:     []string{"unsigned", "manual"},
			present: true,
			willing: []string{"at-apex", "via-ns"},
			wantErr: "no overlapping",
		},
		{
			name:    "unsigned parent with opted-in child",
			adv:     []string{"unsigned", "manual"},
			present: true,
			willing: []string{"at-apex", "unsigned"},
			want:    "unsigned",
		},
		{
			name:    "prefer at-apex over via-ns over unsigned",
			adv:     []string{"unsigned", "via-ns", "at-apex"},
			present: true,
			willing: []string{"unsigned", "via-ns", "at-apex"},
			want:    "at-apex",
		},
		{
			name:    "manual only",
			adv:     []string{"manual"},
			present: true,
			willing: []string{"at-apex", "manual"},
			want:    "manual",
		},
		{
			// The child's part of manual is the bootstrap UPDATE alone, so a
			// parent that advertises nothing else gets it.
			name:    "manual only, child list leaves manual out",
			adv:     []string{"manual"},
			present: true,
			willing: []string{"at-apex", "via-ns"},
			want:    "manual",
		},
		{
			name:    "manual only, empty child list still refuses",
			adv:     []string{"manual"},
			present: true,
			willing: []string{},
			wantErr: "no overlapping",
		},
		{
			name:    "empty child list refuses",
			willing: []string{},
			wantErr: "no SIG(0) bootstrap method configured",
		},
		{
			name:    "present empty advertisement refuses",
			adv:     []string{},
			present: true,
			willing: []string{"at-apex"},
			wantErr: "no overlapping",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := selectChildBootstrapMethod(tc.adv, tc.present, tc.willing)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("err=%v, want %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestChildBootstrapMethodsProxyDropsViaNs(t *testing.T) {
	var ps ParentSyncConf
	ps.Update.Bootstrap.Methods = []string{"at-apex", "via-ns", "unsigned"}
	if err := SetDelegationSyncConfig(ChildSyncConf{}, ps); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = SetDelegationSyncConfig(ChildSyncConf{}, ParentSyncConf{}) })

	if got := childBootstrapMethods(false, true); !reflect.DeepEqual(got, []string{"at-apex", "via-ns", "unsigned"}) {
		t.Fatalf("auth with a signal target: %v", got)
	}
	if got := childBootstrapMethods(false, false); !reflect.DeepEqual(got, []string{"at-apex", "unsigned"}) {
		t.Fatalf("auth without a signal target: %v", got)
	}
	if got := childBootstrapMethods(true, true); !reflect.DeepEqual(got, []string{"at-apex", "unsigned"}) {
		t.Fatalf("proxy: %v", got)
	}
}

func TestZoneChildBootstrapMethodsUsesProxyOption(t *testing.T) {
	var ps ParentSyncConf
	ps.Update.Bootstrap.Methods = []string{"at-apex", "via-ns"}
	if err := SetDelegationSyncConfig(ChildSyncConf{}, ps); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = SetDelegationSyncConfig(ChildSyncConf{}, ParentSyncConf{}) })

	// signalTarget gives the zone an in-bailiwick NS (ns.<zone>), so the
	// zone itself -- primary here -- owns the _signal name: via-ns is satisfiable.
	auth, _ := signalTarget("auth.example.", nil)
	auth.Options[OptParentSync] = true
	proxy, _ := signalTarget("proxy.example.", nil)
	proxy.Options[OptParentSyncProxy] = true
	registerZones(t, auth, proxy)

	if got := auth.zoneChildBootstrapMethods(); !reflect.DeepEqual(got, []string{"at-apex", "via-ns"}) {
		t.Fatalf("auth zone: %v", got)
	}
	// A proxy never offers via-ns, even when the signal name would be local.
	if got := proxy.zoneChildBootstrapMethods(); !reflect.DeepEqual(got, []string{"at-apex"}) {
		t.Fatalf("proxy zone: %v", got)
	}
}

// via-ns is in the omit-default, but a zone only offers it when this server
// can publish the KEY at one of its NS signal names (D-6).
func TestZoneChildBootstrapMethodsRequiresSignalTarget(t *testing.T) {
	if err := SetDelegationSyncConfig(ChildSyncConf{}, ParentSyncConf{}); err != nil { // omit -> default list
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = SetDelegationSyncConfig(ChildSyncConf{}, ParentSyncConf{}) })

	local, _ := signalTarget("local.example.", nil)
	local.Options[OptParentSync] = true
	away := newMapZone("away.example.", Primary, map[string][]dns.RR{
		"away.example.": {
			mustRR(t, "away.example. 3600 IN SOA ns.elsewhere.net. h.away.example. 1 3600 600 604800 300"),
			mustRR(t, "away.example. 3600 IN NS ns.elsewhere.net."),
		},
	})
	away.Options[OptParentSync] = true
	registerZones(t, local, away)

	if got := local.zoneChildBootstrapMethods(); !reflect.DeepEqual(got, []string{"at-apex", "via-ns"}) {
		t.Fatalf("local signal target: %v", got)
	}
	if got := away.zoneChildBootstrapMethods(); !reflect.DeepEqual(got, []string{"at-apex"}) {
		t.Fatalf("no local signal target: %v (via-ns must be dropped)", got)
	}
}

// classifyAdvertisementLookup: a failed lookup is errBootstrapAdvertisementLookup
// (retryable), an empty answer -- the IMR's NXDOMAIN/NODATA shape -- is "nothing
// published", which is the case for most parents today and must not fail.
func TestClassifyAdvertisementLookup(t *testing.T) {
	svcb := mustBootstrapSVCB(t, "updates.example.", updateReceiverTransports{}, "at-apex")
	cases := []struct {
		name    string
		resp    *ImrResponse
		err     error
		wantRRs int
		wantErr bool
	}{
		{"transport error", nil, errors.New("timeout"), 0, true},
		{"nil response", nil, nil, 0, true},
		{"resolver failure", &ImrResponse{Error: true, ErrorMsg: "failed to resolve"}, nil, 0, true},
		{"NXDOMAIN or NODATA is absent, not failed", &ImrResponse{Msg: "NXDOMAIN (negative response type 3)"}, nil, 0, false},
		{"published", &ImrResponse{RRset: &core.RRset{RRs: []dns.RR{svcb}}}, nil, 1, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			rrs, err := classifyAdvertisementLookup("updates.example.", c.resp, c.err)
			if c.wantErr {
				if !errors.Is(err, errBootstrapAdvertisementLookup) {
					t.Fatalf("err = %v, want errBootstrapAdvertisementLookup", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if len(rrs) != c.wantRRs {
				t.Fatalf("rrs = %d, want %d", len(rrs), c.wantRRs)
			}
		})
	}
}

func TestBootstrapAdvertisementUsable(t *testing.T) {
	cases := []struct {
		dsync, svcb, insecure, want bool
	}{
		{true, true, false, true},
		{true, false, false, false},
		{false, true, false, false},
		{false, false, false, false},
		{false, false, true, true},
		{true, false, true, true},
	}
	for _, c := range cases {
		if got := bootstrapAdvertisementUsable(c.dsync, c.svcb, c.insecure); got != c.want {
			t.Errorf("usable(dsync=%v svcb=%v insecure=%v) = %v, want %v", c.dsync, c.svcb, c.insecure, got, c.want)
		}
	}
}

// The parent's SVCB bootstrap advertisement is parent-derived input the child
// acts on (D-7 rider): it counts only when both the DSYNC that named the
// target and the SVCB itself DNSSEC-validated, or under allow-insecure.
// Otherwise it is treated as absent, so the child falls back to its own list
// rather than being steered by a forged advertisement.
func TestAdvertisedBootstrapMethodsRequiresAuthentication(t *testing.T) {
	const target = "updates.parent.example."
	imr := newTestImr(t)
	svcb := mustBootstrapSVCB(t, target, updateReceiverTransports{}, "at-apex", "manual")
	imr.Cache.Set(target, dns.TypeSVCB, &cache.CachedRRset{
		Name: target, RRtype: dns.TypeSVCB,
		RRset:   &core.RRset{Name: target, RRtype: dns.TypeSVCB, RRs: []dns.RR{svcb}},
		Context: cache.ContextAnswer,
		State:   cache.ValidationStateSecure,
	})
	ctx := context.Background()

	got, present, err := advertisedBootstrapMethods(ctx, imr, &DsyncTarget{Name: target, Validated: true}, false)
	if err != nil || !present || !reflect.DeepEqual(got, []string{"at-apex", "manual"}) {
		t.Fatalf("validated: got %v present=%v err=%v", got, present, err)
	}
	if _, present, err := advertisedBootstrapMethods(ctx, imr, &DsyncTarget{Name: target, Validated: false}, false); present || err != nil {
		t.Fatalf("unvalidated DSYNC: advertisement must be ignored, not failed (present=%v err=%v)", present, err)
	}
	got, present, err = advertisedBootstrapMethods(ctx, imr, &DsyncTarget{Name: target, Validated: false}, true)
	if err != nil || !present || !reflect.DeepEqual(got, []string{"at-apex", "manual"}) {
		t.Fatalf("unvalidated DSYNC under allow-insecure: got %v present=%v err=%v", got, present, err)
	}
	if _, present, err := advertisedBootstrapMethods(ctx, imr, nil, true); present || err != nil {
		t.Fatal("nil target must be absent")
	}

	// The SVCB itself unvalidated (an unsigned parent zone), DSYNC validated:
	// ignored in strict mode, honoured under allow-insecure. The validator
	// answers from the seeded cache entry, so this runs without a network.
	unsigned := mustBootstrapSVCB(t, target, updateReceiverTransports{}, "unsigned", "manual")
	imr.Cache.Set(target, dns.TypeSVCB, &cache.CachedRRset{
		Name: target, RRtype: dns.TypeSVCB,
		RRset:   &core.RRset{Name: target, RRtype: dns.TypeSVCB, RRs: []dns.RR{unsigned}},
		Context: cache.ContextAnswer,
		State:   cache.ValidationStateInsecure,
	})
	if _, present, err := advertisedBootstrapMethods(ctx, imr, &DsyncTarget{Name: target, Validated: true}, false); present || err != nil {
		t.Fatalf("unvalidated SVCB, strict: advertisement must be ignored, not failed (present=%v err=%v)", present, err)
	}
	got, present, err = advertisedBootstrapMethods(ctx, imr, &DsyncTarget{Name: target, Validated: true}, true)
	if err != nil || !present || !reflect.DeepEqual(got, []string{"unsigned", "manual"}) {
		t.Fatalf("unvalidated SVCB under allow-insecure: got %v present=%v err=%v", got, present, err)
	}

	// Bogus -- a chain that exists and failed -- is never honoured, not
	// even under allow-insecure, whether it is the SVCB or the DSYNC.
	imr.Cache.Set(target, dns.TypeSVCB, &cache.CachedRRset{
		Name: target, RRtype: dns.TypeSVCB,
		RRset:   &core.RRset{Name: target, RRtype: dns.TypeSVCB, RRs: []dns.RR{unsigned}},
		Context: cache.ContextAnswer,
		State:   cache.ValidationStateBogus,
	})
	if _, present, err := advertisedBootstrapMethods(ctx, imr, &DsyncTarget{Name: target, Validated: true}, true); present || err != nil {
		t.Fatalf("bogus SVCB under allow-insecure: advertisement must be ignored, not failed (present=%v err=%v)", present, err)
	}
	imr.Cache.Set(target, dns.TypeSVCB, &cache.CachedRRset{
		Name: target, RRtype: dns.TypeSVCB,
		RRset:   &core.RRset{Name: target, RRtype: dns.TypeSVCB, RRs: []dns.RR{svcb}},
		Context: cache.ContextAnswer,
		State:   cache.ValidationStateSecure,
	})
	if _, present, err := advertisedBootstrapMethods(ctx, imr, &DsyncTarget{Name: target, Validated: false, Bogus: true}, true); present || err != nil {
		t.Fatalf("bogus DSYNC under allow-insecure: advertisement must be ignored, not failed (present=%v err=%v)", present, err)
	}
}

// seedSVCB puts rrs in imr's cache as the SVCB RRset at target, DNSSEC-secure.
func seedSVCB(imr *Imr, target string, rrs ...dns.RR) {
	imr.Cache.Set(target, dns.TypeSVCB, &cache.CachedRRset{
		Name: target, RRtype: dns.TypeSVCB,
		RRset:      &core.RRset{Name: target, Class: dns.ClassINET, RRtype: dns.TypeSVCB, RRs: rrs},
		Context:    cache.ContextAnswer,
		State:      cache.ValidationStateSecure,
		Ttl:        3600,
		Expiration: time.Now().Add(time.Hour),
	})
}

// The child reads the advertisement only from a record in ServiceMode with
// TargetName "." (draft-ietf-dnsop-delegation-mgmt-via-ddns-03 §"Publishing
// Supported Bootstrap Methods"). One in AliasMode, or with another
// TargetName, is ignored: with nothing else there, the child falls back to
// its own list, as for a parent that publishes no SVCB. A malformed RRset is
// rejected the same way, and methods the child does not know are dropped.
func TestAdvertisedBootstrapMethodsReadsOnlyServiceModeAtTheTarget(t *testing.T) {
	const target = "updates.parent.example."
	ctx := context.Background()
	dsync := &DsyncTarget{Name: target, Validated: true}

	for _, tc := range []struct {
		name    string
		rrs     []dns.RR
		want    []string
		present bool
	}{
		{"AliasMode is ignored", []dns.RR{svcbRR(target, 0, ".", []byte{4})}, nil, false},
		{"another TargetName is ignored", []dns.RR{svcbRR(target, 1, "receiver.example.net.", []byte{4})}, nil, false},
		{"ServiceMode beside them is read", []dns.RR{
			svcbRR(target, 0, ".", []byte{4}),
			svcbRR(target, 1, ".", []byte{1, 2}),
			svcbRR(target, 1, "receiver.example.net.", []byte{3}),
		}, []string{"at-apex", "via-ns"}, true},
		{"a malformed RRset is rejected", []dns.RR{svcbRR(target, 1, ".", []byte{1, 1})}, nil, false},
		{"the old ASCII encoding is rejected", []dns.RR{svcbRR(target, 1, ".", []byte("at-apex,at-ns"))}, nil, false},
		{"no bootstrap SvcParam announces no methods",
			[]dns.RR{svcbRR(target, 1, ".", nil, &dns.SVCBAlpn{Alpn: []string{"dot"}})}, nil, false},
		{"unknown methods are ignored", []dns.RR{svcbRR(target, 1, ".", []byte{77, 4, 200},
			&dns.SVCBAlpn{Alpn: []string{"dot", "doq"}}, &dns.SVCBPort{Port: 8853})}, []string{"manual"}, true},
		{"only unknown methods: present, nothing to act on", []dns.RR{svcbRR(target, 1, ".", []byte{77})}, []string{}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			imr := newTestImr(t)
			seedSVCB(imr, target, tc.rrs...)
			got, present, err := advertisedBootstrapMethods(ctx, imr, dsync, false)
			if err != nil {
				t.Fatalf("err = %v; what is published is never a lookup failure", err)
			}
			if present != tc.present || (tc.present && !reflect.DeepEqual(got, tc.want)) {
				t.Fatalf("got %v present=%v, want %v present=%v", got, present, tc.want, tc.present)
			}
		})
	}
}

// startUpdateRecorder is a parent's UPDATE Receiver that answers every
// message with rcode and hands it to the test.
func startUpdateRecorder(t *testing.T, rcode int) (string, <-chan *dns.Msg) {
	t.Helper()
	got := make(chan *dns.Msg, 4)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp: %v", err)
	}
	srv := &dns.Server{
		Listener:      ln,
		Net:           "tcp",
		MsgAcceptFunc: MsgAcceptFunc,
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
			select {
			case got <- r.Copy():
			default:
			}
			m := new(dns.Msg)
			m.SetReply(r)
			m.Rcode = rcode
			edns0.EnsureResponseOPT(m, r, dns.DefaultMsgSize)
			_ = w.WriteMsg(m)
		}),
	}
	started := make(chan struct{})
	srv.NotifyStartedFunc = func() { close(started) }
	go func() { _ = srv.ActivateAndServe() }()
	t.Cleanup(func() { _ = srv.Shutdown() })
	<-started
	return ln.Addr().String(), got
}

// A parent whose policy is manual advertises manual alone. The child still
// sends the bootstrap UPDATE -- it is what puts the key in the parent's
// queue for its operator to trust (§"Bootstrapping the Child's Key", §"Manual
// Bootstrap") -- even when its own list leaves manual out, and the parent's
// NOERROR ends the bootstrap like any other.
func TestAChildBootstrapsWithAManualOnlyParent(t *testing.T) {
	const child, parent = "manual.parent.example.", "parent.example."
	const updTarget = "upd." + parent
	kdb := newTestKeyDB(t)
	zd := &ZoneData{ZoneName: child, KeyDB: kdb, Logger: log.New(io.Discard, "", 0)}
	zd.SetParent(parent)
	if _, err := kdb.Sig0KeyMgmt(nil, KeystorePost{Command: "sig0-mgmt", SubCommand: "generate", Zone: child,
		Keyname: child, Algorithm: dns.ED25519, State: Sig0StateActive, Creator: "test"}); err != nil {
		t.Fatalf("the zone's SIG(0) key: %v", err)
	}

	addr, received := startUpdateRecorder(t, dns.RcodeSuccess)
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	imr := cacheOnlyImr(t, map[string][]string{"manual._dsync." + parent: {"ANY UPDATE " + port + " " + updTarget}},
		map[string]string{updTarget: "127.0.0.1"})
	seedSVCB(imr, updTarget, mustBootstrapSVCB(t, updTarget, updateReceiverTransports{}, "manual"))
	// The receiver publishes no KEY: a settled answer, and its NOERROR is
	// acted on unauthenticated.
	imr.Cache.Set(updTarget, dns.TypeKEY, &cache.CachedRRset{Name: updTarget, RRtype: dns.TypeKEY,
		Context: cache.ContextNoErrNoAns, State: cache.ValidationStateSecure, Ttl: 3600, Expiration: time.Now().Add(time.Hour)})
	prev := Globals.ImrEngine
	Globals.ImrEngine = imr
	t.Cleanup(func() { Globals.ImrEngine = prev })

	_, ur, err := zd.bootstrapSig0KeyWithParent(context.Background(), dns.ED25519, []string{"at-apex", "via-ns"}, false)
	if err != nil {
		t.Fatalf("the bootstrap returned %v; against a manual-only parent it must still be sent", err)
	}
	if ur.Rcode != dns.RcodeSuccess || !bootstrapAccepted(ur, err) {
		t.Fatalf("rcode %s, want the parent's NOERROR", dns.RcodeToString[ur.Rcode])
	}
	var msg *dns.Msg
	select {
	case msg = <-received:
	case <-time.After(5 * time.Second):
		t.Fatal("the parent received no bootstrap UPDATE")
	}
	if msg.Opcode != dns.OpcodeUpdate {
		t.Fatalf("opcode %s, want UPDATE", dns.OpcodeToString[msg.Opcode])
	}
	var del, add bool
	for _, rr := range msg.Ns {
		if rr.Header().Rrtype != dns.TypeKEY && !(rr.Header().Rrtype == dns.TypeANY && rr.Header().Class == dns.ClassANY) {
			continue
		}
		switch rr.Header().Class {
		case dns.ClassANY:
			del = true
		case dns.ClassINET:
			add = true
		}
	}
	if !del || !add {
		t.Fatalf("the UPDATE is not the bootstrap ceremony (DEL ANY KEY + ADD KEY): %v", msg.Ns)
	}
	var signed bool
	for _, rr := range msg.Extra {
		if _, ok := rr.(*dns.SIG); ok {
			signed = true
		}
	}
	if !signed {
		t.Fatal("the bootstrap UPDATE is not SIG(0)-signed")
	}
}
