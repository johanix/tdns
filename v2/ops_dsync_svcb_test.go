package tdns

import (
	"bytes"
	"context"
	"testing"

	"github.com/miekg/dns"
)

func TestExpandDsyncTemplateRoot(t *testing.T) {
	if got := expandDsyncTemplate("updates.{ZONENAME}", "."); got != "updates.root." {
		t.Fatalf("root expansion = %q", got)
	}
	if got := expandDsyncTemplate("updates.{ZONENAME}", "example."); got != "updates.example." {
		t.Fatalf("zone expansion = %q", got)
	}
	if got := expandDsyncTemplate("", "example."); got != "" {
		t.Fatalf("empty template = %q", got)
	}
}

// mustBootstrapSVCB is the bootstrap SVCB at target announcing methods and
// the transports tr.
func mustBootstrapSVCB(t *testing.T, target string, tr updateReceiverTransports, methods ...string) *dns.SVCB {
	t.Helper()
	svcb, err := newBootstrapSVCB(target, methods, tr, 7200)
	if err != nil {
		t.Fatalf("newBootstrapSVCB(%v): %v", methods, err)
	}
	return svcb
}

// publishedBootstrapMethods is the bootstrap value of rr as tdns shows it,
// "" when rr carries none or a malformed one.
func publishedBootstrapMethods(rr dns.RR) string {
	svcb, ok := rr.(*dns.SVCB)
	if !ok {
		return ""
	}
	data, ok := bootstrapSVCBValue(svcb)
	if !ok {
		return ""
	}
	methods, err := decodeBootstrapMethods(data)
	if err != nil {
		return ""
	}
	return formatBootstrapMethods(methods)
}

// The bootstrap SVCB carries a SvcParam, so it MUST be in ServiceMode.
//
// In AliasMode (SvcPriority 0) this record would say two wrong things at once:
// a TargetName of "." means the service does not exist (RFC 9460 §2.5.1), and
// recipients MUST ignore any SvcParams present (§2.4.2) -- so the bootstrap
// signal the record exists to carry is both contradicted and discarded. In
// ServiceMode a "." target denotes the owner name itself (§2.5.2), and
// draft-ietf-dnsop-delegation-mgmt-via-ddns-03 requires exactly that.
//
// The operational half is sharper than the semantic one: BIND 9.18 refuses an
// AliasMode SVCB carrying SvcParams outright, and reports it as "extra input
// data" against the whole message -- so one such record makes a zone
// untransferable for those clients, with nothing in the error naming the
// record. Observed against a live 9.18.24.
func TestBootstrapSVCBIsServiceMode(t *testing.T) {
	svcb := mustBootstrapSVCB(t, "updates.example.", updateReceiverTransports{}, "at-apex", "manual")

	if svcb.Priority == 0 {
		t.Fatal("bootstrap SVCB is in AliasMode (SvcPriority 0) while carrying a SvcParam; " +
			"conforming recipients must ignore the param and BIND 9.18 refuses the record")
	}
	if svcb.Target != "." {
		t.Fatalf("Target = %q, want \".\" (the owner name, per RFC 9460 §2.5.2)", svcb.Target)
	}
	data, ok := bootstrapSVCBValue(svcb)
	if !ok {
		t.Fatalf("no bootstrap SvcParam in %s", svcb)
	}
	if !bytes.Equal(data, []byte{1, 4}) {
		t.Fatalf("bootstrap value = %v, want [1 4] (at-apex, manual: one octet per method)", data)
	}

	// And the whole point: every rdata byte is accounted for by the parse, so
	// a strict receiver has nothing left over to complain about.
	msg := new(dns.Msg)
	msg.Answer = []dns.RR{svcb}
	wire, err := msg.Pack()
	if err != nil {
		t.Fatalf("Pack: %v", err)
	}
	rr, off, err := dns.UnpackRR(wire, 12)
	if err != nil {
		t.Fatalf("UnpackRR: %v", err)
	}
	if off != len(wire) {
		t.Fatalf("unpack consumed %d of %d bytes; %d left over", off, len(wire), len(wire)-off)
	}
	if _, ok := rr.(*dns.SVCB); !ok {
		t.Fatalf("round-tripped to %T", rr)
	}
}

// Zone files and nsupdate text carry the private-use key in the generic form,
// so that software that knows nothing of the draft reads the same octets;
// that form parses back to the same record. With transports, the SvcParams
// print in key order, bootstrap last.
func TestBootstrapSVCBPresentationIsGeneric(t *testing.T) {
	svcb := mustBootstrapSVCB(t, "updates.example.", updateReceiverTransports{}, "at-apex", "via-ns")
	const want = `updates.example.	7200	IN	SVCB	1 . key65282="\001\002"`
	if got := svcb.String(); got != want {
		t.Fatalf("presentation\n got %s\nwant %s", got, want)
	}
	back, err := dns.NewRR(svcb.String())
	if err != nil {
		t.Fatalf("the generic form does not parse: %v", err)
	}
	if !dns.IsDuplicate(back, svcb) {
		t.Fatalf("parsed back to %s, want %s", back, svcb)
	}

	full := mustBootstrapSVCB(t, "updates.example.",
		updateReceiverTransports{Alpn: []string{"dot", "h2"}, Port: 8853, DoHPath: "/dns-query{?dns}"},
		"manual")
	const wantFull = `updates.example.	7200	IN	SVCB	1 . alpn="dot,h2" port="8853" dohpath="/dns-query{?dns}" key65282="\004"`
	if got := full.String(); got != wantFull {
		t.Fatalf("presentation\n got %s\nwant %s", got, wantFull)
	}
}

// No methods is no record: an empty bootstrap value is malformed. A method
// this version does not know is a programming error, not something to
// publish.
func TestNewBootstrapSVCBRefusesWhatItCannotWrite(t *testing.T) {
	if _, err := newBootstrapSVCB("updates.example.", nil, updateReceiverTransports{}, 7200); err == nil {
		t.Error("no methods built a record; its bootstrap value would be empty, which is malformed")
	}
	if _, err := newBootstrapSVCB("updates.example.", []string{"at-ns"}, updateReceiverTransports{}, 7200); err == nil {
		t.Error("the retired token at-ns built a record")
	}
}

func TestBootstrapSVCBReconcile(t *testing.T) {
	target := "updates.example."
	desired := mustBootstrapSVCB(t, target, updateReceiverTransports{}, "at-apex", "via-ns")

	if got := bootstrapSVCBReconcile(target, desired, nil); len(got) != 1 {
		t.Fatalf("empty existing, want one ADD, got %d", len(got))
	} else if got[0].Header().Class != dns.ClassINET || got[0].Header().Rrtype != dns.TypeSVCB {
		t.Fatalf("want IN SVCB add, got %s class %d", dns.TypeToString[got[0].Header().Rrtype], got[0].Header().Class)
	}

	match := []dns.RR{mustBootstrapSVCB(t, target, updateReceiverTransports{}, "at-apex", "via-ns")}
	if got := bootstrapSVCBReconcile(target, desired, match); got != nil {
		t.Fatalf("matching SVCB should be a no-op, got %d actions", len(got))
	}

	stale := []dns.RR{mustBootstrapSVCB(t, target, updateReceiverTransports{}, "unsigned")}
	got := bootstrapSVCBReconcile(target, desired, stale)
	if len(got) != 2 {
		t.Fatalf("policy change: want DELETE+ADD, got %d", len(got))
	}
	if got[0].Header().Class != dns.ClassANY {
		t.Fatal("first action must be ClassANY delete")
	}
	if data := publishedBootstrapMethods(got[1]); data != "at-apex,via-ns" {
		t.Fatalf("ADD data = %q, want at-apex,via-ns", data)
	}

	got = bootstrapSVCBReconcile(target, nil, stale)
	if len(got) != 1 || got[0].Header().Class != dns.ClassANY {
		t.Fatalf("nothing desired should only delete, got %d", len(got))
	}
}

// The reconcile compares the whole record, so a listener change -- an alpn
// added, a port moved, the DoH path changed -- republishes the record whose
// bootstrap methods are the same.
func TestBootstrapSVCBReconcileRepublishesOnATransportChange(t *testing.T) {
	target := "updates.example."
	dot := updateReceiverTransports{Alpn: []string{"dot"}}
	published := []dns.RR{mustBootstrapSVCB(t, target, dot, "at-apex", "via-ns")}

	for _, tc := range []struct {
		name string
		tr   updateReceiverTransports
	}{
		{"an alpn added", updateReceiverTransports{Alpn: []string{"dot", "doq"}}},
		{"no encrypted transport any more", updateReceiverTransports{}},
		{"a port", updateReceiverTransports{Alpn: []string{"dot"}, Port: 8853}},
		{"DoH with its path", updateReceiverTransports{Alpn: []string{"dot", "h2"}, DoHPath: "/dns-query{?dns}"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			desired := mustBootstrapSVCB(t, target, tc.tr, "at-apex", "via-ns")
			got := bootstrapSVCBReconcile(target, desired, published)
			if len(got) != 2 || got[0].Header().Class != dns.ClassANY {
				t.Fatalf("want DELETE+ADD, got %d actions", len(got))
			}
			if !dns.IsDuplicate(got[1], desired) {
				t.Fatalf("ADD is %s, want %s", got[1], desired)
			}
		})
	}
	if got := bootstrapSVCBReconcile(target, mustBootstrapSVCB(t, target, dot, "at-apex", "via-ns"), published); got != nil {
		t.Fatalf("the same transports must be a no-op, got %d actions", len(got))
	}
}

// A record an earlier version wrote is replaced by an ordinary publish: the
// bootstrap methods as ASCII text (a clean break: the new encoding is not
// read alongside the old one), and the AliasMode record BIND 9.18 refuses.
// The healed record then settles: rewriting on every publish would churn the
// zone and its signatures forever.
func TestBootstrapSVCBReconcileReplacesOldRecords(t *testing.T) {
	target := "updates.example."
	desired := mustBootstrapSVCB(t, target, updateReceiverTransports{}, "at-apex", "via-ns")

	ascii := mustBootstrapSVCB(t, target, updateReceiverTransports{}, "at-apex")
	ascii.Value = []dns.SVCBKeyValue{&dns.SVCBLocal{KeyCode: dns.SVCBKey(SvcbBootstrapKey), Data: []byte("at-apex,at-ns")}}
	alias := mustBootstrapSVCB(t, target, updateReceiverTransports{}, "at-apex", "via-ns")
	alias.Priority = 0

	for name, old := range map[string]*dns.SVCB{"ASCII methods": ascii, "AliasMode": alias} {
		t.Run(name, func(t *testing.T) {
			got := bootstrapSVCBReconcile(target, desired, []dns.RR{old})
			if len(got) != 2 {
				t.Fatalf("want DELETE+ADD, got %d actions", len(got))
			}
			if got[0].Header().Class != dns.ClassANY {
				t.Fatal("first action must be the ClassANY delete")
			}
			add, ok := got[1].(*dns.SVCB)
			if !ok {
				t.Fatalf("second action is %T, want *dns.SVCB", got[1])
			}
			if add.Priority == 0 || add.Target != "." {
				t.Errorf("replacement is %s, want ServiceMode with target \".\"", add.String())
			}
			if again := bootstrapSVCBReconcile(target, desired, []dns.RR{add}); again != nil {
				t.Fatalf("the replacement must be a no-op, got %d actions", len(again))
			}
		})
	}

	// A target name whose SVCB is not ours and where we publish nothing is not
	// this function's business, whatever mode it is in.
	foreign := &dns.SVCB{
		Hdr:      dns.RR_Header{Name: target, Rrtype: dns.TypeSVCB, Class: dns.ClassINET, Ttl: 7200},
		Priority: 0,
		Target:   "svc.example.",
	}
	if got := bootstrapSVCBReconcile(target, nil, []dns.RR{foreign}); got != nil {
		t.Fatalf("nothing desired and no bootstrap data published: want no actions, got %d", len(got))
	}
}

func TestPublishDsyncRRsReconcilesSVCBForExistingDSYNC(t *testing.T) {
	prevCS, prevPS := *ChildSyncConfig(), *ParentSyncConfig()
	t.Cleanup(func() { _ = SetDelegationSyncConfig(prevCS, prevPS) })
	if err := SetDelegationSyncConfig(ChildSyncConf{
		Schemes: []string{"update"},
		Update: DsyncUpdateSchemeConf{
			DsyncDnsSchemeConf: DsyncDnsSchemeConf{
				Types:     []string{"ANY"},
				Port:      53,
				Target:    "updates.{ZONENAME}",
				Addresses: []string{"192.0.2.1"},
			},
		},
	}, ParentSyncConf{}); err != nil {
		t.Fatal(err)
	}

	zone := `example. 3600 IN SOA ns.example. hostmaster.example. 1 7200 1800 604800 7200
example. 3600 IN NS ns.example.
ns.example. 3600 IN A 192.0.2.1
_dsync.example. 7200 IN DSYNC ANY UPDATE 53 updates.example.
`
	q := make(chan UpdateRequest, 1)
	zd := testZone(t, "example.", zone)
	zd.KeyDB = &KeyDB{UpdateQ: q}
	p := DefaultDelegationPolicy()
	zd.DelegationPolicy = &p

	if err := zd.PublishDsyncRRs(context.Background()); err != nil {
		t.Fatal(err)
	}
	ur := <-q
	target := DsyncUpdateTargetName("example.")
	var sawSVCB bool
	for _, rr := range ur.Actions {
		if rr.Header().Name == target && rr.Header().Rrtype == dns.TypeSVCB && rr.Header().Class == dns.ClassINET {
			sawSVCB = true
			if data := publishedBootstrapMethods(rr); data != "at-apex,via-ns" {
				t.Fatalf("SVCB data = %q", data)
			}
		}
	}
	if !sawSVCB {
		t.Fatal("already-published DSYNC must still publish the bootstrap SVCB")
	}
}

func TestPublishDsyncRRsPolicyControlsSVCB(t *testing.T) {
	prevCS, prevPS := *ChildSyncConfig(), *ParentSyncConfig()
	t.Cleanup(func() { _ = SetDelegationSyncConfig(prevCS, prevPS) })
	if err := SetDelegationSyncConfig(ChildSyncConf{
		Schemes: []string{"update"},
		Update: DsyncUpdateSchemeConf{
			DsyncDnsSchemeConf: DsyncDnsSchemeConf{
				Types:     []string{"ANY"},
				Port:      53,
				Target:    "updates.{ZONENAME}",
				Addresses: []string{"192.0.2.1"},
			},
		},
	}, ParentSyncConf{}); err != nil {
		t.Fatal(err)
	}

	publish := func(name, zone string, pol DelegationPolicy) string {
		t.Helper()
		q := make(chan UpdateRequest, 1)
		zd := testZone(t, name, zone)
		zd.KeyDB = &KeyDB{UpdateQ: q}
		zd.DelegationPolicy = &pol
		if err := zd.PublishDsyncRRs(context.Background()); err != nil {
			t.Fatal(err)
		}
		ur := <-q
		target := DsyncUpdateTargetName(name)
		for _, rr := range ur.Actions {
			if rr.Header().Name == target && rr.Header().Rrtype == dns.TypeSVCB && rr.Header().Class == dns.ClassINET {
				return publishedBootstrapMethods(rr)
			}
		}
		t.Fatalf("%s: no bootstrap SVCB in publish", name)
		return ""
	}

	zoneA := `a.example. 3600 IN SOA ns.a.example. hostmaster.a.example. 1 7200 1800 604800 7200
a.example. 3600 IN NS ns.a.example.
ns.a.example. 3600 IN A 192.0.2.1
`
	zoneB := `b.example. 3600 IN SOA ns.b.example. hostmaster.b.example. 1 7200 1800 604800 7200
b.example. 3600 IN NS ns.b.example.
ns.b.example. 3600 IN A 192.0.2.2
`
	def := DefaultDelegationPolicy()
	locked := DelegationPolicy{Name: "locked-down", Mechanisms: []string{}, RequireDnssec: true, Manual: true}
	gotA := publish("a.example.", zoneA, def)
	gotB := publish("b.example.", zoneB, locked)
	if gotA == gotB {
		t.Fatalf("different policies produced the same SVCB %q", gotA)
	}
	if gotA != "at-apex,via-ns" {
		t.Fatalf("default SVCB = %q", gotA)
	}
	if gotB != "manual" {
		t.Fatalf("locked-down SVCB = %q", gotB)
	}
}

func TestBootstrapSVCBActionsSkipsZoneApex(t *testing.T) {
	t.Cleanup(func() { _ = SetDelegationSyncConfig(ChildSyncConf{}, ParentSyncConf{}) })
	if err := SetDelegationSyncConfig(ChildSyncConf{
		Schemes: []string{"update"},
		Update: DsyncUpdateSchemeConf{
			DsyncDnsSchemeConf: DsyncDnsSchemeConf{Target: "{ZONENAME}"},
		},
	}, ParentSyncConf{}); err != nil {
		t.Fatal(err)
	}
	zd := &ZoneData{ZoneName: "example."}
	if got := zd.bootstrapSVCBActions(7200); got != nil {
		t.Fatalf("apex target must not emit SVCB actions, got %d", len(got))
	}
}

// The bootstrap SVCB announces the encrypted transports the listeners start
// with, and a zone that carries the record from before a listener change gets
// it republished; one that carries the current record gets nothing.
func TestPublishDsyncRRsAnnouncesTheListeners(t *testing.T) {
	prevCS, prevPS := *ChildSyncConfig(), *ParentSyncConfig()
	t.Cleanup(func() { _ = SetDelegationSyncConfig(prevCS, prevPS) })
	if err := SetDelegationSyncConfig(ChildSyncConf{
		Schemes: []string{"update"},
		Update: DsyncUpdateSchemeConf{
			DsyncDnsSchemeConf: DsyncDnsSchemeConf{
				Types:     []string{"ANY"},
				Port:      53,
				Target:    "updates.{ZONENAME}",
				Addresses: []string{"192.0.2.1"},
			},
		},
	}, ParentSyncConf{}); err != nil {
		t.Fatal(err)
	}
	prevTr := currentUpdateReceiverTransports()
	t.Cleanup(func() { setUpdateReceiverTransports(prevTr) })
	setUpdateReceiverTransports(deriveUpdateReceiverTransports(ListenersConf{
		Addresses:  []string{"192.0.2.1:53"},
		CertFile:   "/etc/tdns/certs/server.crt",
		KeyFile:    "/etc/tdns/certs/server.key",
		Transports: []string{"do53", "dot", "doh"},
	}))

	svcbActions := func(zone string) []dns.RR {
		t.Helper()
		q := make(chan UpdateRequest, 1)
		zd := testZone(t, "example.", zone)
		zd.KeyDB = &KeyDB{UpdateQ: q}
		p := DefaultDelegationPolicy()
		zd.DelegationPolicy = &p
		if err := zd.PublishDsyncRRs(context.Background()); err != nil {
			t.Fatal(err)
		}
		select {
		case ur := <-q:
			var out []dns.RR
			for _, rr := range ur.Actions {
				if rr.Header().Rrtype == dns.TypeSVCB {
					out = append(out, rr)
				}
			}
			return out
		default:
			return nil
		}
	}
	const head = `example. 3600 IN SOA ns.example. hostmaster.example. 1 7200 1800 604800 7200
example. 3600 IN NS ns.example.
ns.example. 3600 IN A 192.0.2.1
_dsync.example. 7200 IN DSYNC ANY UPDATE 53 updates.example.
updates.example. 7200 IN A 192.0.2.1
`
	// Published before DoT and DoH were configured: bootstrap only.
	got := svcbActions(head + `updates.example. 7200 IN SVCB 1 . key65282="\001\002"` + "\n")
	if len(got) != 2 || got[0].Header().Class != dns.ClassANY {
		t.Fatalf("a listener change must republish the record (DELETE+ADD), got %v", got)
	}
	add, ok := got[1].(*dns.SVCB)
	if !ok {
		t.Fatalf("ADD is %T", got[1])
	}
	const want = `updates.example.	7200	IN	SVCB	1 . alpn="dot,h2" dohpath="/dns-query{?dns}" key65282="\001\002"`
	if add.String() != want {
		t.Fatalf("published\n got %s\nwant %s", add, want)
	}

	// The current record: nothing to do.
	if got := svcbActions(head + add.String() + "\n"); len(got) != 0 {
		t.Fatalf("the current record was republished: %v", got)
	}
}
