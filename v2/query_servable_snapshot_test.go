package tdns

import (
	"context"
	"testing"

	edns0 "github.com/johanix/tdns/v2/edns0"
	"github.com/miekg/dns"
)

// A zone that signs its own content is answered from a snapshot only when that
// snapshot is servable: the same test the publish applies before it marks the
// zone Ready, before it notifies a downstream and before ZoneTransferOut hands
// the zone over (snapshotContentIsServableLocked). Until #1108 the query path
// asked only whether a snapshot existed, so a snapshot published before it could
// be signed -- the first load before the policy binds, the content of a refresh
// the zone cannot sign yet, a zone switched to signing -- answered clients with
// unsigned data. A DO query for an RRset got SERVFAIL (signRRsetForZone); a
// query without DO got the unsigned data.

// servableQueryZone is a signing zone that holds an unsigned published
// snapshot, the shape of a first load before its policy has bound: it publishes
// what it loaded, cannot sign it yet, and stays not Ready.
func servableQueryZone(t *testing.T) *ZoneData {
	t.Helper()
	prevApp, prevKdb := Globals.App.Type, Conf.Internal.KeyDB
	t.Cleanup(func() { Globals.App.Type, Conf.Internal.KeyDB = prevApp, prevKdb })
	Globals.App.Type = AppTypeAuth

	zd := loadIxfrTestZone(t, basicZone)
	Conf.Internal.KeyDB = makeZoneSigning(t, zd)
	zd.DnssecPolicy = nil // binding is post-Ready: this is every process start
	zd.mu.Lock()
	zd.Ready = false
	zd.mu.Unlock()
	stageAndPublish(t, zd, stageAddA(t, zd, "one.example.test.", "192.0.2.11"))

	if zd.publishedSnapshot() == nil {
		t.Fatal("precondition: the publish should have gone out unsigned, not been refused")
	}
	if snapshotApexIsSigned(zd.publishedSnapshot()) {
		t.Fatal("precondition: nothing could sign this snapshot")
	}
	return zd
}

// askDO asks DefaultQueryHandler, with or without the DO bit.
func askDO(t *testing.T, qname string, qtype uint16, do bool) *dns.Msg {
	t.Helper()
	req := new(dns.Msg)
	req.SetQuestion(qname, qtype)
	if do {
		req.SetEdns0(dns.DefaultMsgSize, true)
	}
	return askMsg(t, req)
}

func isServfailWithNothing(m *dns.Msg) bool {
	return m.Rcode == dns.RcodeServerFailure && len(m.Answer) == 0 && len(m.Ns) == 0
}

// The first load before the policy binds, asked through the whole handler.
// Every question gets SERVFAIL while the snapshot is unsigned -- a positive
// answer, the apex, a name that does not exist, a DS at a delegation -- with and
// without DO; once the policy binds and the zone is signed the same questions
// are answered, from signed data.
func TestASigningZoneAnswersNothingFromItsUnsignedFirstSnapshot(t *testing.T) {
	zd := servableQueryZone(t)
	policy := &DnssecPolicy{
		Mode:         DnssecPolicyModeKSKZSK,
		KSKAlgorithm: dns.ED25519,
		ZSKAlgorithm: dns.ED25519,
		SigValidity:  PolicySigValidity{Default: 14 * 86400, DNSKEY: 30 * 86400, DS: 14 * 86400},
	}

	questions := []struct {
		name  string
		qname string
		qtype uint16
	}{
		{"a name below the apex", "one.example.test.", dns.TypeA},
		{"the apex SOA", "example.test.", dns.TypeSOA},
		{"the apex NS", "example.test.", dns.TypeNS},
		{"a name that does not exist", "nothere.example.test.", dns.TypeA},
		{"a type the name does not have", "www.example.test.", dns.TypeAAAA},
	}
	for _, q := range questions {
		for _, do := range []bool{false, true} {
			resp := askDO(t, q.qname, q.qtype, do)
			if !isServfailWithNothing(resp) {
				t.Errorf("%s, DO=%v, unsigned snapshot: want SERVFAIL and no records, got %s with %d answer and %d authority records",
					q.name, do, dns.RcodeToString[resp.Rcode], len(resp.Answer), len(resp.Ns))
			}
		}
	}
	if zd.servesQueries() {
		t.Error("servesQueries is true for a zone whose only snapshot is unsigned")
	}

	// The bind, and the signing it enables.
	zd.DnssecPolicy = policy
	if err := signOnceAfterPolicyBind(context.Background(), zd); err != nil {
		t.Fatalf("signing after the bind: %v", err)
	}
	if !zd.Ready {
		t.Fatal("the zone did not become Ready once its policy bound and it was signed")
	}
	for _, q := range questions[:3] {
		for _, do := range []bool{false, true} {
			resp := askDO(t, q.qname, q.qtype, do)
			if resp.Rcode != dns.RcodeSuccess || len(resp.Answer) == 0 {
				t.Errorf("%s, DO=%v, signed: want an answer, got %s with %d answer records",
					q.name, do, dns.RcodeToString[resp.Rcode], len(resp.Answer))
				continue
			}
			if do && !answerHasSignature(resp) {
				t.Errorf("%s, DO=true, signed: the answer carries no RRSIG", q.name)
			}
		}
	}
	if !zd.servesQueries() {
		t.Error("servesQueries is false once the zone is signed")
	}
}

func answerHasSignature(m *dns.Msg) bool {
	for _, rr := range m.Answer {
		if _, ok := rr.(*dns.RRSIG); ok {
			return true
		}
	}
	return false
}

// A zone that was answering unsigned stops the moment it is told to sign its
// content, until the signing pass has published: the snapshot it holds is not
// one a signing zone may answer from.
func TestAZoneSwitchedToSigningAnswersNothingUntilItIsSigned(t *testing.T) {
	prevApp, prevKdb := Globals.App.Type, Conf.Internal.KeyDB
	t.Cleanup(func() { Globals.App.Type, Conf.Internal.KeyDB = prevApp, prevKdb })
	Globals.App.Type = AppTypeAuth

	zd := loadIxfrTestZone(t, basicZone)
	Conf.Internal.KeyDB = newTestKeyDB(t)

	// Not a signing zone: the unsigned snapshot is the zone, and is answered.
	if resp := askDO(t, "www.example.test.", dns.TypeA, false); resp.Rcode != dns.RcodeSuccess || len(resp.Answer) == 0 {
		t.Fatalf("an unsigned zone must answer from its unsigned snapshot, got %s with %d answer records",
			dns.RcodeToString[resp.Rcode], len(resp.Answer))
	}

	// The option flips; nothing has been signed yet.
	if zd.Options == nil {
		zd.Options = map[ZoneOption]bool{}
	}
	zd.Options[OptInlineSigning] = true
	for _, do := range []bool{false, true} {
		if resp := askDO(t, "www.example.test.", dns.TypeA, do); !isServfailWithNothing(resp) {
			t.Errorf("DO=%v, zone switched to signing, snapshot unsigned: want SERVFAIL and no records, got %s with %d answer records",
				do, dns.RcodeToString[resp.Rcode], len(resp.Answer))
		}
	}

	// And signed, it answers again.
	Conf.Internal.KeyDB = makeZoneSigning(t, zd)
	if err := signOnceAfterPolicyBind(context.Background(), zd); err != nil {
		t.Fatalf("signing: %v", err)
	}
	if resp := askDO(t, "www.example.test.", dns.TypeA, true); resp.Rcode != dns.RcodeSuccess || !answerHasSignature(resp) {
		t.Fatalf("a signed zone must answer with signatures, got %s with %d answer records",
			dns.RcodeToString[resp.Rcode], len(resp.Answer))
	}
}

const servableParentZone = `
$ORIGIN example.test.
@ IN SOA ns.example.test. hostmaster.example.test. (
	1 ; serial
	3600 ; refresh
	600 ; retry
	86400 ; expire
	60 ; minimum
)
@ IN NS ns.example.test.
ns IN A 192.0.2.1
child IN NS ns.child.example.test.
child IN DS 12345 13 2 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
ns.child IN A 192.0.2.53
alias IN CNAME www.child.example.test.
`

const servableChildZone = `
$ORIGIN child.example.test.
@ IN SOA ns.child.example.test. hostmaster.child.example.test. (
	1 ; serial
	3600 ; refresh
	600 ; retry
	86400 ; expire
	60 ; minimum
)
@ IN NS ns.child.example.test.
ns IN A 192.0.2.53
www IN A 192.0.2.60
`

// A DS at a delegation is answered from the PARENT's snapshot, by a path that
// skips the child's own guards. The parent is held to the same rule: a parent
// that signs its content and holds it unsigned gives no DS.
func TestADSIsNotAnsweredFromAnUnsignedSnapshotOfASigningParent(t *testing.T) {
	prevApp, prevKdb := Globals.App.Type, Conf.Internal.KeyDB
	t.Cleanup(func() { Globals.App.Type, Conf.Internal.KeyDB = prevApp, prevKdb })
	Globals.App.Type = AppTypeAuth

	parent := loadIxfrTestZone(t, servableParentZone)
	testSnapshotZone(t, "child.example.test.", servableChildZone)
	Conf.Internal.KeyDB = newTestKeyDB(t)

	hasDS := func(m *dns.Msg) bool {
		for _, rr := range m.Answer {
			if _, ok := rr.(*dns.DS); ok {
				return true
			}
		}
		return false
	}

	// The parent does not sign: its DS is served as it is.
	if resp := askDO(t, "child.example.test.", dns.TypeDS, false); resp.Rcode != dns.RcodeSuccess || !hasDS(resp) {
		t.Fatalf("an unsigned parent must answer the DS, got %s with %d answer records",
			dns.RcodeToString[resp.Rcode], len(resp.Answer))
	}

	// It is told to sign, and has not.
	if parent.Options == nil {
		parent.Options = map[ZoneOption]bool{}
	}
	parent.Options[OptInlineSigning] = true
	for _, do := range []bool{false, true} {
		if resp := askDO(t, "child.example.test.", dns.TypeDS, do); !isServfailWithNothing(resp) {
			t.Errorf("DO=%v, parent switched to signing, snapshot unsigned: want SERVFAIL and no records, got %s with %d answer records",
				do, dns.RcodeToString[resp.Rcode], len(resp.Answer))
		}
	}

	// Signed, it answers.
	Conf.Internal.KeyDB = makeZoneSigning(t, parent)
	if err := signOnceAfterPolicyBind(context.Background(), parent); err != nil {
		t.Fatalf("signing: %v", err)
	}
	if resp := askDO(t, "child.example.test.", dns.TypeDS, true); resp.Rcode != dns.RcodeSuccess || !hasDS(resp) || !answerHasSignature(resp) {
		t.Fatalf("a signed parent must answer the DS with its signature, got %s with %d answer records",
			dns.RcodeToString[resp.Rcode], len(resp.Answer))
	}
}

// A CNAME chain that leads into another zone hosted here reads that zone's
// snapshot, and holds it to the same rule: the chain stops at the CNAME, as it
// does for a target outside our authority, rather than hand out data from a
// zone that signs and holds it unsigned.
func TestACNAMEChainDoesNotReadAnUnsignedSnapshotOfAnotherSigningZone(t *testing.T) {
	prevApp, prevKdb := Globals.App.Type, Conf.Internal.KeyDB
	t.Cleanup(func() { Globals.App.Type, Conf.Internal.KeyDB = prevApp, prevKdb })
	Globals.App.Type = AppTypeAuth

	loadIxfrTestZone(t, servableParentZone)
	child := testSnapshotZone(t, "child.example.test.", servableChildZone)
	Conf.Internal.KeyDB = newTestKeyDB(t)

	hasA := func(m *dns.Msg) bool {
		for _, rr := range m.Answer {
			if _, ok := rr.(*dns.A); ok {
				return true
			}
		}
		return false
	}

	// The target zone does not sign: the chain is followed to the address.
	if resp := askDO(t, "alias.example.test.", dns.TypeA, false); resp.Rcode != dns.RcodeSuccess || !hasA(resp) {
		t.Fatalf("the chain into an unsigned zone must be followed, got %s with %d answer records",
			dns.RcodeToString[resp.Rcode], len(resp.Answer))
	}

	// The target zone is told to sign, and has not: the CNAME is still ours to
	// give, and the address is not.
	if child.Options == nil {
		child.Options = map[ZoneOption]bool{}
	}
	child.Options[OptInlineSigning] = true
	resp := askDO(t, "alias.example.test.", dns.TypeA, false)
	if hasA(resp) {
		t.Errorf("the chain handed out an address from a zone that signs and holds it unsigned: %v", resp.Answer)
	}
	if len(resp.Answer) != 1 {
		t.Errorf("want the CNAME alone, got %v", resp.Answer)
	}
}

// The query path and the publish ask one question. A snapshot the publish would
// not let a zone go Ready on, notify about or transfer is not one the query path
// answers from, and the other way round: this pins the two together, so that
// one cannot be changed without the other.
func TestTheQueryGateIsThePublishGate(t *testing.T) {
	signed := func() *zoneSnapshot {
		zd := loadIxfrTestZone(t, basicZone)
		makeZoneSigning(t, zd)
		stageAndPublish(t, zd, stageAddA(t, zd, "one.example.test.", "192.0.2.11"))
		snap := zd.publishedSnapshot()
		if !snapshotApexIsSigned(snap) {
			t.Fatal("precondition: this publish should have signed")
		}
		return snap
	}()
	unsigned := loadIxfrTestZone(t, basicZone).publishedSnapshot()

	for _, tc := range []struct {
		name    string
		signing bool
		snap    *zoneSnapshot
		want    bool
	}{
		{"unsigned zone, unsigned snapshot", false, unsigned, true},
		{"unsigned zone, signed snapshot", false, signed, true},
		{"signing zone, unsigned snapshot", true, unsigned, false},
		{"signing zone, signed snapshot", true, signed, true},
		{"no snapshot", false, nil, false},
		{"no snapshot, signing zone", true, nil, false},
	} {
		zd := &ZoneData{ZoneName: "example.test.", Options: map[ZoneOption]bool{OptOnlineSigning: tc.signing}}
		zd.mu.Lock()
		publish := zd.snapshotContentIsServableLocked(tc.snap)
		zd.mu.Unlock()
		if publish != tc.want {
			t.Errorf("%s: the publish gate says %v, want %v", tc.name, publish, tc.want)
		}
		zd.snapshot.Store(tc.snap)
		if query := zd.hasServableData(); query != publish {
			t.Errorf("%s: the query gate says %v, the publish gate %v", tc.name, query, publish)
		}
	}
}

// An answer is built from one snapshot, pinned once. The check is on that
// snapshot, not on a look taken earlier: a zone whose snapshot is replaced by
// an unsigned one between the handler's guard and the responder's pin must not
// answer from it.
func TestTheResponderChecksTheSnapshotItPins(t *testing.T) {
	zd := servableQueryZone(t)
	for _, do := range []bool{false, true} {
		req := new(dns.Msg)
		req.SetQuestion("www.example.test.", dns.TypeA)
		rw := &fakeRW{}
		if err := zd.QueryResponder(context.Background(), rw, req, "www.example.test.", dns.TypeA,
			&edns0.MsgOptions{DO: do}, Conf.Internal.KeyDB, nil); err != nil {
			t.Fatalf("QueryResponder (DO=%v): %v", do, err)
		}
		if rw.written == nil || !isServfailWithNothing(rw.written) {
			t.Errorf("DO=%v: the responder answered from an unsigned snapshot of a signing zone: %+v", do, rw.written)
		}
	}
}
