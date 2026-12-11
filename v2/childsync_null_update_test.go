package tdns

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/johanix/tdns/v2/edns0"
	"github.com/miekg/dns"
)

// The answer to a null UPDATE is read by its RCODE alone
// (draft-ietf-dnsop-delegation-mgmt-via-ddns-03 §"Rolling the SIG(0) Key and
// Re-bootstrapping", §"Interpretation of the Response"): NOERROR is a trusted
// key, BADKEY an unknown one, REFUSED one known and not trusted. Any EDE is
// the parent's reason, in ExtraText, and changes nothing. Any other RCODE
// says nothing about the key.
func TestKeyStateFromNullUpdateReadsTheRcodeAlone(t *testing.T) {
	for _, ede := range []uint16{0, edns0.EDESig0KeyKnownButNotTrusted, edns0.EDESig0KeyValidationFailed, edns0.EDESig0KeyRetired} {
		ur := UpdateResult{}
		if ede != 0 {
			ur.EDEFound, ur.EDECode = true, ede
		}
		for _, tc := range []struct {
			rcode int
			state uint8 // 0: an error
		}{
			{dns.RcodeSuccess, edns0.KeyStateTrusted},
			{dns.RcodeBadKey, edns0.KeyStateUnknown},
			{dns.RcodeRefused, edns0.KeyStateBootstrapAutoOngoing},
			{dns.RcodeFormatError, 0},
			{dns.RcodeBadTime, 0},
			{dns.RcodeServerFailure, 0},
			{dns.RcodeNotAuth, 0},
		} {
			name := fmt.Sprintf("%s/EDE %d", dns.RcodeToString[tc.rcode], ede)
			ks, err := keyStateFromNullUpdate(4711, tc.rcode, ur)
			if tc.state == 0 {
				if err == nil {
					t.Errorf("%s: state %v, want an error", name, ks)
				} else if ede != 0 && !strings.Contains(err.Error(), fmt.Sprintf("EDE %d", ede)) {
					t.Errorf("%s: err = %v, without the parent's reason", name, err)
				}
				continue
			}
			if err != nil {
				t.Errorf("%s: %v", name, err)
				continue
			}
			if ks.KeyState != tc.state || ks.KeyID != 4711 {
				t.Errorf("%s: key %d state %s, want key 4711 state %s", name, ks.KeyID,
					edns0.KeyStateToString(ks.KeyState), edns0.KeyStateToString(tc.state))
			}
			if wantText := ede != 0; strings.Contains(ks.ExtraText, fmt.Sprintf("EDE %d", ede)) != wantText {
				t.Errorf("%s: ExtraText %q", name, ks.ExtraText)
			}
		}
	}
	if _, err := keyStateFromNullUpdate(1, dns.RcodeBadTime, UpdateResult{}); err == nil || !strings.Contains(err.Error(), "clock") {
		t.Errorf("BADTIME: err = %v, want it to point at the clock", err)
	}
}

// nullUpdateParent plays the parent's UPDATE Receiver for QueryParentKeyState.
type nullUpdateParent struct {
	rcode int
	err   error
	sent  []*dns.Msg
}

func fakeNullUpdateParent(t *testing.T, rcode int, err error) *nullUpdateParent {
	t.Helper()
	p := &nullUpdateParent{rcode: rcode, err: err}
	prevTarget, prevSend := nullUpdateTarget, nullUpdateSend
	nullUpdateTarget = func(context.Context, *Imr, string) (string, *DsyncTarget, error) {
		return "example.", &DsyncTarget{Name: "updates.example.", Addresses: []string{"192.0.2.53:53"}}, nil
	}
	nullUpdateSend = func(ctx context.Context, m *dns.Msg, zone string, rcv *updateReceiver) (int, UpdateResult, error) {
		p.sent = append(p.sent, m.Copy())
		if p.err != nil {
			return 0, UpdateResult{}, p.err
		}
		return p.rcode, UpdateResult{Rcode: p.rcode}, nil
	}
	t.Cleanup(func() { nullUpdateTarget, nullUpdateSend = prevTarget, prevSend })
	return p
}

// verifySig0 verifies m's one SIG(0) against key, the way the receiver does:
// over the packed message.
func verifySig0(t *testing.T, m *dns.Msg, key *dns.KEY) error {
	t.Helper()
	var sig *dns.SIG
	for _, rr := range m.Extra {
		if s, ok := rr.(*dns.SIG); ok {
			sig = s
		}
	}
	if sig == nil {
		t.Fatal("the message is not SIG(0) signed")
	}
	buf, err := m.Pack()
	if err != nil {
		t.Fatalf("pack the signed message: %v", err)
	}
	return sig.Verify(key, buf)
}

// The null UPDATE is signed by the key it asks about, whatever that key's
// state in the keystore: a key being rolled in, the active one, one retired.
// It names the parent zone, has nothing to update, carries the OPT an UPDATE
// MUST carry, and its signature verifies.
func TestQueryParentKeyStateSignsWithTheKeyAskedAbout(t *testing.T) {
	kdb := newTestKeyDB(t)
	const zone = "child.example."
	for _, state := range []string{Sig0StateCreated, Sig0StatePublished, Sig0StateActive, Sig0StateRetired} {
		t.Run(state, func(t *testing.T) {
			keyid := generateSig0Key(t, kdb, zone, state)
			pkc, _, _, found, err := kdb.GetSig0KeyByKeyid(zone, keyid)
			if err != nil || !found {
				t.Fatalf("GetSig0KeyByKeyid(%d): found=%v err=%v", keyid, found, err)
			}
			p := fakeNullUpdateParent(t, dns.RcodeSuccess, nil)

			ks, authenticated, err := QueryParentKeyState(context.Background(), kdb, nil, zone, keyid)
			if err != nil {
				t.Fatalf("QueryParentKeyState: %v", err)
			}
			if ks.KeyState != edns0.KeyStateTrusted || ks.KeyID != keyid || authenticated {
				t.Errorf("key %d state %s authenticated %v, want key %d trusted, not authenticated",
					ks.KeyID, edns0.KeyStateToString(ks.KeyState), authenticated, keyid)
			}
			if len(p.sent) != 1 {
				t.Fatalf("sent %d null UPDATEs, want 1", len(p.sent))
			}
			m := p.sent[0]
			if signer := nullUpdateSigner(t, m, "example."); signer != keyid {
				t.Errorf("signed by key %d, want %d", signer, keyid)
			}
			if m.Opcode != dns.OpcodeUpdate || m.IsEdns0() == nil {
				t.Errorf("opcode %d, OPT %v: want an UPDATE with an OPT", m.Opcode, m.IsEdns0())
			}
			if err := verifySig0(t, m, &pkc.KeyRR); err != nil {
				t.Errorf("the null UPDATE's signature does not verify: %v", err)
			}
		})
	}
}

// A key the keystore does not hold cannot sign the null UPDATE: an error,
// and nothing sent. No answer, and an answer that says nothing about the key,
// are errors too.
func TestQueryParentKeyStateErrors(t *testing.T) {
	kdb := newTestKeyDB(t)
	const zone = "child.example."
	keyid := generateSig0Key(t, kdb, zone, Sig0StateActive)

	p := fakeNullUpdateParent(t, dns.RcodeSuccess, nil)
	if _, _, err := QueryParentKeyState(context.Background(), kdb, nil, zone, keyid+1); err == nil || len(p.sent) != 0 {
		t.Errorf("a key not in the keystore: err = %v after %d sends, want an error and none", err, len(p.sent))
	}
	for _, tc := range []struct {
		name  string
		rcode int
		err   error
	}{
		{"no answer", 0, errors.New("no answer")},
		{"SERVFAIL", dns.RcodeServerFailure, nil},
		{"FORMERR", dns.RcodeFormatError, nil},
		{"BADTIME", dns.RcodeBadTime, nil},
	} {
		fakeNullUpdateParent(t, tc.rcode, tc.err)
		if ks, _, err := QueryParentKeyState(context.Background(), kdb, nil, zone, keyid); err == nil {
			t.Errorf("%s: state %v, want an error", tc.name, ks)
		}
	}
	for rcode, want := range map[int]uint8{
		dns.RcodeBadKey:  edns0.KeyStateUnknown,
		dns.RcodeRefused: edns0.KeyStateBootstrapAutoOngoing,
	} {
		fakeNullUpdateParent(t, rcode, nil)
		ks, _, err := QueryParentKeyState(context.Background(), kdb, nil, zone, keyid)
		if err != nil || ks.KeyState != want {
			t.Errorf("%s: state %v err %v, want %s", dns.RcodeToString[rcode], ks, err, edns0.KeyStateToString(want))
		}
	}
}

// setReportChannel installs a parentsync: block with report-channel set to
// agent, for the test.
func setReportChannel(t *testing.T, agent string) {
	t.Helper()
	ps := ParentSyncConf{}
	ps.Update.ReportChannel = agent
	if err := SetDelegationSyncConfig(ChildSyncConf{}, ps); err != nil {
		t.Fatalf("SetDelegationSyncConfig: %v", err)
	}
	t.Cleanup(func() { _ = SetDelegationSyncConfig(ChildSyncConf{}, ParentSyncConf{}) })
}

func testSig0Key(t *testing.T, zone string) (*KeyDB, *PrivateKeyCache) {
	t.Helper()
	kdb := newTestKeyDB(t)
	keyid := generateSig0Key(t, kdb, zone, Sig0StateActive)
	pkc, _, _, found, err := kdb.GetSig0KeyByKeyid(zone, keyid)
	if err != nil || !found {
		t.Fatalf("GetSig0KeyByKeyid(%d): found=%v err=%v", keyid, found, err)
	}
	return kdb, pkc
}

// With parentsync.update.report-channel set, every child UPDATE carries the
// Report-Channel option (RFC 9567 §6.1) in its OPT, put there before signing,
// so the SIG(0) covers it (draft-ietf-dnsop-delegation-mgmt-via-ddns-03
// §"Sending the UPDATE"): a changed agent domain does not verify. Unset, the
// option is not sent.
func TestSignChildUpdateCarriesTheReportChannelUnderTheSignature(t *testing.T) {
	const zone = "child.example."
	_, pkc := testSig0Key(t, zone)
	sak := &Sig0ActiveKeys{Keys: []*PrivateKeyCache{pkc}}

	sm, err := signChildUpdate(newNullUpdate("example."), zone, sak)
	if err != nil {
		t.Fatalf("signChildUpdate: %v", err)
	}
	if _, found := edns0.ExtractEdns0EROption(sm.IsEdns0()); found {
		t.Error("a Report-Channel option without report-channel set")
	}

	setReportChannel(t, "agent.example")
	sm, err = signChildUpdate(newNullUpdate("example."), zone, sak)
	if err != nil {
		t.Fatalf("signChildUpdate: %v", err)
	}
	// Off the wire, as the parent reads it.
	buf, err := sm.Pack()
	if err != nil {
		t.Fatalf("pack: %v", err)
	}
	wire := new(dns.Msg)
	if err := wire.Unpack(buf); err != nil {
		t.Fatalf("unpack: %v", err)
	}
	if agent, found := edns0.ExtractEdns0EROption(wire.IsEdns0()); !found || agent != "agent.example." {
		t.Fatalf("Report-Channel on the wire: %q found=%v, want agent.example.", agent, found)
	}
	if err := verifySig0(t, wire, &pkc.KeyRR); err != nil {
		t.Fatalf("the UPDATE with the Report-Channel option does not verify: %v", err)
	}

	// Another agent domain in its place: the signature no longer holds.
	opt := wire.IsEdns0()
	edns0.RemoveEROption(opt)
	if err := edns0.AddEROption(opt, "elsewhere.example"); err != nil {
		t.Fatalf("AddEROption: %v", err)
	}
	if err := verifySig0(t, wire, &pkc.KeyRR); err == nil {
		t.Error("the signature verifies with another agent domain: it does not cover the option")
	}
}

// signChildUpdate signs a copy: the message given is not changed, a SIG(0)
// it already carries is not kept beside the new one, and a message without an
// OPT gets one.
func TestSignChildUpdateSignsACopyOnce(t *testing.T) {
	const zone = "child.example."
	_, pkc := testSig0Key(t, zone)
	sak := &Sig0ActiveKeys{Keys: []*PrivateKeyCache{pkc}}

	m := new(dns.Msg)
	m.SetUpdate("example.")
	first, err := signChildUpdate(m, zone, sak)
	if err != nil {
		t.Fatalf("signChildUpdate: %v", err)
	}
	if len(m.Extra) != 0 {
		t.Errorf("the message given was changed: %v", m.Extra)
	}
	if first.IsEdns0() == nil {
		t.Error("the signed UPDATE has no OPT")
	}
	again, err := signChildUpdate(first, zone, sak)
	if err != nil {
		t.Fatalf("signChildUpdate of a signed UPDATE: %v", err)
	}
	if n := countSIGs(again); n != 1 {
		t.Errorf("signed again, it carries %d SIG(0)s, want 1", n)
	}
	if err := verifySig0(t, again, &pkc.KeyRR); err != nil {
		t.Errorf("signed again, it does not verify: %v", err)
	}

	if _, err := signChildUpdate(m, zone, &Sig0ActiveKeys{}); !errors.Is(err, errChildUpdateSign) {
		t.Errorf("no key: err = %v, want errChildUpdateSign", err)
	}
}

// Each attempt of a delegation UPDATE is signed anew with the zone's active
// key: one SIG(0) each, with an inception that never goes back
// (draft-ietf-dnsop-delegation-mgmt-via-ddns-03 §"Sending the UPDATE").
func TestADelegationUpdateIsSignedAnewForEachAttempt(t *testing.T) {
	const zone = "child.example."
	kdb, pkc := testSig0Key(t, zone)
	zd := &ZoneData{ZoneName: zone}

	var mu sync.Mutex
	var got []*dns.Msg
	addr := startUpdateResponder(t, func(r *dns.Msg) int {
		mu.Lock()
		defer mu.Unlock()
		got = append(got, r.Copy())
		if len(got) == 3 {
			return dns.RcodeSuccess
		}
		return dns.RcodeServerFailure
	})

	m := new(dns.Msg)
	m.SetUpdate("example.")
	rcode, _, err := zd.sendUpdateAttempts(context.Background(), kdb, m, "example.", addressReceiver([]string{addr}), 5, time.Millisecond)
	mu.Lock()
	defer mu.Unlock()
	if err != nil || rcode != dns.RcodeSuccess {
		t.Fatalf("rcode=%d err=%v, want NOERROR on the third attempt", rcode, err)
	}
	if len(got) != 3 {
		t.Fatalf("the parent got %d attempts, want 3", len(got))
	}
	var last uint32
	for i, r := range got {
		if n := countSIGs(r); n != 1 {
			t.Errorf("attempt %d carries %d SIG(0)s, want 1", i+1, n)
		}
		if err := verifySig0(t, r, &pkc.KeyRR); err != nil {
			t.Errorf("attempt %d does not verify: %v", i+1, err)
		}
		for _, rr := range r.Extra {
			if sig, ok := rr.(*dns.SIG); ok {
				if sig.Inception < last {
					t.Errorf("attempt %d has inception %d, before the previous %d", i+1, sig.Inception, last)
				}
				last = sig.Inception
			}
		}
	}
	if len(m.Extra) != 0 {
		t.Errorf("the message given was changed: %v", m.Extra)
	}
}

// The child waits a bounded time for the parent's answer
// (draft-ietf-dnsop-delegation-mgmt-via-ddns-03 §"Interpretation of the
// Response": it waits at least 5 seconds before it retries). An answer within
// the timeout is taken; a parent that does not answer within it is no answer.
func TestSendUpdateWaitsForTheAnswerWithinTheTimeout(t *testing.T) {
	if updateResponseTimeout < 5*time.Second {
		t.Fatalf("the UPDATE client waits %v for an answer, less than the draft's 5s", updateResponseTimeout)
	}
	prev := updateResponseTimeout
	updateResponseTimeout = 300 * time.Millisecond
	t.Cleanup(func() { updateResponseTimeout = prev })

	slowResponder := func(delay time.Duration) string {
		return startUpdateResponder(t, func(*dns.Msg) int {
			time.Sleep(delay)
			return dns.RcodeSuccess
		})
	}

	if rcode, _, err := SendUpdate(context.Background(), testUpdateMsg(t), "child.parent.example.",
		[]string{slowResponder(100 * time.Millisecond)}); err != nil || rcode != dns.RcodeSuccess {
		t.Errorf("an answer within the timeout: rcode=%d err=%v, want NOERROR", rcode, err)
	}
	start := time.Now()
	if _, _, err := SendUpdate(context.Background(), testUpdateMsg(t), "child.parent.example.",
		[]string{slowResponder(1500 * time.Millisecond)}); err == nil {
		t.Error("an answer after the timeout was taken")
	}
	if waited := time.Since(start); waited > 1200*time.Millisecond {
		t.Errorf("waited %v for a parent that did not answer, with a timeout of %v", waited, updateResponseTimeout)
	}
}

// startUpdateResponder brings up a TCP UPDATE responder on the loopback that
// answers each request with the RCODE answer returns, and returns its
// addr:port. It takes the UPDATE opcode the way the real server does
// (MsgAcceptFunc) and attaches an OPT, which an extended RCODE needs.
func startUpdateResponder(t *testing.T, answer func(r *dns.Msg) int) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp: %v", err)
	}
	srv := &dns.Server{
		Listener:      ln,
		Net:           "tcp",
		MsgAcceptFunc: MsgAcceptFunc,
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
			m := new(dns.Msg)
			m.SetReply(r)
			m.SetEdns0(4096, false)
			m.Rcode = answer(r)
			_ = w.WriteMsg(m)
		}),
	}
	started := make(chan struct{})
	srv.NotifyStartedFunc = func() { close(started) }
	go func() { _ = srv.ActivateAndServe() }()
	t.Cleanup(func() { _ = srv.Shutdown() })
	<-started
	return ln.Addr().String()
}

// GetSig0KeyByKeyid finds a key by its key tag in any state, and says when
// there is none.
func TestGetSig0KeyByKeyid(t *testing.T) {
	kdb := newTestKeyDB(t)
	const zone = "child.example."
	retired := generateSig0Key(t, kdb, zone, Sig0StateRetired)
	pkc, state, creator, found, err := kdb.GetSig0KeyByKeyid(zone, retired)
	if err != nil || !found || state != Sig0StateRetired || creator != "test" || pkc.KeyRR.KeyTag() != retired {
		t.Errorf("retired key %d: found=%v state=%q creator=%q err=%v", retired, found, state, creator, err)
	}
	if _, _, _, found, err := kdb.GetSig0KeyByKeyid("other.example.", retired); found || err != nil {
		t.Errorf("key %d of another zone: found=%v err=%v, want not found", retired, found, err)
	}
}

// onTheWire is m as the parent reads it: packed, and unpacked again.
func onTheWire(t *testing.T, m *dns.Msg) *dns.Msg {
	t.Helper()
	buf, err := m.Pack()
	if err != nil {
		t.Fatalf("pack: %v", err)
	}
	w := new(dns.Msg)
	if err := w.Unpack(buf); err != nil {
		t.Fatalf("unpack: %v", err)
	}
	return w
}

// The join: the null UPDATEs and the roll this child sends, really signed,
// put through the parent's UPDATE Receiver with its real SIG(0) check
// (draft-ietf-dnsop-delegation-mgmt-via-ddns-03 §"Processing the UPDATE in
// the UPDATE Receiver"). A null UPDATE by the trusted key is NOERROR, by a
// key the parent does not know BADKEY, and the Report-Channel option changes
// neither. The roll (DEL ANY KEY + ADD new, signed by the old key) is taken
// as an update by the trusted key.
func TestTheParentTakesTheChildsNullUpdatesAndRoll(t *testing.T) {
	const child = "child.example."
	zd, parentKdb := r03Parent(t)
	childKdb := newTestKeyDB(t)
	oldid := generateSig0Key(t, childKdb, child, Sig0StateActive)
	newid := generateSig0Key(t, childKdb, child, Sig0StateCreated)
	old, _, _, _, err := childKdb.GetSig0KeyByKeyid(child, oldid)
	if err != nil {
		t.Fatalf("old key: %v", err)
	}
	nu, _, _, _, err := childKdb.GetSig0KeyByKeyid(child, newid)
	if err != nil {
		t.Fatalf("new key: %v", err)
	}
	r03StoreKey(t, parentKdb, &old.KeyRR, true)
	signed := func(m *dns.Msg, pkc *PrivateKeyCache) *dns.Msg {
		t.Helper()
		sm, err := signChildUpdate(m, child, &Sig0ActiveKeys{Keys: []*PrivateKeyCache{pkc}})
		if err != nil {
			t.Fatalf("signChildUpdate: %v", err)
		}
		return onTheWire(t, sm)
	}

	ans, ur, _ := r03Respond(t, zd, signed(newNullUpdate(zd.ZoneName), old))
	r03WantAnswer(t, "null UPDATE by the trusted key", ans, dns.RcodeSuccess, 0)
	if ur != nil {
		t.Error("a null UPDATE reached the ZoneUpdater")
	}
	ans, _, _ = r03Respond(t, zd, signed(newNullUpdate(zd.ZoneName), nu))
	if ans.Rcode != dns.RcodeBadKey {
		t.Errorf("null UPDATE by a key the parent does not know: %s, want BADKEY", dns.RcodeToString[ans.Rcode])
	}

	setReportChannel(t, "agent.example")
	ans, _, _ = r03Respond(t, zd, signed(newNullUpdate(zd.ZoneName), old))
	r03WantAnswer(t, "null UPDATE with a Report-Channel option", ans, dns.RcodeSuccess, 0)

	ans, ur, us := r03Respond(t, zd, signed(newKeyReplaceUpdate(zd.ZoneName, &nu.KeyRR), old))
	r03WantAnswer(t, "the roll", ans, dns.RcodeSuccess, 0)
	if ur == nil {
		t.Fatal("the roll was not handed to the ZoneUpdater")
	}
	if !us.ValidatedByTrustedKey {
		t.Error("the roll was not taken as signed by the trusted key")
	}
}
