package tdns

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/johanix/tdns/v2/edns0"
	"github.com/miekg/dns"
)

// #934: RolloverSig0KeyWithParent held one keystore transaction across both
// UPDATEs of the earlier two-step roll to the parent, began a second while the first was open (every
// action but add), panicked on the nil *Tx that Begin returned, and left the
// keystore locked until a restart. It also read the new key back outside
// that transaction, so it could not see it.

const rolloverZone = `child.example.	3600	IN	SOA	ns.child.example. hostmaster.child.example. 1 7200 1800 604800 7200
child.example.	3600	IN	NS	ns.child.example.
ns.child.example.	3600	IN	A	192.0.2.1
`

const otherRolloverZone = `other.example.	3600	IN	SOA	ns.other.example. hostmaster.other.example. 1 7200 1800 604800 7200
other.example.	3600	IN	NS	ns.other.example.
ns.other.example.	3600	IN	A	192.0.2.2
`

type rolloverAnswer struct {
	rcode int
	err   error
	// disregarded: in the same send, another address's answer was
	// disregarded before this one (UpdateResult.AnswerDisregarded).
	disregarded bool
	ur          UpdateResult // what SendUpdate returns beside the rcode
}

// unansweredRoll is what a parent that never answers gives a rollover UPDATE:
// one no-answer per attempt.
func unansweredRoll() []rolloverAnswer {
	var a []rolloverAnswer
	for i := 0; i < delegationSyncMaxRetries; i++ {
		a = append(a, rolloverAnswer{err: errors.New("no answer")})
	}
	return a
}

// rolloverParent plays the parent: it answers each UPDATE with the next scripted
// answer, keeps what it was sent, and checks that no keystore transaction is
// open while the child waits for it. during, if set, runs while an UPDATE
// waits for its answer.
type rolloverParent struct {
	t       *testing.T
	kdb     *KeyDB
	answers []rolloverAnswer
	sent    []*dns.Msg
	during  func(m *dns.Msg)
}

func (fp *rolloverParent) send(ctx context.Context, m *dns.Msg, zone string, rcv *updateReceiver) (int, UpdateResult, error) {
	tx, err := fp.kdb.Begin("fake parent")
	if err != nil {
		fp.t.Errorf("keystore transaction held across UPDATE %d: %v", len(fp.sent)+1, err)
	} else {
		tx.Rollback()
	}
	if fp.during != nil {
		fp.during(m)
	}
	fp.sent = append(fp.sent, m.Copy())
	if len(fp.answers) == 0 {
		fp.t.Fatalf("unexpected UPDATE %d", len(fp.sent))
	}
	a := fp.answers[0]
	fp.answers = fp.answers[1:]
	ur := a.ur
	if a.disregarded {
		ur.AnswerDisregarded = true
	}
	return a.rcode, ur, a.err
}

// newRolloverZone builds a zone with one active SIG(0) key in a real keystore
// and a fake parent that gives the answers listed.
func newRolloverZone(t *testing.T, answers ...rolloverAnswer) (*ZoneData, *KeyDB, *rolloverParent) {
	t.Helper()
	zd := testZone(t, "child.example.", rolloverZone)
	zd.SetParent("example.")
	kdb := newTestKeyDB(t)
	kdb.UpdateQ = make(chan UpdateRequest, 8)
	zd.KeyDB = kdb
	generateSig0Key(t, kdb, zd.ZoneName, Sig0StateActive)

	fp := &rolloverParent{t: t, kdb: kdb, answers: answers}
	prevLookup, prevSend, prevDelay, prevReBootstrap := rolloverLookupDSYNCTarget, rolloverSendUpdate, rolloverRetryDelay, rolloverReBootstrap
	rolloverLookupDSYNCTarget = func(ctx context.Context, zone string) (*DsyncTarget, error) {
		return &DsyncTarget{Name: "updates.example.", Addresses: []string{"192.0.2.53:53"}}, nil
	}
	rolloverSendUpdate = fp.send
	rolloverRetryDelay = time.Millisecond
	rolloverReBootstrap = func(context.Context, *ZoneData) error {
		t.Error("the rollover bootstrapped a key")
		return nil
	}
	t.Cleanup(func() {
		rolloverLookupDSYNCTarget, rolloverSendUpdate, rolloverRetryDelay, rolloverReBootstrap = prevLookup, prevSend, prevDelay, prevReBootstrap
	})
	return zd, kdb, fp
}

func generateSig0Key(t *testing.T, kdb *KeyDB, zone, state string) uint16 {
	t.Helper()
	resp, err := kdb.Sig0KeyMgmt(nil, KeystorePost{
		Command:    "sig0-mgmt",
		SubCommand: "generate",
		Zone:       zone,
		Algorithm:  dns.ED25519,
		State:      state,
		Creator:    "test",
	})
	if err != nil {
		t.Fatalf("generate %s SIG(0) key: %v", state, err)
	}
	return resp.GeneratedSig0Key.KeyRR.KeyTag()
}

// rolloverKeyStates returns keyid -> state for the zone's SIG(0) keys.
func rolloverKeyStates(t *testing.T, kdb *KeyDB, zone string) map[uint16]string {
	t.Helper()
	rows, err := kdb.Query("SELECT keyid, state FROM Sig0KeyStore WHERE zonename=?", zone)
	if err != nil {
		t.Fatalf("query Sig0KeyStore: %v", err)
	}
	defer rows.Close()
	states := map[uint16]string{}
	for rows.Next() {
		var keyid int
		var state string
		if err := rows.Scan(&keyid, &state); err != nil {
			t.Fatalf("scan Sig0KeyStore: %v", err)
		}
		states[uint16(keyid)] = state
	}
	return states
}

func activeSig0KeyTag(t *testing.T, kdb *KeyDB, zone string) uint16 {
	t.Helper()
	sak, err := kdb.GetSig0Keys(zone, Sig0StateActive)
	if err != nil || len(sak.Keys) == 0 {
		t.Fatalf("no active SIG(0) key for %s: %v", zone, err)
	}
	return sak.Keys[0].KeyRR.KeyTag()
}

// assertKeystoreFree fails unless a new keystore transaction can begin.
func assertKeystoreFree(t *testing.T, kdb *KeyDB) {
	t.Helper()
	tx, err := kdb.Begin("test")
	if err != nil {
		t.Fatalf("keystore left with a transaction open: %v", err)
	}
	tx.Rollback()
}

// updateKey returns the key tag and class of the one KEY in m's update
// section, and the key tag of the SIG(0) that signs m.
func updateKey(t *testing.T, m *dns.Msg) (keyid uint16, class uint16, signer uint16) {
	t.Helper()
	if len(m.Ns) != 1 {
		t.Fatalf("UPDATE carries %d records, want 1: %v", len(m.Ns), m.Ns)
	}
	k, ok := m.Ns[0].(*dns.KEY)
	if !ok {
		t.Fatalf("UPDATE record is %T, want *dns.KEY", m.Ns[0])
	}
	for _, rr := range m.Extra {
		if sig, ok := rr.(*dns.SIG); ok {
			return k.KeyTag(), k.Header().Class, sig.KeyTag
		}
	}
	t.Fatalf("UPDATE is not SIG(0) signed")
	return 0, 0, 0
}

// rollShape checks m is the -03 roll (or bootstrap) UPDATE: "DEL <zone> ANY
// KEY" + "ADD <zone> KEY", with an OPT, and SIG(0)-signed. It returns the key
// tag of the KEY added, the key tag of the signer, and the signature's
// inception.
func rollShape(t *testing.T, m *dns.Msg, zone string) (added, signer uint16, inception uint32) {
	t.Helper()
	if len(m.Ns) != 2 {
		t.Fatalf("the roll carries %d records, want DEL ANY KEY + ADD KEY: %v", len(m.Ns), m.Ns)
	}
	del, add := m.Ns[0], m.Ns[1]
	if h := del.Header(); h.Class != dns.ClassANY || h.Rrtype != dns.TypeKEY || h.Name != zone || h.Rdlength != 0 {
		t.Errorf("first record %v, want DEL %s ANY KEY", del, zone)
	}
	k, ok := add.(*dns.KEY)
	if !ok || k.Hdr.Class != dns.ClassINET || k.Hdr.Name != zone {
		t.Fatalf("second record %v, want ADD %s KEY", add, zone)
	}
	if m.IsEdns0() == nil {
		t.Error("the roll carries no OPT")
	}
	for _, rr := range m.Extra {
		if sig, ok := rr.(*dns.SIG); ok {
			return k.KeyTag(), sig.KeyTag, sig.Inception
		}
	}
	t.Fatalf("the roll is not SIG(0) signed")
	return 0, 0, 0
}

// nullUpdateSigner checks m is a null UPDATE for parent and returns the key
// tag of the key that signs it.
func nullUpdateSigner(t *testing.T, m *dns.Msg, parent string) uint16 {
	t.Helper()
	if len(m.Ns) != 0 || len(m.Answer) != 0 || len(m.Question) != 1 || m.Question[0].Name != parent {
		t.Fatalf("not a null UPDATE for %s: %v", parent, m)
	}
	for _, rr := range m.Extra {
		if sig, ok := rr.(*dns.SIG); ok {
			return sig.KeyTag
		}
	}
	t.Fatalf("the null UPDATE is not SIG(0) signed")
	return 0
}

// Every action but add makes the -03 roll: one UPDATE, DEL ANY KEY + ADD new,
// signed with the old key. It must finish without a panic, leave no
// transaction open, and use the key the generate step made.
func TestRolloverSig0KeyNonAddActions(t *testing.T) {
	for _, action := range []string{"complete", "remove", "update-local"} {
		t.Run(action, func(t *testing.T) {
			ok := rolloverAnswer{rcode: dns.RcodeSuccess}
			zd, kdb, fp := newRolloverZone(t, ok)
			oldid := activeSig0KeyTag(t, kdb, zd.ZoneName)

			_, gotOld, gotNew, _, err := zd.RolloverSig0KeyWithParent(context.Background(), dns.ED25519, action)
			if err != nil {
				t.Fatalf("RolloverSig0KeyWithParent: %v", err)
			}
			assertKeystoreFree(t, kdb)
			if gotOld != oldid {
				t.Errorf("old keyid = %d, want %d", gotOld, oldid)
			}
			if len(fp.sent) != 1 {
				t.Fatalf("UPDATEs sent = %d, want 1", len(fp.sent))
			}
			if added, signer, _ := rollShape(t, fp.sent[0], zd.ZoneName); added != gotNew || signer != oldid {
				t.Errorf("the roll adds key %d signed by %d, want key %d signed by %d", added, signer, gotNew, oldid)
			}

			states := rolloverKeyStates(t, kdb, zd.ZoneName)
			if states[gotNew] != Sig0StateActive || states[oldid] != Sig0StateRetired {
				t.Errorf("states after the roll = %v, want %d active and %d retired", states, gotNew, oldid)
			}
			if id := activeSig0KeyTag(t, kdb, zd.ZoneName); id != gotNew {
				t.Errorf("GetSig0Keys returns active key %d, want %d", id, gotNew)
			}

			var published bool
			for _, k := range keyRRsFor(kdb.UpdateQ, zd.ZoneName) {
				published = published || k.KeyTag() == gotNew
			}
			if !published {
				t.Errorf("new key %d was not published", gotNew)
			}
		})
	}
}

// An older created key in the keystore must not be taken for the new one.
func TestRolloverSig0KeyUsesTheGeneratedKey(t *testing.T) {
	ok := rolloverAnswer{rcode: dns.RcodeSuccess}
	zd, kdb, fp := newRolloverZone(t, ok)
	stale := generateSig0Key(t, kdb, zd.ZoneName, Sig0StateCreated)

	_, _, gotNew, _, err := zd.RolloverSig0KeyWithParent(context.Background(), dns.ED25519, "complete")
	if err != nil {
		t.Fatalf("RolloverSig0KeyWithParent: %v", err)
	}
	if gotNew == stale {
		t.Fatalf("rollover used the older created key %d", stale)
	}
	if id, _, _ := rollShape(t, fp.sent[0], zd.ZoneName); id != gotNew {
		t.Errorf("the roll carries key %d, want the generated key %d", id, gotNew)
	}
	states := rolloverKeyStates(t, kdb, zd.ZoneName)
	if states[gotNew] != Sig0StateActive || states[stale] != Sig0StateCreated {
		t.Errorf("states after the roll = %v, want %d active and %d still created", states, gotNew, stale)
	}
}

// add stops after the parent accepted the new key: the new key stays created
// and the old one stays active.
func TestRolloverSig0KeyAdd(t *testing.T) {
	zd, kdb, fp := newRolloverZone(t, rolloverAnswer{rcode: dns.RcodeSuccess})
	oldid := activeSig0KeyTag(t, kdb, zd.ZoneName)

	_, _, gotNew, _, err := zd.RolloverSig0KeyWithParent(context.Background(), dns.ED25519, "add")
	if err != nil {
		t.Fatalf("RolloverSig0KeyWithParent: %v", err)
	}
	assertKeystoreFree(t, kdb)
	if len(fp.sent) != 1 {
		t.Fatalf("UPDATEs sent = %d, want 1", len(fp.sent))
	}
	states := rolloverKeyStates(t, kdb, zd.ZoneName)
	if states[gotNew] != Sig0StateCreated || states[oldid] != Sig0StateActive {
		t.Errorf("states after add = %v, want %d created and %d active", states, gotNew, oldid)
	}
}

// When the parent does not accept the roll the old key stays active here. A
// new key the parent refused is removed; one it may hold is kept, for the
// next roll-key to ask about. The answer is read by its RCODE: SERVFAIL and
// BADTIME are retried, signed anew; REFUSED and FORMERR are final.
func TestRolloverSig0KeyParentFailures(t *testing.T) {
	refused := rolloverAnswer{rcode: dns.RcodeRefused}
	formerr := rolloverAnswer{rcode: dns.RcodeFormatError}
	servfail := rolloverAnswer{rcode: dns.RcodeServerFailure}
	badtime := rolloverAnswer{rcode: dns.RcodeBadTime}
	badkey := rolloverAnswer{rcode: dns.RcodeBadKey}
	unanswered := rolloverAnswer{err: errors.New("no answer")}
	refusedAfterDisregarded := rolloverAnswer{rcode: dns.RcodeRefused, disregarded: true}
	cases := []struct {
		name     string
		answers  []rolloverAnswer
		newState string // "" = the new key is gone
	}{
		{"roll refused", []rolloverAnswer{refused}, ""},
		{"roll FORMERR", []rolloverAnswer{formerr}, ""},
		{"roll SERVFAIL, then refused", []rolloverAnswer{servfail, refused}, ""},
		{"roll BADTIME, then refused", []rolloverAnswer{badtime, refused}, ""},
		{"roll unanswered", unansweredRoll(), Sig0StateCreated},
		// An earlier attempt may have been applied: the new key is asked
		// about before it is thrown away.
		{"roll unanswered, then refused; the parent does not know the new key",
			[]rolloverAnswer{unanswered, refused, badkey}, ""},
		{"roll unanswered, then refused; the parent holds the new key untrusted",
			[]rolloverAnswer{unanswered, refused, refused}, Sig0StateCreated},
		// The same when the refusal follows, in the same send, another
		// address's answer that was disregarded.
		{"roll refused after a disregarded answer; the parent does not know the new key",
			[]rolloverAnswer{refusedAfterDisregarded, badkey}, ""},
		{"roll refused after a disregarded answer; the parent holds the new key untrusted",
			[]rolloverAnswer{refusedAfterDisregarded, refused}, Sig0StateCreated},
		{"roll BADKEY; the parent holds the new key untrusted", []rolloverAnswer{badkey, refused}, Sig0StateCreated},
		{"roll BADKEY; the null UPDATE is unanswered", append([]rolloverAnswer{badkey}, unansweredRoll()...), Sig0StateCreated},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			zd, kdb, fp := newRolloverZone(t, tc.answers...)
			oldid := activeSig0KeyTag(t, kdb, zd.ZoneName)

			_, _, _, _, err := zd.RolloverSig0KeyWithParent(context.Background(), dns.ED25519, "complete")
			if err == nil {
				t.Fatal("RolloverSig0KeyWithParent succeeded, want an error")
			}
			assertKeystoreFree(t, kdb)
			if len(fp.sent) != len(tc.answers) {
				t.Fatalf("UPDATEs sent = %d, want %d", len(fp.sent), len(tc.answers))
			}
			newid, _, _ := rollShape(t, fp.sent[0], zd.ZoneName)

			states := rolloverKeyStates(t, kdb, zd.ZoneName)
			if states[oldid] != Sig0StateActive {
				t.Errorf("old key %d is %q, want active", oldid, states[oldid])
			}
			if got, present := states[newid]; tc.newState == "" && present {
				t.Errorf("refused new key %d left in the keystore as %q", newid, got)
			} else if tc.newState != "" && got != tc.newState {
				t.Errorf("new key %d is %q, want %q", newid, got, tc.newState)
			}
			if id := activeSig0KeyTag(t, kdb, zd.ZoneName); id != oldid {
				t.Errorf("GetSig0Keys returns active key %d, want %d", id, oldid)
			}
			if strings.Contains(err.Error(), "keystore sig0 setstate") {
				t.Errorf("error names a setstate recovery the parent's answer does not call for: %v", err)
			}
			assertRolloverReleased(t, kdb, zd.ZoneName)
		})
	}
}

// Each attempt of the roll is signed anew: one SIG(0) each, never one stacked
// on the last attempt's, with an inception that never goes back
// (draft-ietf-dnsop-delegation-mgmt-via-ddns-03 §"Sending the UPDATE"). An
// Ed25519 signature is deterministic, so two attempts within one second may
// carry the same one; the receiver takes an equal inception.
func TestRolloverSig0KeySignsEachAttemptAnew(t *testing.T) {
	answers := append(unansweredRoll()[:2], rolloverAnswer{rcode: dns.RcodeSuccess})
	zd, kdb, fp := newRolloverZone(t, answers...)
	oldid := activeSig0KeyTag(t, kdb, zd.ZoneName)
	if _, _, _, _, err := zd.RolloverSig0KeyWithParent(context.Background(), dns.ED25519, "complete"); err != nil {
		t.Fatalf("RolloverSig0KeyWithParent: %v", err)
	}
	if len(fp.sent) != 3 {
		t.Fatalf("UPDATEs sent = %d, want 3", len(fp.sent))
	}
	var last uint32
	for i, m := range fp.sent {
		_, signer, inception := rollShape(t, m, zd.ZoneName)
		if signer != oldid {
			t.Errorf("attempt %d signed by %d, want the old key %d", i+1, signer, oldid)
		}
		if inception < last {
			t.Errorf("attempt %d has inception %d, before the previous %d", i+1, inception, last)
		}
		last = inception
		if n := countSIGs(m); n != 1 {
			t.Errorf("attempt %d carries %d SIG(0)s, want 1", i+1, n)
		}
	}
}

func countSIGs(m *dns.Msg) int {
	n := 0
	for _, rr := range m.Extra {
		if _, ok := rr.(*dns.SIG); ok {
			n++
		}
	}
	return n
}

// The lost answer (§"Rolling the SIG(0) Key and Re-bootstrapping"): the
// parent applied the roll and the answer was lost, so the retry, signed with
// the old key, gets BADKEY. A null UPDATE signed with the new key finds it
// trusted, and the roll is finished here. Nothing is bootstrapped.
func TestRolloverAfterALostAnswerSwitchesToTheNewKey(t *testing.T) {
	zd, kdb, fp := newRolloverZone(t,
		rolloverAnswer{err: errors.New("no answer")}, // applied; the answer lost
		rolloverAnswer{rcode: dns.RcodeBadKey},       // the retry, signed with the old key
		rolloverAnswer{rcode: dns.RcodeSuccess},      // the null UPDATE, signed with the new key
	)
	oldid := activeSig0KeyTag(t, kdb, zd.ZoneName)
	msg, _, gotNew, _, err := zd.RolloverSig0KeyWithParent(context.Background(), dns.ED25519, "complete")
	if err != nil {
		t.Fatalf("RolloverSig0KeyWithParent: %v", err)
	}
	if !strings.Contains(msg, "lost") {
		t.Errorf("message %q does not say the answer was lost", msg)
	}
	if signer := nullUpdateSigner(t, fp.sent[2], "example."); signer != gotNew {
		t.Errorf("the null UPDATE is signed by %d, want the new key %d", signer, gotNew)
	}
	states := rolloverKeyStates(t, kdb, zd.ZoneName)
	if states[gotNew] != Sig0StateActive || states[oldid] != Sig0StateRetired {
		t.Errorf("states after the recovery = %v, want %d active and %d retired", states, gotNew, oldid)
	}
	assertRolloverReleased(t, kdb, zd.ZoneName)
}

// The parent knows neither key: the zone switches to the new key, and
// bootstraps that one. The old key is retired and is never what is uploaded.
func TestRolloverWhenTheParentKnowsNeitherKeyBootstrapsTheNewOne(t *testing.T) {
	for _, tc := range []struct {
		name      string
		bootstrap error
		wantErr   bool
	}{
		{"bootstrapped", nil, false},
		{"bootstrap waits for the key to be served", errBootstrapKeyNotServed, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			zd, kdb, fp := newRolloverZone(t,
				rolloverAnswer{rcode: dns.RcodeBadKey}, // the roll: the old key is unknown
				rolloverAnswer{rcode: dns.RcodeBadKey}, // the null UPDATE: the new key is unknown too
			)
			oldid := activeSig0KeyTag(t, kdb, zd.ZoneName)
			var uploaded []uint16
			rolloverReBootstrap = func(_ context.Context, z *ZoneData) error {
				uploaded = append(uploaded, activeSig0KeyTag(t, z.KeyDB, z.ZoneName))
				return tc.bootstrap
			}
			_, _, gotNew, _, err := zd.RolloverSig0KeyWithParent(context.Background(), dns.ED25519, "complete")
			if (err != nil) != tc.wantErr {
				t.Fatalf("RolloverSig0KeyWithParent: err = %v, want an error: %v", err, tc.wantErr)
			}
			if signer := nullUpdateSigner(t, fp.sent[1], "example."); signer != gotNew {
				t.Errorf("the null UPDATE is signed by %d, want the new key %d", signer, gotNew)
			}
			if len(uploaded) != 1 || uploaded[0] != gotNew {
				t.Errorf("bootstrap uploaded the active key %v, want once, the new key %d (never the old %d)", uploaded, gotNew, oldid)
			}
			states := rolloverKeyStates(t, kdb, zd.ZoneName)
			if states[gotNew] != Sig0StateActive || states[oldid] != Sig0StateRetired {
				t.Errorf("states = %v, want %d active and %d retired", states, gotNew, oldid)
			}
		})
	}
}

// A roll an earlier roll-key left unanswered is settled before a new one
// starts: a key the parent trusts finishes its roll, and no new key is made;
// a key the parent does not know is discarded, and the new roll goes ahead.
func TestRolloverResumesAnUnfinishedRoll(t *testing.T) {
	for _, tc := range []struct {
		name    string
		answers []rolloverAnswer
		resumed bool
	}{
		{"the parent trusts the pending key", []rolloverAnswer{{rcode: dns.RcodeSuccess}}, true},
		{"the parent does not know the pending key", []rolloverAnswer{{rcode: dns.RcodeBadKey}, {rcode: dns.RcodeSuccess}}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			zd, kdb, fp := newRolloverZone(t, tc.answers...)
			oldid := activeSig0KeyTag(t, kdb, zd.ZoneName)
			pending := generateRolloverKey(t, kdb, zd.ZoneName)
			pendingKey := sig0KeyRDATA(t, kdb, zd.ZoneName, pending)

			_, _, gotNew, _, err := zd.RolloverSig0KeyWithParent(context.Background(), dns.ED25519, "complete")
			if err != nil {
				t.Fatalf("RolloverSig0KeyWithParent: %v", err)
			}
			if signer := nullUpdateSigner(t, fp.sent[0], "example."); signer != pending {
				t.Errorf("the first UPDATE is signed by %d, want a null UPDATE signed by the pending key %d", signer, pending)
			}
			states := rolloverKeyStates(t, kdb, zd.ZoneName)
			if tc.resumed {
				if gotNew != pending || len(fp.sent) != 1 || states[pending] != Sig0StateActive || states[oldid] != Sig0StateRetired {
					t.Errorf("new key %d after %d UPDATEs, states %v; want the pending key %d active, %d retired, and nothing more sent",
						gotNew, len(fp.sent), states, pending, oldid)
				}
				return
			}
			// Key material, not key tags: the fresh key may be given the tag
			// of the pending key it replaces, which is free once that is gone.
			if zoneHoldsSig0Key(t, kdb, zd.ZoneName, pendingKey) {
				t.Errorf("the pending key %d the parent does not know is still in the keystore: %v", pending, states)
			}
			if len(fp.sent) < 2 {
				t.Fatalf("UPDATEs sent = %d, want the null UPDATE and the roll", len(fp.sent))
			}
			rollShape(t, fp.sent[1], zd.ZoneName)
			if added := fp.sent[1].Ns[1].(*dns.KEY); added.PublicKey == pendingKey {
				t.Errorf("the roll adds the pending key %d again, want a fresh key", pending)
			}
			if states[gotNew] != Sig0StateActive || states[oldid] != Sig0StateRetired {
				t.Errorf("new key %d, states %v; want a fresh key active and %d retired", gotNew, states, oldid)
			}
		})
	}
}

// sig0KeyRDATA is the public key of zone's SIG(0) key keyid.
func sig0KeyRDATA(t *testing.T, kdb *KeyDB, zone string, keyid uint16) string {
	t.Helper()
	pkc, _, _, found, err := kdb.GetSig0KeyByKeyid(zone, keyid)
	if err != nil || !found {
		t.Fatalf("SIG(0) key %d of %s: found=%v err=%v", keyid, zone, found, err)
	}
	return pkc.KeyRR.PublicKey
}

// zoneHoldsSig0Key reports whether the keystore holds a SIG(0) key of zone
// with public key pub, in any state.
func zoneHoldsSig0Key(t *testing.T, kdb *KeyDB, zone, pub string) bool {
	t.Helper()
	rows, err := kdb.Query("SELECT keyrr FROM Sig0KeyStore WHERE zonename=?", zone)
	if err != nil {
		t.Fatalf("query Sig0KeyStore: %v", err)
	}
	defer rows.Close()
	for rows.Next() {
		var keyrr string
		if err := rows.Scan(&keyrr); err != nil {
			t.Fatalf("scan Sig0KeyStore: %v", err)
		}
		rr, err := dns.NewRR(keyrr)
		if err != nil {
			t.Fatalf("parse %q: %v", keyrr, err)
		}
		if k, ok := rr.(*dns.KEY); ok && k.PublicKey == pub {
			return true
		}
	}
	return false
}

// generateRolloverKey adds a key in state created, made by a roll: one whose
// UPDATE got no answer.
func generateRolloverKey(t *testing.T, kdb *KeyDB, zone string) uint16 {
	t.Helper()
	resp, err := kdb.Sig0KeyMgmt(nil, KeystorePost{
		Command:    "sig0-mgmt",
		SubCommand: "generate",
		Zone:       zone,
		Algorithm:  dns.ED25519,
		State:      Sig0StateCreated,
		Creator:    sig0RolloverCreator,
	})
	if err != nil {
		t.Fatalf("generate a pending rollover key: %v", err)
	}
	return resp.GeneratedSig0Key.KeyRR.KeyTag()
}

// A BADKEY for a delegation UPDATE, with a roll pending: the parent may have
// applied it, and the old key is then retired at the parent. The pending key
// is asked about first; trusted, the roll is finished and nothing is uploaded.
// Unknown, the roll was never applied, and the active key is uploaded as
// before.
func TestABADKEYWithARollPendingFinishesTheRollInsteadOfUploadingTheOldKey(t *testing.T) {
	for _, tc := range []struct {
		name        string
		state       uint8
		wantSettled bool
		wantErr     bool
	}{
		{"the parent trusts the pending key", edns0.KeyStateTrusted, true, false},
		{"the parent does not know the pending key", edns0.KeyStateUnknown, false, false},
		// REFUSED: not trusted, or a refusal of the moment (a rate limit).
		// Not final: the UPDATE's next attempt asks again.
		{"the parent answers REFUSED about the pending key", edns0.KeyStateBootstrapAutoOngoing, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			zd, kdb, _ := newRolloverZone(t)
			oldid := activeSig0KeyTag(t, kdb, zd.ZoneName)
			pending := generateRolloverKey(t, kdb, zd.ZoneName)
			var asked []uint16
			settled, err := zd.settlePendingRolloverAfterBADKEY(context.Background(),
				func(_ context.Context, pkc *PrivateKeyCache) (*edns0.KeyStateOption, error) {
					asked = append(asked, pkc.KeyRR.KeyTag())
					return &edns0.KeyStateOption{KeyID: pkc.KeyRR.KeyTag(), KeyState: tc.state}, nil
				})
			if settled != tc.wantSettled || (err != nil) != tc.wantErr {
				t.Fatalf("settled=%v err=%v, want settled=%v and an error: %v", settled, err, tc.wantSettled, tc.wantErr)
			}
			if err != nil && !errors.Is(err, errBootstrapTransient) {
				t.Errorf("err = %v, want errBootstrapTransient: a single REFUSED is not final", err)
			}
			if len(asked) != 1 || asked[0] != pending {
				t.Errorf("asked the parent about %v, want the pending key %d", asked, pending)
			}
			states := rolloverKeyStates(t, kdb, zd.ZoneName)
			wantActive := oldid
			if tc.wantSettled {
				wantActive = pending
				if states[oldid] != Sig0StateRetired {
					t.Errorf("old key %d is %q, want retired", oldid, states[oldid])
				}
			}
			if id := activeSig0KeyTag(t, kdb, zd.ZoneName); id != wantActive {
				t.Errorf("active key %d, want %d", id, wantActive)
			}
			assertRolloverReleased(t, kdb, zd.ZoneName)
		})
	}

	// No roll pending: nothing to ask, and the caller uploads the active key.
	zd, _, _ := newRolloverZone(t)
	settled, err := zd.settlePendingRolloverAfterBADKEY(context.Background(),
		func(context.Context, *PrivateKeyCache) (*edns0.KeyStateOption, error) {
			t.Error("asked the parent with no roll pending")
			return nil, nil
		})
	if settled || err != nil {
		t.Errorf("no roll pending: settled=%v err=%v, want neither", settled, err)
	}
}

// A roll another call finishes between the first look for pending keys and
// the claim: the key read as pending is the active key by the time the claim
// is held. The keys are read again under the claim, so the BADKEY recovery
// does not finish a roll to the active key, which would retire it and leave
// the zone no key to sign with.
func TestABADKEYRecoveryReadsThePendingKeysUnderTheRollClaim(t *testing.T) {
	zd, kdb, _ := newRolloverZone(t)
	oldid := activeSig0KeyTag(t, kdb, zd.ZoneName)
	pending := generateRolloverKey(t, kdb, zd.ZoneName)
	prev := settleClaimed
	t.Cleanup(func() { settleClaimed = prev })
	settleClaimed = func() {
		// What a roll-key that finished the pending roll leaves behind.
		pkc, _, _, _, err := kdb.GetSig0KeyByKeyid(zd.ZoneName, pending)
		if err != nil {
			t.Fatalf("read the pending key: %v", err)
		}
		sak, err := kdb.GetSig0Keys(zd.ZoneName, Sig0StateActive)
		if err != nil || len(sak.Keys) == 0 {
			t.Fatalf("read the active key: %v", err)
		}
		if err := zd.activateRolledSig0Key(pkc, sak.Keys[0]); err != nil {
			t.Fatalf("finish the roll: %v", err)
		}
	}
	settled, err := zd.settlePendingRolloverAfterBADKEY(context.Background(),
		func(_ context.Context, pkc *PrivateKeyCache) (*edns0.KeyStateOption, error) {
			return &edns0.KeyStateOption{KeyID: pkc.KeyRR.KeyTag(), KeyState: edns0.KeyStateTrusted}, nil
		})
	if settled || err != nil {
		t.Errorf("settled=%v err=%v, want nothing left to settle", settled, err)
	}
	states := rolloverKeyStates(t, kdb, zd.ZoneName)
	if states[pending] != Sig0StateActive || states[oldid] != Sig0StateRetired {
		t.Errorf("states = %v, want %d active and %d retired, as the other roll left them", states, pending, oldid)
	}
	assertRolloverReleased(t, kdb, zd.ZoneName)
}

// One of the parent's addresses did not answer the roll and another refused
// it. The first may have applied it, so the new key is asked about before it
// is thrown away: trusted, the roll is finished. A BADKEY for it, from
// whichever address answers, is the parent's word that the roll was not
// applied, and the key goes.
func TestARollRefusedAfterAnAddressDidNotAnswerAsksAboutTheNewKey(t *testing.T) {
	partly := UpdateResult{TargetStatus: map[string]TargetUpdateStatus{
		"192.0.2.53:53": {Sender: "192.0.2.53:53", Error: true, ErrorMsg: "i/o timeout"},
		"192.0.2.54:53": {Rcode: dns.RcodeRefused},
	}}
	for _, tc := range []struct {
		name     string
		probe    rolloverAnswer
		newState string // "" = the new key is gone
		wantErr  bool
	}{
		{"the parent trusts the new key", rolloverAnswer{rcode: dns.RcodeSuccess}, Sig0StateActive, false},
		{"the parent does not know the new key", rolloverAnswer{rcode: dns.RcodeBadKey}, "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			zd, kdb, fp := newRolloverZone(t, rolloverAnswer{rcode: dns.RcodeRefused, ur: partly}, tc.probe)
			_, _, gotNew, _, err := zd.RolloverSig0KeyWithParent(context.Background(), dns.ED25519, "complete")
			if (err != nil) != tc.wantErr {
				t.Fatalf("RolloverSig0KeyWithParent: err = %v, want an error: %v", err, tc.wantErr)
			}
			if len(fp.sent) != 2 {
				t.Fatalf("UPDATEs sent = %d, want the roll and a null UPDATE about the new key", len(fp.sent))
			}
			if signer := nullUpdateSigner(t, fp.sent[1], "example."); signer != gotNew {
				t.Errorf("the null UPDATE is signed by %d, want the new key %d", signer, gotNew)
			}
			states := rolloverKeyStates(t, kdb, zd.ZoneName)
			if got, present := states[gotNew]; tc.newState == "" && present {
				t.Errorf("new key %d is still in the keystore as %q", gotNew, got)
			} else if tc.newState != "" && got != tc.newState {
				t.Errorf("new key %d is %q, want %q", gotNew, got, tc.newState)
			}
		})
	}
}

// A zone that does not publish its KEY (dont-publish-key) rolls all the same:
// not publishing the new key at the apex is the zone's choice, not a failure.
// When the parent knows neither key, the new key is bootstrapped.
func TestARollOfAZoneThatDoesNotPublishItsKey(t *testing.T) {
	for _, tc := range []struct {
		name       string
		answers    []rolloverAnswer
		bootstraps int
	}{
		{"the parent takes the roll", []rolloverAnswer{{rcode: dns.RcodeSuccess}}, 0},
		{"the parent knows neither key", []rolloverAnswer{{rcode: dns.RcodeBadKey}, {rcode: dns.RcodeBadKey}}, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			zd, kdb, _ := newRolloverZone(t, tc.answers...)
			zd.SetOption(OptDontPublishKey, true)
			oldid := activeSig0KeyTag(t, kdb, zd.ZoneName)
			bootstraps := 0
			rolloverReBootstrap = func(context.Context, *ZoneData) error {
				bootstraps++
				return nil
			}
			_, _, gotNew, _, err := zd.RolloverSig0KeyWithParent(context.Background(), dns.ED25519, "complete")
			if err != nil {
				t.Fatalf("RolloverSig0KeyWithParent: %v", err)
			}
			if bootstraps != tc.bootstraps {
				t.Errorf("%d bootstraps, want %d", bootstraps, tc.bootstraps)
			}
			if keys := keyRRsFor(kdb.UpdateQ, zd.ZoneName); len(keys) != 0 {
				t.Errorf("published %d KEYs at the apex of a zone that says dont-publish-key", len(keys))
			}
			states := rolloverKeyStates(t, kdb, zd.ZoneName)
			if states[gotNew] != Sig0StateActive || states[oldid] != Sig0StateRetired {
				t.Errorf("states = %v, want %d active and %d retired", states, gotNew, oldid)
			}
		})
	}
}

// A key made by action "add" is held by the parent beside the old one. It is
// no unfinished roll: the next roll makes a fresh key and sends the roll,
// rather than switch to the added key and leave the old key trusted at the
// parent.
func TestAKeyAddedByAddIsNotTakenForAnUnfinishedRoll(t *testing.T) {
	ok := rolloverAnswer{rcode: dns.RcodeSuccess}
	zd, kdb, fp := newRolloverZone(t, ok, ok)
	oldid := activeSig0KeyTag(t, kdb, zd.ZoneName)
	_, _, added, _, err := zd.RolloverSig0KeyWithParent(context.Background(), dns.ED25519, "add")
	if err != nil {
		t.Fatalf("add: %v", err)
	}
	_, _, gotNew, _, err := zd.RolloverSig0KeyWithParent(context.Background(), dns.ED25519, "complete")
	if err != nil {
		t.Fatalf("complete: %v", err)
	}
	if len(fp.sent) != 2 {
		t.Fatalf("UPDATEs sent = %d, want the add and the roll", len(fp.sent))
	}
	if newid, signer, _ := rollShape(t, fp.sent[1], zd.ZoneName); newid != gotNew || signer != oldid {
		t.Errorf("the roll adds key %d signed by %d, want the fresh key %d signed by the old key %d", newid, signer, gotNew, oldid)
	}
	states := rolloverKeyStates(t, kdb, zd.ZoneName)
	if gotNew == added || states[gotNew] != Sig0StateActive || states[oldid] != Sig0StateRetired || states[added] != Sig0StateCreated {
		t.Errorf("states = %v after the roll to %d; want it active, %d retired, and the added key %d still created",
			states, gotNew, oldid, added)
	}
}

// assertNamesRecovery fails unless err names the setstate commands that make
// newid active and retire oldid.
func assertNamesRecovery(t *testing.T, err error, zone string, newid, oldid uint16) {
	t.Helper()
	for _, want := range []string{
		fmt.Sprintf("keystore sig0 setstate -z %s --keyid %d --state active", zone, newid),
		fmt.Sprintf("keystore sig0 setstate -z %s --keyid %d --state retired", zone, oldid),
	} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error does not name %q: %v", want, err)
		}
	}
}

// assertRolloverReleased fails unless a new rollover of zone may start.
func assertRolloverReleased(t *testing.T, kdb *KeyDB, zone string) {
	t.Helper()
	release, err := kdb.beginSig0Rollover(zone)
	if err != nil {
		t.Fatalf("rollover of %s not released: %v", zone, err)
	}
	release()
}

// Two rollovers of one zone must not run at once: each would get its new key
// accepted by the parent and make it active. A rollover of another zone is not
// held up.
func TestRolloverSig0KeyOneAtATimePerZone(t *testing.T) {
	ok := rolloverAnswer{rcode: dns.RcodeSuccess}
	zd, kdb, fp := newRolloverZone(t, ok, ok)
	other := testZone(t, "other.example.", otherRolloverZone)
	other.SetParent("example.")
	other.KeyDB = kdb
	generateSig0Key(t, kdb, other.ZoneName, Sig0StateActive)

	var refused []error
	var otherErr error
	ranOther := false
	fp.during = func(m *dns.Msg) {
		if len(m.Ns) == 0 || m.Ns[0].Header().Name != zd.ZoneName {
			return
		}
		_, _, _, _, err := zd.RolloverSig0KeyWithParent(context.Background(), dns.ED25519, "complete")
		refused = append(refused, err)
		if release, err := kdb.beginSig0Rollover("CHILD.Example"); err == nil {
			release()
			t.Error("the rollover guard is not keyed on the canonical zone name")
		}
		if !ranOther {
			ranOther = true
			_, _, _, _, otherErr = other.RolloverSig0KeyWithParent(context.Background(), dns.ED25519, "add")
		}
	}

	if _, _, _, _, err := zd.RolloverSig0KeyWithParent(context.Background(), dns.ED25519, "complete"); err != nil {
		t.Fatalf("RolloverSig0KeyWithParent: %v", err)
	}
	if len(refused) != 1 {
		t.Fatalf("second rollovers tried = %d, want one, during the roll's UPDATE", len(refused))
	}
	for i, err := range refused {
		if err == nil || !strings.Contains(err.Error(), "a SIG(0) rollover for child.example. is already running") {
			t.Errorf("second rollover during UPDATE %d: err = %v, want it refused", i+1, err)
		}
	}
	if otherErr != nil {
		t.Errorf("rollover of another zone was held up: %v", otherErr)
	}
	if states := rolloverKeyStates(t, kdb, zd.ZoneName); len(states) != 2 {
		t.Errorf("keys after one rollover = %v, want the old and the new key only", states)
	}
	assertRolloverReleased(t, kdb, zd.ZoneName)
}

// The rollover guard folds a zone name as RFC 4343 does, US-ASCII only. Two
// names that differ only in an octet outside it are two zones, and a rollover
// of one does not hold up the other's. dns.CanonicalName rewrote both octets to
// U+FFFD, and the two zones shared one claim.
func TestRolloverClaimKeepsNonASCIIOctetsApart(t *testing.T) {
	kdb := &KeyDB{}
	release, err := kdb.beginSig0Rollover("a\xff.example.")
	if err != nil {
		t.Fatalf("claiming a\\xff.example.: %v", err)
	}
	defer release()
	if other, err := kdb.beginSig0Rollover("a\xfe.example."); err != nil {
		t.Errorf("a rollover of a\\xfe.example. was refused while one of a\\xff.example. ran: %v", err)
	} else {
		other()
	}
	if same, err := kdb.beginSig0Rollover("A\xff.Example"); err == nil {
		same()
		t.Error("A\\xff.Example got a claim of its own; it is a\\xff.example., which holds one")
	}
}

// setstate on a key that is not there is an error, not only a message, so a
// caller changing several states in one transaction can roll back.
func TestSig0SetstateMissingKeyIsAnError(t *testing.T) {
	kdb := newTestKeyDB(t)
	zone := "child.example."
	id := generateSig0Key(t, kdb, zone, Sig0StateCreated)
	setstate := func(keyid uint16) error {
		_, err := kdb.Sig0KeyMgmt(nil, KeystorePost{Command: "sig0-mgmt", SubCommand: "setstate",
			Keyname: zone, Keyid: keyid, State: Sig0StateActive})
		return err
	}
	if err := setstate(id + 1); err == nil {
		t.Error("setstate on a missing key returned no error")
	}
	if err := setstate(id); err != nil {
		t.Fatalf("setstate on key %d: %v", id, err)
	}
	if states := rolloverKeyStates(t, kdb, zone); states[id] != Sig0StateActive {
		t.Errorf("key %d is %q, want active", id, states[id])
	}
}

// The roll accepted, then the local state change fails. It rolls back whole,
// so the old key is not left retired with nothing active, and since the
// parent trusts only the new key the error names the setstate commands that
// finish the roll.
func TestRolloverSig0KeyActivationFailure(t *testing.T) {
	ok := rolloverAnswer{rcode: dns.RcodeSuccess}
	zd, kdb, fp := newRolloverZone(t, ok)
	oldid := activeSig0KeyTag(t, kdb, zd.ZoneName)
	fp.during = func(m *dns.Msg) {
		// During the roll: the new key's row goes away.
		newid, _, _ := rollShape(t, m, zd.ZoneName)
		if _, err := kdb.DB.Exec("DELETE FROM Sig0KeyStore WHERE zonename=? AND keyid=?", zd.ZoneName, newid); err != nil {
			t.Fatalf("delete new key: %v", err)
		}
	}

	_, _, gotNew, _, err := zd.RolloverSig0KeyWithParent(context.Background(), dns.ED25519, "complete")
	if err == nil {
		t.Fatal("RolloverSig0KeyWithParent succeeded with the new key gone")
	}
	assertNamesRecovery(t, err, zd.ZoneName, gotNew, oldid)
	assertKeystoreFree(t, kdb)
	if states := rolloverKeyStates(t, kdb, zd.ZoneName); states[oldid] != Sig0StateActive {
		t.Errorf("old key %d is %q after the failed state change, want active", oldid, states[oldid])
	}
	assertRolloverReleased(t, kdb, zd.ZoneName)
}
