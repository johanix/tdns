/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 *
 * The UPDATE Receiver of draft-ietf-dnsop-delegation-mgmt-via-ddns-03: its
 * checks of §"Processing the UPDATE in the UPDATE Receiver", the null UPDATE,
 * replay protection, the algorithm deny list, and the OPT in its responses.
 */
package tdns

import (
	"context"
	"crypto"
	"database/sql"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"testing"
	"time"

	edns0 "github.com/johanix/tdns/v2/edns0"
	"github.com/miekg/dns"
)

// r03Parent is example., delegating child.example., which takes child
// updates, with a child policy that allows KEY and NS.
func r03Parent(t *testing.T) (*ZoneData, *KeyDB) {
	t.Helper()
	kdb := newTestKeyDB(t)
	zd := cuParentZone(t)
	zd.KeyDB = kdb
	zd.Logger = log.New(os.Stderr, "", 0)
	zd.Options = map[ZoneOption]bool{OptAllowChildUpdates: true}
	zd.UpdatePolicy = UpdatePolicy{
		Child: UpdatePolicyDetail{Type: "selfsub", RRtypes: map[uint16]bool{dns.TypeKEY: true, dns.TypeNS: true}, TTL: 3600},
	}
	registerZones(t, zd)
	nullUpdates.reset()
	t.Cleanup(nullUpdates.reset)
	bootstrapUpdates.reset()
	t.Cleanup(bootstrapUpdates.reset)
	return zd, kdb
}

// r03StoreKey stores key in the truststore, as a bootstrap leaves it, and
// trusts it when trusted is set.
func r03StoreKey(t *testing.T, kdb *KeyDB, key *dns.KEY, trusted bool) {
	t.Helper()
	if _, err := kdb.Sig0TrustMgmt(nil, TruststorePost{
		Command: "child-sig0-mgmt", SubCommand: "add", Src: "child-update",
		Keyname: key.Hdr.Name, Keyid: int(key.KeyTag()), KeyRR: key.String(), Validated: true,
	}); err != nil {
		t.Fatalf("storing %s keyid %d: %v", key.Hdr.Name, key.KeyTag(), err)
	}
	if !trusted {
		return
	}
	if _, err := kdb.Sig0TrustMgmt(nil, TruststorePost{
		Command: "child-sig0-mgmt", SubCommand: "trust", Keyname: key.Hdr.Name, Keyid: int(key.KeyTag()),
	}); err != nil {
		t.Fatalf("trusting %s keyid %d: %v", key.Hdr.Name, key.KeyTag(), err)
	}
}

// r03Signed is an UPDATE of zone with update section ns, an OPT, and a SIG(0)
// by key whose inception is now+incOff and expiration now+expOff. The
// signature bytes are not real: stubSig0Verify decides whether it verifies.
func r03Signed(t *testing.T, zone string, key *dns.KEY, incOff, expOff time.Duration, ns ...dns.RR) *dns.Msg {
	t.Helper()
	m := new(dns.Msg)
	m.SetUpdate(zone)
	m.SetEdns0(1232, false)
	m.Ns = ns
	sig := new(dns.SIG)
	sig.Hdr = dns.RR_Header{Name: ".", Rrtype: dns.TypeSIG, Class: dns.ClassANY}
	sig.RRSIG.KeyTag = key.KeyTag()
	sig.RRSIG.SignerName = key.Hdr.Name
	sig.RRSIG.Algorithm = key.Algorithm
	sig.RRSIG.Inception = uint32(time.Now().Add(incOff).Unix())
	sig.RRSIG.Expiration = uint32(time.Now().Add(expOff).Unix())
	m.Extra = append(m.Extra, sig)
	return m
}

// r03Respond runs r through UpdateResponder with a stand-in ZoneUpdater that
// reports every update applied. It returns the answer and the update the
// ZoneUpdater was handed, if any.
func r03Respond(t *testing.T, zd *ZoneData, r *dns.Msg) (*dns.Msg, *UpdateRequest, *UpdateStatus) {
	t.Helper()
	return r03RespondFrom(t, zd, r, "")
}

// r03RespondFrom is r03Respond for an UPDATE from source address src; ""
// is the writer's own (127.0.0.1).
func r03RespondFrom(t *testing.T, zd *ZoneData, r *dns.Msg, src string) (*dns.Msg, *UpdateRequest, *UpdateStatus) {
	t.Helper()
	updateq := make(chan UpdateRequest, 1)
	got := make(chan UpdateRequest, 1)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		select {
		case ur := <-updateq:
			got <- ur
			ur.Resp <- ZoneUpdateResult{Applied: true}
		case <-ctx.Done():
		}
	}()
	w := &r03Writer{ch: make(chan *dns.Msg, 1)}
	dur := &DnsUpdateRequest{ResponseWriter: w, Msg: r, Qname: r.Question[0].Name, Status: &UpdateStatus{SourceAddr: src}}
	_ = UpdateResponder(ctx, dur, updateq)
	// An approved update is answered once applied, from a goroutine of its
	// own (answerWhenApplied); a refusal at once.
	var ans *dns.Msg
	select {
	case ans = <-w.ch:
	case <-time.After(5 * time.Second):
		t.Fatal("UpdateResponder wrote no response")
	}
	select {
	case ur := <-got:
		return ans, &ur, dur.Status
	default:
		return ans, nil, dur.Status
	}
}

// r03Writer is a captureWriter that hands the response over a channel, for a
// response written from another goroutine.
type r03Writer struct {
	captureWriter
	ch chan *dns.Msg
}

func (w *r03Writer) WriteMsg(m *dns.Msg) error {
	w.ch <- m
	return nil
}

func r03WantAnswer(t *testing.T, what string, ans *dns.Msg, rcode int, ede uint16) {
	t.Helper()
	if ans.Rcode != rcode {
		t.Errorf("%s: rcode %s, want %s", what, dns.RcodeToString[ans.Rcode], dns.RcodeToString[rcode])
	}
	found, code, _ := edns0.ExtractEDEFromMsg(ans)
	switch {
	case ede == 0 && found:
		t.Errorf("%s: EDE %d (%s), want none", what, code, edns0.EDECodeToString[code])
	case ede != 0 && (!found || code != ede):
		t.Errorf("%s: EDE %d (found %v), want %d (%s)", what, code, found, ede, edns0.EDECodeToString[ede])
	}
	if _, err := ans.Pack(); err != nil {
		t.Errorf("%s: the answer does not pack: %v", what, err)
	}
}

func r03ChildKey(t *testing.T) *dns.KEY {
	t.Helper()
	k := discoveredTestKey(t).Key
	return &k
}

// The null UPDATE (§"Rolling the SIG(0) Key and Re-bootstrapping"): an
// UPDATE with an empty Update Section, by which a child asks about the state
// of its key. Unknown key: BADKEY. Known, not trusted: REFUSED with the
// bootstrap state. Trusted: NOERROR, answered by the UpdateResponder itself,
// never handed to the ZoneUpdater, and with an OPT because the request had
// one.
func TestNullUpdateReportsTheStateOfTheKey(t *testing.T) {
	stubSig0Verify(t)

	t.Run("unknown key", func(t *testing.T) {
		zd, _ := r03Parent(t)
		key := r03ChildKey(t)
		ans, ur, us := r03Respond(t, zd, r03Signed(t, zd.ZoneName, key, -time.Minute, 4*time.Minute))
		r03WantAnswer(t, "null UPDATE, unknown key", ans, dns.RcodeBadKey, edns0.EDESig0KeyNotKnown)
		if us.Type != updateTypeNull {
			t.Errorf("classified as %q, want %q", us.Type, updateTypeNull)
		}
		if ur != nil {
			t.Error("a null UPDATE reached the ZoneUpdater")
		}
	})

	t.Run("known, not trusted", func(t *testing.T) {
		zd, kdb := r03Parent(t)
		key := r03ChildKey(t)
		r03StoreKey(t, kdb, key, false)
		ans, ur, _ := r03Respond(t, zd, r03Signed(t, zd.ZoneName, key, -time.Minute, 4*time.Minute))
		r03WantAnswer(t, "null UPDATE, known key", ans, dns.RcodeRefused, edns0.EDESig0KeyKnownButNotTrusted)
		if ur != nil {
			t.Error("a null UPDATE reached the ZoneUpdater")
		}
	})

	t.Run("trusted", func(t *testing.T) {
		zd, kdb := r03Parent(t)
		key := r03ChildKey(t)
		r03StoreKey(t, kdb, key, true)
		r := r03Signed(t, zd.ZoneName, key, -time.Minute, 4*time.Minute)
		ans, ur, us := r03Respond(t, zd, r)
		r03WantAnswer(t, "null UPDATE, trusted key", ans, dns.RcodeSuccess, 0)
		if ur != nil {
			t.Error("a null UPDATE was handed to the ZoneUpdater; it changes nothing and is answered by the UpdateResponder")
		}
		if ans.IsEdns0() == nil {
			t.Error("the NOERROR answer to a null UPDATE with an OPT has none (RFC 6891 section 7)")
		}
		// Accepted, so its inception is the key's last accepted inception.
		want := r.Extra[len(r.Extra)-1].(*dns.SIG).RRSIG.Inception
		if sk, err := kdb.FindSig0TrustedKey(key.Hdr.Name, key.KeyTag()); err != nil || sk == nil || sk.LastInception != want {
			t.Errorf("last inception after an accepted null UPDATE: %+v (err %v), want %d", sk, err, want)
		}
		if us.AcceptedInception != want {
			t.Errorf("Status.AcceptedInception = %d, want %d", us.AcceptedInception, want)
		}
	})
}

// Null UPDATEs are rate-limited per child (§"Denial of Service"), and only
// once a signature has verified: forged null UPDATEs in a child's name do not
// use up its allowance.
func TestNullUpdatesAreRateLimitedPerChild(t *testing.T) {
	zd, kdb := r03Parent(t)
	key := r03ChildKey(t)
	r03StoreKey(t, kdb, key, true)

	// Forged ones first: they fail at check 3 and cost the child nothing.
	stubSig0Verify(t, key.KeyTag())
	for i := 0; i < 2*nullUpdateBurst; i++ {
		ans, _, _ := r03Respond(t, zd, r03Signed(t, zd.ZoneName, key, -time.Minute, 4*time.Minute))
		if i == 0 {
			r03WantAnswer(t, "forged null UPDATE", ans, dns.RcodeRefused, edns0.EDESig0BadSignature)
		}
	}

	stubSig0Verify(t)
	for i := 0; i < nullUpdateBurst; i++ {
		ans, _, _ := r03Respond(t, zd, r03Signed(t, zd.ZoneName, key, -time.Minute, 4*time.Minute))
		if ans.Rcode != dns.RcodeSuccess {
			t.Fatalf("null UPDATE %d of a burst of %d: rcode %s; forged ones used up the allowance, or the burst is smaller than %d",
				i+1, nullUpdateBurst, dns.RcodeToString[ans.Rcode], nullUpdateBurst)
		}
	}
	ans, ur, _ := r03Respond(t, zd, r03Signed(t, zd.ZoneName, key, -time.Minute, 4*time.Minute))
	r03WantAnswer(t, "null UPDATE past the burst", ans, dns.RcodeRefused, edns0.EDENullUpdateRateLimited)
	if ur != nil {
		t.Error("a rate-limited null UPDATE reached the ZoneUpdater")
	}
}

// The bucket refills one token per nullUpdateRefill, up to nullUpdateBurst.
func TestNullUpdateLimiterRefills(t *testing.T) {
	l := &updateRateLimiter{buckets: map[string]*nullUpdateBucket{}}
	t0 := time.Now()
	for i := 0; i < nullUpdateBurst; i++ {
		if !l.allow("child.example.", t0) {
			t.Fatalf("token %d of %d refused", i+1, nullUpdateBurst)
		}
	}
	if l.allow("CHILD.example.", t0) {
		t.Error("a token past the burst was given (the name differing only in case is the same child)")
	}
	if !l.allow("other.example.", t0) {
		t.Error("another child's allowance was used up by this one")
	}
	if !l.allow("child.example.", t0.Add(nullUpdateRefill)) {
		t.Error("no token after one refill interval")
	}
	if l.allow("child.example.", t0.Add(nullUpdateRefill)) {
		t.Error("two tokens after one refill interval")
	}
}

// Check 1 (format), for a delegation-management UPDATE: no OPT is FORMERR,
// and the answer has no OPT (and so no EDE), because the request had none.
// An UPDATE that changes both the delegation and the KEY RRset is FORMERR,
// with the format-error EDE.
func TestCheck1FormatErrors(t *testing.T) {
	stubSig0Verify(t)

	t.Run("no OPT", func(t *testing.T) {
		zd, kdb := r03Parent(t)
		key := r03ChildKey(t)
		r03StoreKey(t, kdb, key, true)
		r := r03Signed(t, zd.ZoneName, key, -time.Minute, 4*time.Minute,
			mustRR(t, "child.example. 3600 IN NS ns2.child.example."))
		r.Extra = r.Extra[1:] // drop the OPT, keep the SIG
		if r.IsEdns0() != nil {
			t.Fatal("fixture: the request still has an OPT")
		}
		ans, ur, _ := r03Respond(t, zd, r)
		r03WantAnswer(t, "delegation UPDATE without an OPT", ans, dns.RcodeFormatError, 0)
		if ans.IsEdns0() != nil {
			t.Error("the answer to a request without an OPT has one (RFC 6891 section 7)")
		}
		if ur != nil {
			t.Error("a malformed UPDATE reached the ZoneUpdater")
		}
	})

	t.Run("null UPDATE without an OPT", func(t *testing.T) {
		zd, kdb := r03Parent(t)
		key := r03ChildKey(t)
		r03StoreKey(t, kdb, key, true)
		r := r03Signed(t, zd.ZoneName, key, -time.Minute, 4*time.Minute)
		r.Extra = r.Extra[1:]
		ans, _, _ := r03Respond(t, zd, r)
		r03WantAnswer(t, "null UPDATE without an OPT", ans, dns.RcodeFormatError, 0)
	})

	t.Run("KEY and delegation records mixed", func(t *testing.T) {
		zd, kdb := r03Parent(t)
		key := r03ChildKey(t)
		r03StoreKey(t, kdb, key, true)
		ans, ur, us := r03Respond(t, zd, r03Signed(t, zd.ZoneName, key, -time.Minute, 4*time.Minute,
			mustRR(t, "child.example. 3600 IN NS ns2.child.example."), key))
		r03WantAnswer(t, "mixed UPDATE", ans, dns.RcodeFormatError, edns0.EDESig0FormatError)
		if !us.KeyAndDelegationMixed {
			t.Error("the mixed UPDATE was not recognised as one")
		}
		if ur != nil {
			t.Error("a mixed UPDATE reached the ZoneUpdater")
		}
	})
}

// Check 3: a signature that does not verify is REFUSED, never BADSIG (which
// under EDNS is BADVERS).
func TestABadSignatureIsRefused(t *testing.T) {
	zd, kdb := r03Parent(t)
	key := r03ChildKey(t)
	r03StoreKey(t, kdb, key, true)
	stubSig0Verify(t, key.KeyTag())
	ans, ur, _ := r03Respond(t, zd, r03Signed(t, zd.ZoneName, key, -time.Minute, 4*time.Minute,
		mustRR(t, "child.example. 3600 IN NS ns2.child.example.")))
	r03WantAnswer(t, "bad signature", ans, dns.RcodeRefused, edns0.EDESig0BadSignature)
	if ur != nil {
		t.Error("an UPDATE whose signature did not verify reached the ZoneUpdater")
	}
}

// Check 3, the times (§"Replay"): now between inception and expiration
// (MUST), inception at most 5 minutes in the past and expiration at most 5
// minutes in the future (SHOULD, done), inception no earlier than the last
// accepted one; an equal inception is an identical retransmission and is
// accepted.
func TestSig0TimeVerdict(t *testing.T) {
	now := time.Now()
	at := func(d time.Duration) uint32 { return uint32(now.Add(d).Unix()) }
	last := at(-2 * time.Minute)
	for _, tc := range []struct {
		name     string
		inc, exp uint32
		last     uint32
		want     uint16
	}{
		{"inside the window", at(-2 * time.Minute), at(3 * time.Minute), 0, 0},
		{"the edges of the window", at(-5 * time.Minute), at(5 * time.Minute), 0, 0},
		{"inception in the future", at(30 * time.Second), at(3 * time.Minute), 0, edns0.EDESig0BadTime},
		{"expired", at(-4 * time.Minute), at(-time.Second), 0, edns0.EDESig0BadTime},
		{"inception more than 5 minutes ago", at(-5*time.Minute - 2*time.Second), at(3 * time.Minute), 0, edns0.EDESig0BadTime},
		{"expiration more than 5 minutes ahead", at(-time.Minute), at(5*time.Minute + 2*time.Second), 0, edns0.EDESig0BadTime},
		{"an hour ahead, as tdns signed before", at(-time.Minute), at(time.Hour), 0, edns0.EDESig0BadTime},
		{"earlier than the last accepted", at(-3 * time.Minute), at(3 * time.Minute), last, edns0.EDESig0Replayed},
		{"equal to the last accepted", last, at(3 * time.Minute), last, 0},
		{"later than the last accepted", at(-time.Minute), at(3 * time.Minute), last, 0},
	} {
		if got := sig0TimeVerdict(tc.inc, tc.exp, tc.last, now); got != tc.want {
			t.Errorf("%s: verdict %d (%s), want %d (%s)", tc.name, got, edns0.EDECodeToString[got], tc.want, edns0.EDECodeToString[tc.want])
		}
	}
}

// The same rules on the wire: BADTIME, with the EDE that says which, and
// BADTIME wins over a signature that would not have verified anyway.
func TestBadTimeOnTheWire(t *testing.T) {
	ns := func() dns.RR { return mustRR(t, "child.example. 3600 IN NS ns2.child.example.") }

	t.Run("outside the 5-minute window", func(t *testing.T) {
		zd, kdb := r03Parent(t)
		key := r03ChildKey(t)
		r03StoreKey(t, kdb, key, true)
		stubSig0Verify(t)
		ans, _, _ := r03Respond(t, zd, r03Signed(t, zd.ZoneName, key, -time.Minute, time.Hour, ns()))
		r03WantAnswer(t, "expiration an hour ahead", ans, dns.RcodeBadTime, edns0.EDESig0BadTime)
		ans, _, _ = r03Respond(t, zd, r03Signed(t, zd.ZoneName, key, -10*time.Minute, time.Minute, ns()))
		r03WantAnswer(t, "inception 10 minutes ago", ans, dns.RcodeBadTime, edns0.EDESig0BadTime)
		stubSig0Verify(t, key.KeyTag())
		ans, _, _ = r03Respond(t, zd, r03Signed(t, zd.ZoneName, key, time.Minute, 4*time.Minute, ns()))
		r03WantAnswer(t, "inception in the future, and a bad signature", ans, dns.RcodeBadTime, edns0.EDESig0BadTime)
	})

	t.Run("replayed", func(t *testing.T) {
		zd, kdb := r03Parent(t)
		key := r03ChildKey(t)
		r03StoreKey(t, kdb, key, true)
		stubSig0Verify(t)
		// An accepted null UPDATE records its inception...
		accepted := r03Signed(t, zd.ZoneName, key, -time.Minute, 4*time.Minute)
		if ans, _, _ := r03Respond(t, zd, accepted); ans.Rcode != dns.RcodeSuccess {
			t.Fatalf("fixture: null UPDATE rcode %s, want NOERROR", dns.RcodeToString[ans.Rcode])
		}
		// ...an earlier one is a replay...
		ans, _, _ := r03Respond(t, zd, r03Signed(t, zd.ZoneName, key, -2*time.Minute, 4*time.Minute))
		r03WantAnswer(t, "earlier inception", ans, dns.RcodeBadTime, edns0.EDESig0Replayed)
		// ...and the same one again is a retransmission, accepted.
		ans, _, _ = r03Respond(t, zd, accepted)
		r03WantAnswer(t, "equal inception", ans, dns.RcodeSuccess, 0)
	})
}

// last_inception is kept in the truststore row: written by
// RecordSig0Inception, read by FindSig0TrustedKey, and kept when the row is
// replaced (INSERT OR REPLACE resets every column it does not name).
func TestLastInceptionIsPersisted(t *testing.T) {
	_, kdb := r03Parent(t)
	key := r03ChildKey(t)
	r03StoreKey(t, kdb, key, true)
	const inc = 1765000000
	if err := kdb.RecordSig0Inception(key.Hdr.Name, key.KeyTag(), inc); err != nil {
		t.Fatalf("RecordSig0Inception: %v", err)
	}
	if sk, err := kdb.FindSig0TrustedKey(key.Hdr.Name, key.KeyTag()); err != nil || sk == nil || sk.LastInception != inc {
		t.Fatalf("after RecordSig0Inception: %+v (err %v), want last inception %d", sk, err, inc)
	}
	// The row replaced, as a re-upload of the same key does.
	r03StoreKey(t, kdb, key, false)
	if sk, err := kdb.FindSig0TrustedKey(key.Hdr.Name, key.KeyTag()); err != nil || sk == nil || sk.LastInception != inc {
		t.Errorf("after the row was replaced: %+v (err %v), want last inception %d kept", sk, err, inc)
	}
}

// An existing database gains last_inception through dbMigrateSchema, 0 for
// every row it already holds (no UPDATE accepted with the key is remembered).
func TestSig0TrustStoreMigrationAddsLastInception(t *testing.T) {
	f := filepath.Join(t.TempDir(), "old.db")
	db, err := sql.Open("sqlite3", f)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`CREATE TABLE Sig0TrustStore (
id INTEGER PRIMARY KEY, zonename TEXT, keyid INTEGER, validated INTEGER DEFAULT 0,
trusted INTEGER DEFAULT 0, dnssecvalidated INTEGER DEFAULT 0, source TEXT, keyrr TEXT, comment TEXT,
UNIQUE (zonename, keyid))`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO Sig0TrustStore (zonename, keyid, source, keyrr) VALUES ('old.example.', 1, 'file', 'x')`); err != nil {
		t.Fatal(err)
	}
	dbMigrateSchema(db)
	if !dbColumnExists(db, "Sig0TrustStore", "last_inception") {
		t.Fatal("column last_inception missing after migration")
	}
	var last int64
	if err := db.QueryRow(`SELECT last_inception FROM Sig0TrustStore WHERE zonename='old.example.'`).Scan(&last); err != nil {
		t.Fatal(err)
	}
	if last != 0 {
		t.Errorf("pre-existing row: last_inception=%d, want 0", last)
	}
}

// Check 5: a delegation-management UPDATE is allowed only when signed by the
// child's own trusted key. A trusted key of the parent itself is refused; the
// child's key is accepted, and its inception recorded.
func TestCheck5SignerMustBeTheChild(t *testing.T) {
	stubSig0Verify(t)

	t.Run("an ancestor's key is refused", func(t *testing.T) {
		zd, kdb := r03Parent(t)
		parentKey := mustRR(t, "example. 3600 IN KEY 256 3 15 kR7NlEmXPWWDCFZmJqFhOJjHtBSKuLnCJHBTLzNJnUE=").(*dns.KEY)
		r03StoreKey(t, kdb, parentKey, true)
		ans, ur, _ := r03Respond(t, zd, r03Signed(t, zd.ZoneName, parentKey, -time.Minute, 4*time.Minute,
			mustRR(t, "child.example. 3600 IN NS ns2.child.example.")))
		r03WantAnswer(t, "child's delegation signed by the parent's key", ans, dns.RcodeRefused, edns0.EDEZoneUpdateOwnerOutsidePolicy)
		if ur != nil {
			t.Error("an UPDATE of a child's delegation signed by the parent's key reached the ZoneUpdater")
		}
	})

	t.Run("the child's key is accepted", func(t *testing.T) {
		zd, kdb := r03Parent(t)
		key := r03ChildKey(t)
		r03StoreKey(t, kdb, key, true)
		next := mustRR(t, "child.example. 3600 IN KEY 256 3 15 AwEAAcMnWBKLuvG7VOZvqvT5kOxjuNGZkgJoRZWr6dsLPFCH+xLPnIzKq0aVAWjXCu8vGKhOFtgD1LHYQMFvXHOaSCUt").(*dns.KEY)
		r := r03Signed(t, zd.ZoneName, key, -time.Minute, 4*time.Minute, next)
		ans, ur, us := r03Respond(t, zd, r)
		r03WantAnswer(t, "the child adding a key with its trusted key", ans, dns.RcodeSuccess, 0)
		if ur == nil || ur.Cmd != updateTypeTruststore {
			t.Fatalf("not handed to the ZoneUpdater as a %s: %+v", updateTypeTruststore, ur)
		}
		want := r.Extra[len(r.Extra)-1].(*dns.SIG).RRSIG.Inception
		if sk, _ := kdb.FindSig0TrustedKey(key.Hdr.Name, key.KeyTag()); sk == nil || sk.LastInception != want {
			t.Errorf("the authorizing key's last inception: %+v, want %d", sk, want)
		}
		if us.AcceptedKeyid != key.KeyTag() {
			t.Errorf("Status.AcceptedKeyid = %d, want the authorizing key %d", us.AcceptedKeyid, key.KeyTag())
		}
	})
}

// authorizedChildSigner, the rule itself: validated, trusted, and named
// exactly as the child, case aside.
func TestAuthorizedChildSigner(t *testing.T) {
	signer := func(name string, validated, trusted bool) Sig0UpdateSigner {
		return Sig0UpdateSigner{Name: name, Validated: validated, Sig0Key: &Sig0Key{Name: name, Trusted: trusted}}
	}
	for _, tc := range []struct {
		name    string
		signers []Sig0UpdateSigner
		want    string
	}{
		{"the child", []Sig0UpdateSigner{signer("child.example.", true, true)}, "child.example."},
		{"the child, other case", []Sig0UpdateSigner{signer("CHILD.Example.", true, true)}, "CHILD.Example."},
		{"the parent", []Sig0UpdateSigner{signer("example.", true, true)}, ""},
		{"a name below the child", []Sig0UpdateSigner{signer("sub.child.example.", true, true)}, ""},
		{"the child, not trusted", []Sig0UpdateSigner{signer("child.example.", true, false)}, ""},
		{"the child, did not verify", []Sig0UpdateSigner{signer("child.example.", false, true)}, ""},
		{"the parent and the child", []Sig0UpdateSigner{signer("example.", true, true), signer("child.example.", true, true)}, "child.example."},
	} {
		got := authorizedChildSigner(&UpdateStatus{ChildZone: "child.example.", Signers: tc.signers})
		switch {
		case tc.want == "" && got != nil:
			t.Errorf("%s: authorized %s, want none", tc.name, got.Name)
		case tc.want != "" && (got == nil || got.Name != tc.want):
			t.Errorf("%s: authorized %v, want %s", tc.name, got, tc.want)
		}
	}
}

// The algorithm deny list: RSAMD5, DSA, RSASHA1, DSA-NSEC3-SHA1,
// RSASHA1-NSEC3-SHA1 and ECC-GOST, which RFC 9904 makes MUST NOT for DNSSEC
// signing. Nothing else.
func TestSig0AlgorithmDenyList(t *testing.T) {
	for alg := 0; alg < 256; alg++ {
		want := false
		switch uint8(alg) {
		case dns.RSAMD5, dns.DSA, dns.RSASHA1, dns.DSANSEC3SHA1, dns.RSASHA1NSEC3SHA1, dns.ECCGOST:
			want = true
		}
		if got := sig0AlgorithmRefused(uint8(alg)); got != want {
			t.Errorf("algorithm %d: refused=%v, want %v", alg, got, want)
		}
	}
}

// A stored key of a denied algorithm signs nothing: REFUSED, with the EDE
// that says why. Not BADKEY, which would send the child to bootstrap the same
// key again.
func TestADeniedAlgorithmIsRefused(t *testing.T) {
	zd, kdb := r03Parent(t)
	stubSig0Verify(t)
	key := mustRR(t, "child.example. 3600 IN KEY 256 3 5 AwEAAcMnWBKLuvG7VOZvqvT5kOxjuNGZkgJoRZWr6dsLPFCH+xLPnIzKq0aVAWjXCu8vGKhOFtgD1LHYQMFvXHOaSCUt").(*dns.KEY)
	r03StoreKey(t, kdb, key, true)
	ans, ur, _ := r03Respond(t, zd, r03Signed(t, zd.ZoneName, key, -time.Minute, 4*time.Minute,
		mustRR(t, "child.example. 3600 IN NS ns2.child.example.")))
	r03WantAnswer(t, "RSASHA1 key", ans, dns.RcodeRefused, edns0.EDESig0AlgorithmNotAccepted)
	if ur != nil {
		t.Error("an UPDATE signed with a denied algorithm reached the ZoneUpdater")
	}

	// And a bootstrap of such a key is refused the same way.
	zd2, _ := r03Parent(t)
	other := mustRR(t, "child.example. 3600 IN KEY 256 3 7 AwEAAcMnWBKLuvG7VOZvqvT5kOxjuNGZkgJoRZWr6dsLPFCH+xLPnIzKq0aVAWjXCu8vGKhOFtgD1LHYQMFvXHOaSCUs").(*dns.KEY)
	del2 := dns.Copy(other)
	del2.Header().Class, del2.Header().Ttl = dns.ClassANY, 0
	ans, ur, _ = r03Respond(t, zd2, r03Signed(t, zd2.ZoneName, other, -time.Minute, 4*time.Minute, del2, other))
	r03WantAnswer(t, "bootstrap of an RSASHA1-NSEC3-SHA1 key", ans, dns.RcodeRefused, edns0.EDESig0AlgorithmNotAccepted)
	if ur != nil {
		t.Error("a bootstrap of a key with a denied algorithm reached the ZoneUpdater")
	}
}

// The bootstrap UPDATE end to end, under the default policy: NOERROR, handed
// to the ZoneUpdater as a TRUSTSTORE-UPDATE that writes nothing in the zone,
// carrying the inception the stored key starts from, with an OPT in the
// answer.
func TestTheBootstrapUpdateIsAcceptedUnderTheDefaultPolicy(t *testing.T) {
	zd, _ := r03Parent(t)
	zd.DelegationPolicy = nil
	stubSig0Verify(t)
	key := r03ChildKey(t)
	del := dns.Copy(key)
	del.Header().Class, del.Header().Ttl = dns.ClassANY, 0
	r := r03Signed(t, zd.ZoneName, key, -time.Minute, 4*time.Minute, del, key)

	ans, ur, us := r03Respond(t, zd, r)
	r03WantAnswer(t, "bootstrap UPDATE", ans, dns.RcodeSuccess, 0)
	if ans.IsEdns0() == nil {
		t.Error("the NOERROR answer to an UPDATE with an OPT has none (RFC 6891 section 7)")
	}
	if ur == nil || ur.Cmd != updateTypeTruststore {
		t.Fatalf("not handed to the ZoneUpdater as a %s: %+v", updateTypeTruststore, ur)
	}
	if us.ValidatedByTrustedKey {
		t.Error("the self-signed key was taken as trusted")
	}
	want := r.Extra[len(r.Extra)-1].(*dns.SIG).RRSIG.Inception
	if us.AcceptedKeyid != key.KeyTag() || us.AcceptedInception != want || us.AcceptedKeyName != key.Hdr.Name {
		t.Errorf("accepted key %s %d inception %d, want %s %d %d",
			us.AcceptedKeyName, us.AcceptedKeyid, us.AcceptedInception, key.Hdr.Name, key.KeyTag(), want)
	}
}

// A bootstrap ceremony for a name that is not delegated, in a zone that takes
// updates of its own data, is refused: SIG(0) keys are kept only for
// delegated children. It used to reach the truststore, re-typed by
// ValidateUpdate past the delegation checks.
func TestACeremonyForANonDelegatedNameIsRefused(t *testing.T) {
	zd, _ := r03Parent(t)
	zd.Options = map[ZoneOption]bool{OptAllowUpdates: true, OptAllowChildUpdates: true}
	zd.UpdatePolicy.Zone = UpdatePolicyDetail{Type: "selfsub", RRtypes: map[uint16]bool{dns.TypeKEY: true}, TTL: 3600}
	stubSig0Verify(t)
	key := mustRR(t, "www.example. 3600 IN KEY 256 3 15 kR7NlEmXPWWDCFZmJqFhOJjHtBSKuLnCJHBTLzNJnUE=").(*dns.KEY)
	del := dns.Copy(key)
	del.Header().Class, del.Header().Ttl = dns.ClassANY, 0

	ans, ur, _ := r03Respond(t, zd, r03Signed(t, zd.ZoneName, key, -time.Minute, 4*time.Minute, del, key))
	r03WantAnswer(t, "ceremony for www.example.", ans, dns.RcodeRefused, edns0.EDEZoneUpdateOwnerOutsidePolicy)
	if ur != nil {
		t.Error("a ceremony for a name that is not delegated reached the ZoneUpdater")
	}
}

// NOTIFY: an OPT in the response if and only if the request had one, with
// the request's DO bit.
func TestNotifyResponseMirrorsTheOPT(t *testing.T) {
	notify := func(withOPT, do bool) *dns.Msg {
		t.Helper()
		m := new(dns.Msg)
		m.SetNotify("nowhere.invalid.")
		if withOPT {
			m.SetEdns0(1232, do)
		}
		cw := &captureWriter{}
		if err := NotifyResponder(context.Background(), &DnsNotifyRequest{
			ResponseWriter: cw, Msg: m, Qname: "nowhere.invalid.", Options: &edns0.MsgOptions{}, Status: &NotifyStatus{},
		}, nil, nil); err != nil {
			t.Fatalf("NotifyResponder: %v", err)
		}
		if cw.got == nil {
			t.Fatal("NotifyResponder wrote no response")
		}
		return cw.got
	}
	if got := notify(false, false); got.IsEdns0() != nil {
		t.Error("a NOTIFY without an OPT was answered with one")
	}
	got := notify(true, true)
	opt := got.IsEdns0()
	if opt == nil {
		t.Fatal("a NOTIFY with an OPT was answered without one")
	}
	if !opt.Do() {
		t.Error("the DO bit of the request was not mirrored")
	}
	if found, _, _ := edns0.ExtractEDEFromMsg(got); !found {
		t.Error("the refusal carries no EDE although the request had an OPT")
	}
}

// The child's SIG(0) times (draft §"Sending the UPDATE"): inception
// now-120 s, never earlier than the last one for the key, never later than
// now; expiration now+180 s, inside the receiver's 5 minutes.
func TestSig0SignatureTimes(t *testing.T) {
	// A signer of its own per run: sig0SignatureTimes keeps its marks for
	// the life of the process, and a mark left by an earlier run (go test
	// -count=N) would decide this one.
	signer := fmt.Sprintf("times-%d.example.", time.Now().UnixNano())
	now := time.Now()
	n := uint32(now.Unix())

	inc1, exp1, err := sig0SignatureTimes(signer, 4711, dns.ED25519, now)
	if err != nil || inc1 != n-120 || exp1 != n+180 {
		t.Fatalf("times at now: inception %d expiration %d err %v, want %d and %d", inc1, exp1, err, n-120, n+180)
	}
	// A clock stepped back 60 s: now-120 is below the last inception, which
	// is kept (the inception does not go backwards).
	inc, _, err := sig0SignatureTimes(signer, 4711, dns.ED25519, now.Add(-60*time.Second))
	if err != nil || inc != inc1 {
		t.Errorf("clock 60 s back: inception %d err %v, want the last inception %d", inc, err, inc1)
	}
	// A clock stepped back 10 minutes, past the last inception: no
	// signature, and the mark stays where it was.
	back := now.Add(-10 * time.Minute)
	if _, _, err := sig0SignatureTimes(signer, 4711, dns.ED25519, back); err == nil {
		t.Error("clock stepped back past the last inception: want an error, got times")
	}
	if inc, _, err := sig0SignatureTimes(signer, 4711, dns.ED25519, now.Add(time.Second)); err != nil || inc != inc1+1 {
		t.Errorf("clock caught up: inception %d err %v, want %d", inc, err, inc1+1)
	}
	// Another key keeps its own record.
	if inc, _, err := sig0SignatureTimes(signer, 4712, dns.ED25519, back); err != nil || inc != uint32(back.Unix())-120 {
		t.Errorf("another key's inception %d err %v, want %d", inc, err, uint32(back.Unix())-120)
	}
}

// SignMsg uses those times: consecutive signatures by one key never go
// backwards, and the expiration stays within 5 minutes of now.
func TestSignMsgInceptionIsMonotonic(t *testing.T) {
	key := new(dns.KEY)
	key.Hdr = dns.RR_Header{Name: "signmsg.example.", Rrtype: dns.TypeKEY, Class: dns.ClassINET, Ttl: 3600}
	key.Flags, key.Protocol, key.Algorithm = 256, 3, dns.ED25519
	priv, err := key.Generate(256)
	if err != nil {
		t.Fatalf("generating a key: %v", err)
	}
	sak := &Sig0ActiveKeys{Keys: []*PrivateKeyCache{{CS: priv.(crypto.Signer), KeyRR: *key, Algorithm: dns.ED25519, KeyId: key.KeyTag()}}}

	var last uint32
	for i := 0; i < 3; i++ {
		m := new(dns.Msg)
		m.SetUpdate("example.")
		m.SetEdns0(1232, false)
		signed, err := SignMsg(*m, key.Hdr.Name, sak)
		if err != nil {
			t.Fatalf("SignMsg: %v", err)
		}
		sig, ok := signed.Extra[len(signed.Extra)-1].(*dns.SIG)
		if !ok {
			t.Fatal("the last record of the signed message is not a SIG")
		}
		now := uint32(time.Now().Unix())
		if int32(sig.RRSIG.Inception-last) < 0 {
			t.Errorf("signature %d: inception %d is earlier than the previous %d", i, sig.RRSIG.Inception, last)
		}
		if int32(sig.RRSIG.Expiration-now) > 300 {
			t.Errorf("signature %d: expiration %d is more than 5 minutes after now %d", i, sig.RRSIG.Expiration, now)
		}
		if int32(now-sig.RRSIG.Inception) > 300 || int32(sig.RRSIG.Inception-now) > 0 {
			t.Errorf("signature %d: inception %d is not within the 5 minutes before now %d", i, sig.RRSIG.Inception, now)
		}
		last = sig.RRSIG.Inception
	}
}
