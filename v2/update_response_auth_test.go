/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */
package tdns

import (
	"context"
	"errors"
	"log"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	cache "github.com/johanix/tdns/v2/cache"
	core "github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
)

// Mutual authentication (draft-ietf-dnsop-delegation-mgmt-via-ddns-03
// §"Mutual Authentication"): the UPDATE Receiver signs its answers with the
// key it publishes at the DSYNC UPDATE target, over the request and the
// answer (RFC 2931 §3.1), and a child that trusts that key acts only on
// answers signed by it. Real ED25519 keys and the real verifier throughout;
// every exchange is with a responder on 127.0.0.1.

const authReceiver = "updates.example."

// setUpdateTarget names the UPDATE Receiver of every childsync zone
// updates.<zone>, as DsyncUpdateTargetName expands it.
func setUpdateTarget(t *testing.T) {
	t.Helper()
	prevCS, prevPS := *ChildSyncConfig(), *ParentSyncConfig()
	t.Cleanup(func() { _ = SetDelegationSyncConfig(prevCS, prevPS) })
	if err := SetDelegationSyncConfig(ChildSyncConf{
		Schemes: []string{"update"},
		Update: DsyncUpdateSchemeConf{DsyncDnsSchemeConf: DsyncDnsSchemeConf{
			Types: []string{"ANY"}, Port: 53, Target: "updates.{ZONENAME}", Addresses: []string{"192.0.2.1"},
		}},
	}, ParentSyncConf{}); err != nil {
		t.Fatal(err)
	}
}

// receiverParent is r03Parent's example., delegating child.example., with an
// UPDATE Receiver at updates.example. that holds an active SIG(0) key, and
// publishes its KEY there when publish is set. keyed false: no key at all.
func receiverParent(t *testing.T, keyed, publish bool) (*ZoneData, *KeyDB, *PrivateKeyCache) {
	t.Helper()
	setUpdateTarget(t)
	kdb := newTestKeyDB(t)
	owners := map[string][]dns.RR{
		"example.": {
			mustRR(t, "example. 3600 IN SOA ns.example. h.example. 1 3600 600 604800 300"),
			mustRR(t, "example. 3600 IN NS ns.example."),
		},
		"child.example.": {
			mustRR(t, "child.example. 3600 IN NS ns1.child.example."),
		},
		"ns1.child.example.": {
			mustRR(t, "ns1.child.example. 3600 IN A 192.0.2.1"),
		},
	}
	var pkc *PrivateKeyCache
	if keyed {
		id := generateSig0Key(t, kdb, authReceiver, Sig0StateActive)
		var err error
		pkc, _, _, _, err = kdb.GetSig0KeyByKeyid(authReceiver, id)
		if err != nil || pkc == nil {
			t.Fatalf("receiver key: %v", err)
		}
		if publish {
			key := pkc.KeyRR
			key.Hdr.Ttl = 3600
			owners[authReceiver] = []dns.RR{&key}
		}
	}
	zd := newMapZone("example.", Primary, owners)
	zd.KeyDB = kdb
	zd.Logger = log.New(os.Stderr, "", 0)
	zd.Options = map[ZoneOption]bool{OptAllowChildUpdates: true, OptChildSync: true}
	zd.UpdatePolicy = UpdatePolicy{
		Child: UpdatePolicyDetail{Type: "selfsub", RRtypes: map[uint16]bool{dns.TypeKEY: true, dns.TypeNS: true}, TTL: 3600},
	}
	registerZones(t, zd)
	nullUpdates.reset()
	t.Cleanup(nullUpdates.reset)
	bootstrapUpdates.reset()
	t.Cleanup(bootstrapUpdates.reset)
	return zd, kdb, pkc
}

// childWithTrustedKey gives child.example. two keys in a keystore of its
// own: old, which the parent's truststore trusts, and unknown, which the
// parent has never seen.
func childWithTrustedKey(t *testing.T, parentKdb *KeyDB) (old, unknown *PrivateKeyCache, childKdb *KeyDB) {
	t.Helper()
	childKdb = newTestKeyDB(t)
	oldid := generateSig0Key(t, childKdb, "child.example.", Sig0StateActive)
	newid := generateSig0Key(t, childKdb, "child.example.", Sig0StateCreated)
	old, _, _, _, err := childKdb.GetSig0KeyByKeyid("child.example.", oldid)
	if err != nil {
		t.Fatal(err)
	}
	unknown, _, _, _, err = childKdb.GetSig0KeyByKeyid("child.example.", newid)
	if err != nil {
		t.Fatal(err)
	}
	r03StoreKey(t, parentKdb, &old.KeyRR, true)
	return old, unknown, childKdb
}

func childSigned(t *testing.T, m *dns.Msg, pkc *PrivateKeyCache) *dns.Msg {
	t.Helper()
	sm, err := signChildUpdate(m, "child.example.", &Sig0ActiveKeys{Keys: []*PrivateKeyCache{pkc}})
	if err != nil {
		t.Fatalf("signChildUpdate: %v", err)
	}
	return sm
}

// respondWire puts m through UpdateResponder as the transport hands it over:
// the parsed message and the bytes it arrived as. It returns the answer, its
// wire form, and the request's.
func respondWire(t *testing.T, zd *ZoneData, m *dns.Msg) (*dns.Msg, []byte, []byte) {
	t.Helper()
	reqWire, err := m.Pack()
	if err != nil {
		t.Fatalf("pack request: %v", err)
	}
	r := new(dns.Msg)
	if err := r.Unpack(reqWire); err != nil {
		t.Fatalf("unpack request: %v", err)
	}
	updateq := make(chan UpdateRequest, 1)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		select {
		case ur := <-updateq:
			ur.Resp <- ZoneUpdateResult{Applied: true}
		case <-ctx.Done():
		}
	}()
	w := &r03Writer{ch: make(chan *dns.Msg, 1)}
	dur := &DnsUpdateRequest{ResponseWriter: w, Msg: r, Wire: reqWire, Qname: r.Question[0].Name, Status: &UpdateStatus{}}
	_ = UpdateResponder(ctx, dur, updateq)
	var ans *dns.Msg
	select {
	case ans = <-w.ch:
	case <-time.After(5 * time.Second):
		t.Fatal("UpdateResponder wrote no response")
	}
	ansWire, err := ans.Pack()
	if err != nil {
		t.Fatalf("pack answer: %v", err)
	}
	return ans, ansWire, reqWire
}

func childNSUpdate(t *testing.T) *dns.Msg {
	t.Helper()
	m := new(dns.Msg)
	m.SetUpdate("example.")
	m.Insert([]dns.RR{mustRR(t, "child.example. 3600 IN NS ns2.child.example.")})
	return m
}

// A receiver that publishes its KEY signs every answer to a
// delegation-management UPDATE, whatever the RCODE, over the request: the
// signature verifies with the published KEY over the UPDATE it answers, and
// not over another one. An update of the zone's own data is not part of the
// mechanism and its answer is not signed.
func TestTheReceiverSignsEveryAnswerWhenItPublishesAKey(t *testing.T) {
	zd, parentKdb, rk := receiverParent(t, true, true)
	old, unknown, _ := childWithTrustedKey(t, parentKdb)

	noOPT := childNSUpdate(t) // unsigned, and no OPT: FORMERR at check 1
	unsigned := childNSUpdate(t)
	unsigned.SetEdns0(1232, false)
	prereq := childNSUpdate(t)
	prereq.RRsetUsed([]dns.RR{mustRR(t, "child.example. 3600 IN NS ns1.child.example.")})

	cases := []struct {
		name  string
		m     *dns.Msg
		rcode int
	}{
		{"null UPDATE by the trusted key", childSigned(t, newNullUpdate("example."), old), dns.RcodeSuccess},
		{"null UPDATE by an unknown key", childSigned(t, newNullUpdate("example."), unknown), dns.RcodeBadKey},
		{"the roll, applied", childSigned(t, newKeyReplaceUpdate("example.", &unknown.KeyRR), old), dns.RcodeSuccess},
		{"an unsigned delegation UPDATE", unsigned, -1},
		{"a delegation UPDATE without an OPT", noOPT, dns.RcodeFormatError},
		{"an UPDATE with prerequisites, before it is classified", prereq, dns.RcodeNotImplemented},
	}
	var otherReq []byte
	for _, c := range cases {
		ans, ansWire, reqWire := respondWire(t, zd, c.m)
		if c.rcode >= 0 && ans.Rcode != c.rcode {
			t.Errorf("%s: rcode %s, want %s", c.name, dns.RcodeToString[ans.Rcode], dns.RcodeToString[c.rcode])
		}
		sig := responseSig0(ans)
		if sig == nil {
			t.Errorf("%s (%s): the answer is not SIG(0)-signed", c.name, dns.RcodeToString[ans.Rcode])
			continue
		}
		if !core.EqualNames(sig.SignerName, authReceiver) {
			t.Errorf("%s: signed by %s, want the receiver %s", c.name, sig.SignerName, authReceiver)
		}
		if err := sig.VerifyResponse(&rk.KeyRR, ansWire, reqWire); err != nil {
			t.Errorf("%s: the signature does not verify over the UPDATE and its answer: %v", c.name, err)
		}
		if otherReq != nil {
			if err := sig.VerifyResponse(&rk.KeyRR, ansWire, otherReq); err == nil {
				t.Errorf("%s: the signature verifies over another UPDATE: it does not cover the request", c.name)
			}
		}
		otherReq = reqWire
	}

	own := new(dns.Msg)
	own.SetUpdate("example.")
	own.Insert([]dns.RR{mustRR(t, "www.example. 3600 IN A 192.0.2.80")})
	if ans, _, _ := respondWire(t, zd, own); responseSig0(ans) != nil {
		t.Errorf("an update of the zone's own data (%s) got a signed answer", dns.RcodeToString[ans.Rcode])
	}
}

// A receiver that publishes no KEY signs nothing: not with a key it holds
// and has not published, and not without a key at all.
func TestTheReceiverSignsNothingWithoutAPublishedKey(t *testing.T) {
	for _, c := range []struct {
		name  string
		keyed bool
	}{{"key held, not published", true}, {"no key", false}} {
		t.Run(c.name, func(t *testing.T) {
			zd, parentKdb, _ := receiverParent(t, c.keyed, false)
			old, unknown, _ := childWithTrustedKey(t, parentKdb)
			for _, m := range []*dns.Msg{
				childSigned(t, newNullUpdate("example."), old),
				childSigned(t, newNullUpdate("example."), unknown),
			} {
				if ans, _, _ := respondWire(t, zd, m); responseSig0(ans) != nil {
					t.Errorf("answer %s is SIG(0)-signed", dns.RcodeToString[ans.Rcode])
				}
			}
		})
	}
}

// The answer to an UPDATE that carries a TSIG stays TSIG-only: a message
// has room for one of TSIG and SIG(0), as its last record.
func TestATsigUpdateGetsNoSig0(t *testing.T) {
	zd, _, _ := receiverParent(t, true, true)

	m := childNSUpdate(t)
	m.SetEdns0(1232, false)
	m.SetTsig("child-key.", dns.HmacSHA256, 300, time.Now().Unix())
	if ans, _, _ := respondWire(t, zd, m); responseSig0(ans) != nil {
		t.Errorf("the answer (%s) to a TSIG-signed UPDATE carries a SIG(0)", dns.RcodeToString[ans.Rcode])
	}

	// The writer alone, on an answer any path could give.
	cw := &captureWriter{}
	w := &receiverSigningWriter{ResponseWriter: cw, req: m, zd: zd, status: &UpdateStatus{Type: updateTypeChild}}
	reply := new(dns.Msg)
	reply.SetReply(m)
	if err := w.WriteMsg(reply); err != nil {
		t.Fatal(err)
	}
	if responseSig0(cw.got) != nil {
		t.Error("the signing writer signed the answer to a TSIG-signed UPDATE")
	}
}

// startTCPResponder runs handler on 127.0.0.1 over TCP, with the server's
// own message filter, and returns its address.
func startTCPResponder(t *testing.T, handler dns.HandlerFunc) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp: %v", err)
	}
	srv := &dns.Server{Listener: ln, Net: "tcp", MsgAcceptFunc: MsgAcceptFunc, Handler: handler}
	started := make(chan struct{})
	srv.NotifyStartedFunc = func() { close(started) }
	go func() { _ = srv.ActivateAndServe() }()
	t.Cleanup(func() {
		done := make(chan struct{})
		go func() { _ = srv.Shutdown(); close(done) }()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("srv.Shutdown() timed out")
		}
	})
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("responder did not start")
	}
	return ln.Addr().String()
}

// answerMode is how the fake receiver answers.
type answerMode int32

const (
	answerUnsigned     answerMode = iota
	answerSigned                  // by the receiver's key, over the request
	answerWrongKey                // by another key, under the receiver's name
	answerOtherRequest            // by the receiver's key, over another request
)

// fakeReceiver answers every UPDATE NOERROR, as mode says, signing with key
// under the receiver's name; served counts the answers.
type fakeReceiver struct {
	addr   string
	mode   atomic.Int32
	served atomic.Int32
}

func startFakeReceiver(t *testing.T, key, wrong *PrivateKeyCache) *fakeReceiver {
	t.Helper()
	fr := &fakeReceiver{}
	fr.addr = startTCPResponder(t, func(w dns.ResponseWriter, r *dns.Msg) {
		fr.served.Add(1)
		m := new(dns.Msg)
		m.SetReply(r)
		m.SetEdns0(1232, false)
		raw := requestWire(w)
		if raw == nil {
			t.Error("the test server kept no request bytes")
		}
		signer, query := key, raw
		switch answerMode(fr.mode.Load()) {
		case answerUnsigned:
			_ = w.WriteMsg(m)
			return
		case answerWrongKey:
			signer = wrong
		case answerOtherRequest:
			other := new(dns.Msg)
			other.SetUpdate("other.example.")
			query, _ = other.Pack()
		}
		sm, err := signReceiverResponse(m, authReceiver, signer, query, time.Now())
		if err != nil {
			t.Errorf("signReceiverResponse: %v", err)
			return
		}
		_ = w.WriteMsg(sm)
	})
	return fr
}

func (fr *fakeReceiver) set(mode answerMode) { fr.mode.Store(int32(mode)) }

func fetchState(keys []dns.RR, state cache.ValidationState, err error) receiverKeyFetcher {
	return func(context.Context, string) ([]dns.RR, cache.ValidationState, error) { return keys, state, err }
}

// countingKeyFetcher counts its lookups.
func countingKeyFetcher(n *atomic.Int32, f receiverKeyFetcher) receiverKeyFetcher {
	return func(ctx context.Context, name string) ([]dns.RR, cache.ValidationState, error) {
		n.Add(1)
		return f(ctx, name)
	}
}

// receiverKeyPair is two keys for the receiver's name: the one it signs
// with and another.
func receiverKeyPair(t *testing.T) (key, other *PrivateKeyCache) {
	t.Helper()
	kdb := newTestKeyDB(t)
	a := generateSig0Key(t, kdb, authReceiver, Sig0StateActive)
	b := generateSig0Key(t, kdb, authReceiver, Sig0StateCreated)
	key, _, _, _, err := kdb.GetSig0KeyByKeyid(authReceiver, a)
	if err != nil {
		t.Fatal(err)
	}
	other, _, _, _, err = kdb.GetSig0KeyByKeyid(authReceiver, b)
	if err != nil {
		t.Fatal(err)
	}
	return key, other
}

// A child that trusts the receiver's key (a DNSSEC-secure KEY RRset at a
// target named by a secure DSYNC RRset) disregards an answer that is
// unsigned, signed with another key, or signed over another request: it is
// no answer, ErrUpdateUnreachable, which the retry engines retry. The KEY is
// fetched once more past the cache before each is disregarded. A correctly
// signed answer is acted on, authenticated.
func TestTheChildDisregardsUnauthenticatedAnswersFromATrustedReceiver(t *testing.T) {
	key, other := receiverKeyPair(t)
	fr := startFakeReceiver(t, key, other)
	_, pkc := testSig0Key(t, "child.example.")

	var fetched, refetched atomic.Int32
	secure := fetchState([]dns.RR{&key.KeyRR}, cache.ValidationStateSecure, nil)
	rcv := &updateReceiver{
		target:  &DsyncTarget{Name: authReceiver, Addresses: []string{fr.addr}, Validated: true},
		fetch:   countingKeyFetcher(&fetched, secure),
		refetch: countingKeyFetcher(&refetched, secure),
	}
	send := func() (int, UpdateResult, error) {
		return sendChildUpdate(context.Background(), childSigned(t, newNullUpdate("example."), pkc), "example.", rcv)
	}

	for _, mode := range []struct {
		name string
		m    answerMode
	}{{"unsigned", answerUnsigned}, {"signed with another key", answerWrongKey}, {"signed over another request", answerOtherRequest}} {
		fr.set(mode.m)
		refetched.Store(0)
		_, ur, err := send()
		if !errors.Is(err, ErrUpdateUnreachable) || !errors.Is(err, errResponseDisregarded) {
			t.Errorf("%s: err = %v, want the answer disregarded as no answer", mode.name, err)
		}
		if ur.Authenticated {
			t.Errorf("%s: reported authenticated", mode.name)
		}
		if n := refetched.Load(); n != 1 {
			t.Errorf("%s: the KEY was fetched again %d times before the answer was disregarded, want 1", mode.name, n)
		}
	}

	fr.set(answerSigned)
	refetched.Store(0)
	rcode, ur, err := send()
	if err != nil || rcode != dns.RcodeSuccess || !ur.Authenticated {
		t.Fatalf("signed answer: rcode=%s authenticated=%v err=%v, want NOERROR, authenticated",
			dns.RcodeToString[rcode], ur.Authenticated, err)
	}
	if refetched.Load() != 0 {
		t.Error("a verified answer made the child fetch the KEY again")
	}

	// A second address that signs is tried after one that does not.
	good := fr.addr
	bad := startFakeReceiver(t, key, other)
	rcv.target.Addresses = []string{bad.addr, good}
	if rcode, ur, err := send(); err != nil || rcode != dns.RcodeSuccess || !ur.Authenticated {
		t.Errorf("unsigned first address, signed second: rcode=%s authenticated=%v err=%v",
			dns.RcodeToString[rcode], ur.Authenticated, err)
	}
	if bad.served.Load() != 1 {
		t.Errorf("the first address answered %d times, want 1", bad.served.Load())
	}
}

// A disregarded answer is retried like a timeout: the delegation UPDATE's
// retry engine sends again, and acts on the signed answer that follows.
func TestADisregardedAnswerIsRetried(t *testing.T) {
	key, _ := receiverKeyPair(t)
	var answers atomic.Int32
	var mu sync.Mutex
	addr := startTCPResponder(t, func(w dns.ResponseWriter, r *dns.Msg) {
		mu.Lock()
		defer mu.Unlock()
		m := new(dns.Msg)
		m.SetReply(r)
		m.SetEdns0(1232, false)
		if answers.Add(1) == 1 {
			_ = w.WriteMsg(m) // unsigned
			return
		}
		sm, err := signReceiverResponse(m, authReceiver, key, requestWire(w), time.Now())
		if err != nil {
			t.Errorf("sign: %v", err)
			return
		}
		_ = w.WriteMsg(sm)
	})
	kdb, _ := testSig0Key(t, "child.example.")
	zd := &ZoneData{ZoneName: "child.example."}
	secure := fetchState([]dns.RR{&key.KeyRR}, cache.ValidationStateSecure, nil)
	rcv := &updateReceiver{
		target: &DsyncTarget{Name: authReceiver, Addresses: []string{addr}, Validated: true},
		fetch:  secure, refetch: secure,
	}
	rcode, ur, err := zd.sendUpdateAttempts(context.Background(), kdb, childNSUpdate(t), "example.", rcv, 3, time.Millisecond)
	if err != nil || rcode != dns.RcodeSuccess || !ur.Authenticated {
		t.Fatalf("rcode=%s authenticated=%v err=%v, want NOERROR authenticated on the second attempt",
			dns.RcodeToString[rcode], ur.Authenticated, err)
	}
	if n := answers.Load(); n != 2 {
		t.Errorf("the receiver answered %d times, want 2", n)
	}
}

// A receiver that has rolled its key: the cached KEY RRset has the old key,
// the fresh lookup the new one, and the answer signed with the new key is
// authenticated after the one fresh lookup. Fresh or not, a key that does
// not verify the answer still has it disregarded.
func TestTheChildFetchesTheKeyAgainBeforeDisregarding(t *testing.T) {
	oldKey, newKey := receiverKeyPair(t)
	fr := startFakeReceiver(t, newKey, oldKey)
	fr.set(answerSigned)
	_, pkc := testSig0Key(t, "child.example.")

	var refetched atomic.Int32
	rcv := &updateReceiver{
		target:  &DsyncTarget{Name: authReceiver, Addresses: []string{fr.addr}, Validated: true},
		fetch:   fetchState([]dns.RR{&oldKey.KeyRR}, cache.ValidationStateSecure, nil),
		refetch: countingKeyFetcher(&refetched, fetchState([]dns.RR{&newKey.KeyRR}, cache.ValidationStateSecure, nil)),
	}
	rcode, ur, err := sendChildUpdate(context.Background(), childSigned(t, newNullUpdate("example."), pkc), "example.", rcv)
	if err != nil || rcode != dns.RcodeSuccess || !ur.Authenticated {
		t.Fatalf("rolled key: rcode=%s authenticated=%v err=%v, want NOERROR, authenticated after the fresh lookup",
			dns.RcodeToString[rcode], ur.Authenticated, err)
	}
	if n := refetched.Load(); n != 1 {
		t.Errorf("the KEY was fetched again %d times, want 1", n)
	}

	rcv.refetch = fetchState([]dns.RR{&oldKey.KeyRR}, cache.ValidationStateSecure, nil)
	if _, _, err := sendChildUpdate(context.Background(), childSigned(t, newNullUpdate("example."), pkc), "example.", rcv); !errors.Is(err, errResponseDisregarded) {
		t.Errorf("the fresh lookup still has the old key: err = %v, want the answer disregarded", err)
	}
}

// sendWithTrustedKeyThen sends a null UPDATE to a receiver that answers
// unsigned, with the receiver's KEY trusted from the cached lookup (secure
// KEY and DSYNC RRsets) and refetch as the fresh lookup.
func sendWithTrustedKeyThen(t *testing.T, refetch receiverKeyFetcher) (int, UpdateResult, error) {
	t.Helper()
	key, other := receiverKeyPair(t)
	fr := startFakeReceiver(t, key, other)
	fr.set(answerUnsigned)
	_, pkc := testSig0Key(t, "child.example.")
	rcv := &updateReceiver{
		target:  &DsyncTarget{Name: authReceiver, Addresses: []string{fr.addr}, Validated: true},
		fetch:   fetchState([]dns.RR{&key.KeyRR}, cache.ValidationStateSecure, nil),
		refetch: refetch,
	}
	return sendChildUpdate(context.Background(), childSigned(t, newNullUpdate("example."), pkc), "example.", rcv)
}

// A trusted receiver key is not given up on a fresh lookup that fails: the
// unsigned answer is disregarded, not acted on.
func TestATrustedKeyIsKeptWhenTheFreshLookupFails(t *testing.T) {
	_, ur, err := sendWithTrustedKeyThen(t, fetchState(nil, 0, errors.New("i/o timeout")))
	if !errors.Is(err, errResponseDisregarded) || ur.Authenticated {
		t.Errorf("authenticated=%v err=%v, want the unsigned answer disregarded", ur.Authenticated, err)
	}
}

// Nor on a fresh lookup whose answer is not DNSSEC-secure, with the KEY or
// without it.
func TestATrustedKeyIsKeptWhenTheFreshLookupIsNotSecure(t *testing.T) {
	_, other := receiverKeyPair(t)
	keys := []dns.RR{&other.KeyRR}
	for _, c := range []struct {
		name    string
		refetch receiverKeyFetcher
	}{
		{"insecure KEY RRset", fetchState(keys, cache.ValidationStateInsecure, nil)},
		{"indeterminate KEY RRset", fetchState(keys, cache.ValidationStateIndeterminate, nil)},
		{"insecure denial of the KEY", fetchState(nil, cache.ValidationStateInsecure, nil)},
	} {
		_, ur, err := sendWithTrustedKeyThen(t, c.refetch)
		if !errors.Is(err, errResponseDisregarded) || ur.Authenticated {
			t.Errorf("%s: authenticated=%v err=%v, want the unsigned answer disregarded", c.name, ur.Authenticated, err)
		}
	}
}

// A DNSSEC-secure answer that the receiver publishes no KEY ends the trust:
// the receiver has withdrawn its key, and the answer is acted on,
// unauthenticated.
func TestATrustedKeyEndsWithASecureDenialOfTheKey(t *testing.T) {
	rcode, ur, err := sendWithTrustedKeyThen(t, fetchState(nil, cache.ValidationStateSecure, nil))
	if err != nil || rcode != dns.RcodeSuccess || ur.Authenticated {
		t.Errorf("rcode=%s authenticated=%v err=%v, want NOERROR acted on, unauthenticated",
			dns.RcodeToString[rcode], ur.Authenticated, err)
	}
}

// An answer disregarded in a send is reported with the answer that follows
// from another address: that address got the UPDATE too and may have
// applied it, so a refusal from the next one is not the whole story.
func TestARefusalAfterADisregardedAnswerSaysSo(t *testing.T) {
	key, other := receiverKeyPair(t)
	unsigned := startFakeReceiver(t, key, other)
	unsigned.set(answerUnsigned)
	refuser := startTCPResponder(t, func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetRcode(r, dns.RcodeRefused)
		m.SetEdns0(1232, false)
		sm, err := signReceiverResponse(m, authReceiver, key, requestWire(w), time.Now())
		if err != nil {
			t.Errorf("sign: %v", err)
			return
		}
		_ = w.WriteMsg(sm)
	})
	_, pkc := testSig0Key(t, "child.example.")
	secure := fetchState([]dns.RR{&key.KeyRR}, cache.ValidationStateSecure, nil)
	send := func(addrs ...string) (int, UpdateResult, error) {
		rcv := &updateReceiver{
			target: &DsyncTarget{Name: authReceiver, Addresses: addrs, Validated: true},
			fetch:  secure, refetch: secure,
		}
		return sendChildUpdate(context.Background(), childSigned(t, newNullUpdate("example."), pkc), "example.", rcv)
	}

	rcode, ur, err := send(unsigned.addr, refuser)
	if err != nil || rcode != dns.RcodeRefused || !ur.Authenticated {
		t.Fatalf("rcode=%s authenticated=%v err=%v, want an authenticated REFUSED",
			dns.RcodeToString[rcode], ur.Authenticated, err)
	}
	if !ur.AnswerDisregarded {
		t.Error("the REFUSED does not say that the first address's answer was disregarded")
	}
	if _, ur, _ := send(refuser); ur.AnswerDisregarded {
		t.Error("a REFUSED with no answer disregarded says one was")
	}
}

// With no key the child trusts, and the lookup settled, an unsigned answer
// is acted on, unauthenticated: the DSYNC RRset or the KEY RRset is
// insecure, a secure or an insecure answer says no KEY is published, or
// there is no resolver to look it up with. A key the operator trusted in the
// truststore is trusted whatever the DNS says, and then an unsigned answer
// is disregarded and a signed one authenticated. A bogus DSYNC is not
// insecure: the answer is disregarded.
func TestTheChildActsOnUnsignedAnswersWithoutATrustedKey(t *testing.T) {
	key, other := receiverKeyPair(t)
	fr := startFakeReceiver(t, key, other)
	fr.set(answerUnsigned)
	_, pkc := testSig0Key(t, "child.example.")
	keys := []dns.RR{&key.KeyRR}

	send := func(rcv *updateReceiver) (int, UpdateResult, error) {
		rcv.target.Addresses = []string{fr.addr}
		return sendChildUpdate(context.Background(), childSigned(t, newNullUpdate("example."), pkc), "example.", rcv)
	}
	actedOn := []struct {
		name string
		rcv  *updateReceiver
	}{
		{"insecure DSYNC", &updateReceiver{target: &DsyncTarget{Name: authReceiver},
			fetch: fetchState(keys, cache.ValidationStateSecure, nil)}},
		{"insecure KEY", &updateReceiver{target: &DsyncTarget{Name: authReceiver, Validated: true},
			fetch: fetchState(keys, cache.ValidationStateInsecure, nil), refetch: fetchState(keys, cache.ValidationStateInsecure, nil)}},
		{"no KEY published", &updateReceiver{target: &DsyncTarget{Name: authReceiver, Validated: true},
			fetch: fetchState(nil, cache.ValidationStateSecure, nil), refetch: fetchState(nil, cache.ValidationStateSecure, nil)}},
		{"no KEY published, insecure", &updateReceiver{target: &DsyncTarget{Name: authReceiver, Validated: true},
			fetch: fetchState(nil, cache.ValidationStateInsecure, nil), refetch: fetchState(nil, cache.ValidationStateInsecure, nil)}},
		{"no resolver", newUpdateReceiver(nil, nil, &DsyncTarget{Name: authReceiver, Validated: true})},
		{"no receiver name", addressReceiver(nil)},
	}
	for _, c := range actedOn {
		rcode, ur, err := send(c.rcv)
		if err != nil || rcode != dns.RcodeSuccess || ur.Authenticated {
			t.Errorf("%s: rcode=%s authenticated=%v err=%v, want NOERROR acted on, unauthenticated",
				c.name, dns.RcodeToString[rcode], ur.Authenticated, err)
		}
	}

	bogus := &updateReceiver{target: &DsyncTarget{Name: authReceiver, Validated: true, Bogus: true},
		fetch: fetchState(keys, cache.ValidationStateSecure, nil), refetch: fetchState(keys, cache.ValidationStateSecure, nil)}
	if _, _, err := send(bogus); !errors.Is(err, errResponseDisregarded) {
		t.Errorf("bogus DSYNC: err = %v, want the unsigned answer disregarded", err)
	}

	// Manual trust: an insecure DSYNC, and the receiver's KEY trusted in the
	// child's truststore.
	childKdb := newTestKeyDB(t)
	r03StoreKey(t, childKdb, &key.KeyRR, true)
	manual := newUpdateReceiver(childKdb, nil, &DsyncTarget{Name: authReceiver})
	if _, _, err := send(manual); !errors.Is(err, errResponseDisregarded) {
		t.Errorf("manually trusted key, unsigned answer: err = %v, want it disregarded", err)
	}
	fr.set(answerSigned)
	if rcode, ur, err := send(manual); err != nil || rcode != dns.RcodeSuccess || !ur.Authenticated {
		t.Errorf("manually trusted key, signed answer: rcode=%s authenticated=%v err=%v",
			dns.RcodeToString[rcode], ur.Authenticated, err)
	}
	// A key stored and not trusted is not a trust anchor.
	untrusted := newTestKeyDB(t)
	r03StoreKey(t, untrusted, &key.KeyRR, false)
	fr.set(answerUnsigned)
	if _, ur, err := send(newUpdateReceiver(untrusted, nil, &DsyncTarget{Name: authReceiver})); err != nil || ur.Authenticated {
		t.Errorf("stored, untrusted key: authenticated=%v err=%v, want the unsigned answer acted on", ur.Authenticated, err)
	}
}

// sendToUntrustedReceiver sends a null UPDATE to a receiver that answers
// unsigned, with no key in the truststore, a secure DSYNC RRset, and fetch
// and refetch as the cached and the fresh KEY lookups. refetched counts the
// fresh lookups.
func sendToUntrustedReceiver(t *testing.T, fetch, refetch receiverKeyFetcher, refetched *atomic.Int32) (int, UpdateResult, error) {
	t.Helper()
	key, other := receiverKeyPair(t)
	fr := startFakeReceiver(t, key, other)
	fr.set(answerUnsigned)
	_, pkc := testSig0Key(t, "child.example.")
	rcv := &updateReceiver{
		target:  &DsyncTarget{Name: authReceiver, Addresses: []string{fr.addr}, Validated: true},
		fetch:   fetch,
		refetch: countingKeyFetcher(refetched, refetch),
	}
	return sendChildUpdate(context.Background(), childSigned(t, newNullUpdate("example."), pkc), "example.", rcv)
}

// The child acts on an answer only once its KEY lookup has settled whether
// the receiver has a key. A receiver whose key was never trusted, whose KEY
// lookup fails or is bogus, and whose fresh lookup fails too: the answer is
// disregarded. A fresh lookup that does settle it has the answer acted on.
func TestAnAnswerIsDisregardedWhenNoKeyLookupSettles(t *testing.T) {
	_, other := receiverKeyPair(t)
	keys := []dns.RR{&other.KeyRR}
	lookupFails := fetchState(nil, 0, errors.New("i/o timeout"))
	for _, c := range []struct {
		name           string
		fetch, refetch receiverKeyFetcher
	}{
		{"the lookup fails, and fails again", lookupFails, lookupFails},
		{"the lookup is bogus, and the fresh one fails", fetchState(keys, cache.ValidationStateBogus, nil), lookupFails},
		{"the lookup fails, and the fresh one has no DNSSEC verdict", lookupFails, fetchState(nil, cache.ValidationStateIndeterminate, nil)},
	} {
		var refetched atomic.Int32
		_, ur, err := sendToUntrustedReceiver(t, c.fetch, c.refetch, &refetched)
		if !errors.Is(err, ErrUpdateUnreachable) || !errors.Is(err, errResponseDisregarded) || ur.Authenticated {
			t.Errorf("%s: authenticated=%v err=%v, want the unsigned answer disregarded as no answer", c.name, ur.Authenticated, err)
		}
		if n := refetched.Load(); n != 1 {
			t.Errorf("%s: the KEY was fetched again %d times, want 1", c.name, n)
		}
	}

	var refetched atomic.Int32
	rcode, ur, err := sendToUntrustedReceiver(t, lookupFails, fetchState(nil, cache.ValidationStateSecure, nil), &refetched)
	if err != nil || rcode != dns.RcodeSuccess || ur.Authenticated {
		t.Errorf("the lookup fails, and the fresh one is a secure denial: rcode=%s authenticated=%v err=%v, want NOERROR acted on, unauthenticated",
			dns.RcodeToString[rcode], ur.Authenticated, err)
	}
}

// An insecure zone without a KEY at the receiver settles it: the answer is
// acted on, unauthenticated, with no second lookup.
func TestAnInsecureZoneWithoutAKeyIsActedOn(t *testing.T) {
	var refetched atomic.Int32
	insecureDenial := fetchState(nil, cache.ValidationStateInsecure, nil)
	rcode, ur, err := sendToUntrustedReceiver(t, insecureDenial, insecureDenial, &refetched)
	if err != nil || rcode != dns.RcodeSuccess || ur.Authenticated {
		t.Errorf("rcode=%s authenticated=%v err=%v, want NOERROR acted on, unauthenticated",
			dns.RcodeToString[rcode], ur.Authenticated, err)
	}
	if n := refetched.Load(); n != 0 {
		t.Errorf("the KEY was fetched again %d times, want 0", n)
	}
}

// answeredWriter tells the handler that the answer is written: an applied
// UPDATE is answered from a goroutine of its own (answerWhenApplied).
type answeredWriter struct {
	dns.ResponseWriter
	once sync.Once
	done chan struct{}
}

func (w *answeredWriter) Unwrap() dns.ResponseWriter { return w.ResponseWriter }
func (w *answeredWriter) WriteMsg(m *dns.Msg) error {
	defer w.once.Do(func() { close(w.done) })
	return w.ResponseWriter.WriteMsg(m)
}

// serveUpdateResponder runs zd's real UpdateResponder on 127.0.0.1 over TCP,
// with the request bytes the transport kept, and a ZoneUpdater that applies
// whatever it is handed.
func serveUpdateResponder(t *testing.T) string {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	updateq := make(chan UpdateRequest, 8)
	go func() {
		for {
			select {
			case ur := <-updateq:
				ur.Resp <- ZoneUpdateResult{Applied: true}
			case <-ctx.Done():
				return
			}
		}
	}()
	return startTCPResponder(t, func(w dns.ResponseWriter, r *dns.Msg) {
		aw := &answeredWriter{ResponseWriter: w, done: make(chan struct{})}
		dur := &DnsUpdateRequest{ResponseWriter: aw, Msg: r, Wire: requestWire(w),
			Qname: r.Question[0].Name, Status: &UpdateStatus{}}
		_ = UpdateResponder(ctx, dur, updateq)
		select {
		case <-aw.done:
		case <-time.After(5 * time.Second):
			t.Error("UpdateResponder wrote no answer")
		}
	})
}

// The join: the real UpdateResponder of a parent that publishes its
// receiver KEY, and the child's real sends to it over TCP. The null UPDATEs
// (by the trusted key, NOERROR; by a key the parent does not know, BADKEY)
// and the roll are all answered signed, and the child authenticates each
// answer with the published KEY.
func TestTheParentSignsAndTheChildAuthenticatesNullUpdatesAndRoll(t *testing.T) {
	_, parentKdb, rk := receiverParent(t, true, true)
	old, unknown, _ := childWithTrustedKey(t, parentKdb)
	addr := serveUpdateResponder(t)
	published := fetchState([]dns.RR{&rk.KeyRR}, cache.ValidationStateSecure, nil)
	rcv := &updateReceiver{
		target: &DsyncTarget{Name: authReceiver, Addresses: []string{addr}, Validated: true},
		fetch:  published, refetch: published,
	}

	rcode, ur, err := sendNullUpdate(context.Background(), "child.example.", old, "example.", rcv)
	if err != nil || rcode != dns.RcodeSuccess || !ur.Authenticated {
		t.Errorf("null UPDATE by the trusted key: rcode=%s authenticated=%v err=%v, want NOERROR authenticated",
			dns.RcodeToString[rcode], ur.Authenticated, err)
	}
	rcode, ur, err = sendNullUpdate(context.Background(), "child.example.", unknown, "example.", rcv)
	if err != nil || rcode != dns.RcodeBadKey || !ur.Authenticated {
		t.Errorf("null UPDATE by an unknown key: rcode=%s authenticated=%v err=%v, want BADKEY authenticated",
			dns.RcodeToString[rcode], ur.Authenticated, err)
	}
	roll := childSigned(t, newKeyReplaceUpdate("example.", &unknown.KeyRR), old)
	rcode, ur, err = sendChildUpdate(context.Background(), roll, "example.", rcv)
	if err != nil || rcode != dns.RcodeSuccess || !ur.Authenticated {
		t.Errorf("the roll: rcode=%s authenticated=%v err=%v, want NOERROR authenticated",
			dns.RcodeToString[rcode], ur.Authenticated, err)
	}

	// The same answers do not verify with a KEY that is not the receiver's:
	// they are disregarded.
	other, _ := receiverKeyPair(t)
	wrong := fetchState([]dns.RR{&other.KeyRR}, cache.ValidationStateSecure, nil)
	rcv.fetch, rcv.refetch = wrong, wrong
	if _, _, err := sendNullUpdate(context.Background(), "child.example.", old, "example.", rcv); !errors.Is(err, errResponseDisregarded) {
		t.Errorf("answer checked against another KEY: err = %v, want it disregarded", err)
	}
}

// QueryParentKeyState's authenticated is true when the answer to its null
// UPDATE verified with a receiver key the child trusts, false when the child
// trusts no key for the receiver, and with a trusted key that does not
// verify the answer there is no answer at all.
func TestQueryParentKeyStateSaysWhetherTheAnswerWasAuthenticated(t *testing.T) {
	_, parentKdb, rk := receiverParent(t, true, true)
	old, _, childKdb := childWithTrustedKey(t, parentKdb)
	addr := serveUpdateResponder(t)

	prevTarget := nullUpdateTarget
	t.Cleanup(func() { nullUpdateTarget = prevTarget })
	nullUpdateTarget = func(context.Context, *Imr, string) (string, *DsyncTarget, error) {
		return "example.", &DsyncTarget{Name: authReceiver, Addresses: []string{addr}}, nil
	}
	keyid := old.KeyRR.KeyTag()

	ks, authenticated, err := QueryParentKeyState(context.Background(), childKdb, nil, "child.example.", keyid)
	if err != nil || authenticated || ks == nil {
		t.Fatalf("no trusted receiver key: ks=%v authenticated=%v err=%v, want an answer, not authenticated", ks, authenticated, err)
	}

	r03StoreKey(t, childKdb, &rk.KeyRR, true)
	ks, authenticated, err = QueryParentKeyState(context.Background(), childKdb, nil, "child.example.", keyid)
	if err != nil || !authenticated || ks == nil {
		t.Fatalf("trusted receiver key: ks=%v authenticated=%v err=%v, want an authenticated answer", ks, authenticated, err)
	}

	// The operator trusts another key for the receiver instead.
	if _, err := childKdb.Sig0TrustMgmt(nil, TruststorePost{
		Command: "child-sig0-mgmt", SubCommand: "untrust", Keyname: authReceiver, Keyid: int(rk.KeyRR.KeyTag()),
	}); err != nil {
		t.Fatal(err)
	}
	other, _ := receiverKeyPair(t)
	r03StoreKey(t, childKdb, &other.KeyRR, true)
	if _, _, err := QueryParentKeyState(context.Background(), childKdb, nil, "child.example.", keyid); !errors.Is(err, errResponseDisregarded) {
		t.Errorf("trusted key that is not the receiver's: err = %v, want the answer disregarded", err)
	}
}

// The production fetcher: a DNSSEC-secure KEY RRset in the IMR cache comes
// back with its verdict. Only the cached lookup is exercised; the fresh one
// goes to the network. No IMR, no fetcher.
func TestImrReceiverKeyFetcherSecureCacheHit(t *testing.T) {
	imr := newTestImr(t)
	rr, err := dns.NewRR(authReceiver + " 300 IN KEY 512 3 15 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
	if err != nil {
		t.Fatal(err)
	}
	imr.Cache.Set(authReceiver, dns.TypeKEY, &cache.CachedRRset{
		Name: authReceiver, RRtype: dns.TypeKEY,
		RRset:   &core.RRset{Name: authReceiver, RRtype: dns.TypeKEY, RRs: []dns.RR{rr}},
		Context: cache.ContextAnswer,
		State:   cache.ValidationStateSecure,
	})
	keys, state, err := imrReceiverKeyFetcher(imr, false)(context.Background(), authReceiver)
	if err != nil || len(keys) != 1 || state != cache.ValidationStateSecure {
		t.Fatalf("keys=%d state=%v err=%v, want 1 key, secure", len(keys), state, err)
	}
	if imrReceiverKeyFetcher(nil, false) != nil || imrReceiverKeyFetcher(nil, true) != nil {
		t.Error("no IMR must give no fetcher")
	}
}
