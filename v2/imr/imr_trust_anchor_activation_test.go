/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package imr

import (
	"context"
	"errors"
	"net"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/johanix/tdns/v2/cache"
	"github.com/johanix/tdns/v2/core"
	"github.com/johanix/tdns/v2/edns0"
	"github.com/miekg/dns"
)

// Data under a trust anchor that does not validate is SERVFAIL, whether or not
// the anchor zone's DNSKEY RRset could be fetched and matched at start-up.

const (
	taRootNS   = "k.root-ta.test."
	taUnsigned = "unsigned.root-ta.test."
)

// signWithin returns rrs followed by an RRSIG valid from inception to
// expiration.
func (k *refKey) signWithin(t *testing.T, inception, expiration time.Time, rrs ...dns.RR) []dns.RR {
	t.Helper()
	sig := &dns.RRSIG{Hdr: dns.RR_Header{Ttl: rrs[0].Header().Ttl}, Algorithm: dns.ED25519, KeyTag: k.key.KeyTag(), SignerName: k.key.Hdr.Name,
		Inception: uint32(inception.Unix()), Expiration: uint32(expiration.Unix())}
	if err := sig.Sign(k.priv, rrs); err != nil {
		t.Fatal(err)
	}
	return append(append([]dns.RR{}, rrs...), sig)
}

// taRoot is what the root's server double serves: the DNSKEY and NS RRsets as
// given, and taUnsigned's A RRset and the root's TXT RRset without RRSIGs.
type taRoot struct {
	dnskey, ns []dns.RR
}

// anchorImr: the DS of anchor's key is the trust anchor for the root, and the
// root's server is a double on 127.0.0.1 serving what it is given. With startup, the
// anchor is processed as at start-up (processTrustAnchorZone), which fails
// when the DNSKEY RRset it is given does not validate against the anchor; without,
// the start-up fetch never got an answer.
func anchorImr(t *testing.T, anchor *refKey, serve taRoot, startup bool) *Imr {
	t.Helper()
	return anchorImrDS(t, anchor.key.ToDS(dns.SHA256), serve, startup)
}

// anchorImrDS is anchorImr with the root's trust anchor given as a DS.
func anchorImrDS(t *testing.T, ds *dns.DS, serve taRoot, startup bool) *Imr {
	t.Helper()
	soa := mustRR(t, ". 300 IN SOA "+taRootNS+" hostmaster.root-ta.test. 1 7200 1800 604800 300")
	unsigned := mustRR(t, taUnsigned+" 300 IN A 192.0.2.53")
	port := startRefDouble(t, net.IPv4(127, 0, 0, 1), 0, func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		m.Authoritative = true
		switch q := r.Question[0]; {
		case q.Name == "." && q.Qtype == dns.TypeDNSKEY:
			m.Answer = append(m.Answer, serve.dnskey...)
		case q.Name == "." && q.Qtype == dns.TypeNS:
			m.Answer = append(m.Answer, serve.ns...)
		case dns.CanonicalName(q.Name) == taUnsigned && q.Qtype == dns.TypeA:
			m.Answer = append(m.Answer, unsigned)
		case q.Name == "." && q.Qtype == dns.TypeTXT:
			m.Answer = append(m.Answer, mustRR(t, `. 300 IN TXT "unsigned"`))
		default:
			m.Ns = append(m.Ns, soa)
		}
		_ = w.WriteMsg(m)
	})
	imr := verdictImr(t, false)
	p := strconv.Itoa(port)
	imr.Cache.DNSClient[core.TransportDo53] = core.NewDNSClient(core.TransportDo53, p, nil)
	imr.Cache.DNSClient[core.TransportDo53TCP] = core.NewDNSClient(core.TransportDo53TCP, p, nil)
	srv := imr.Cache.GetOrCreateAuthServer(taRootNS)
	srv.SetAddrs([]string{"127.0.0.1"})
	imr.Cache.ServerMap.Set(".", map[string]*cache.AuthServer{cache.ServerKey(taRootNS): srv})

	ds.Hdr.Ttl = 3600
	dsByName := map[string][]*dns.DS{".": {ds}}
	imr.seedDSRRsetFromTrustAnchors(".", dsByName["."])
	if startup {
		_ = imr.processTrustAnchorZone(context.Background(), ".", dsByName)
	}
	return imr
}

// rootServing signs the root's DNSKEY RRset (signer's key) and NS RRset with
// signer, within the windows given.
func rootServing(t *testing.T, signer *refKey, dnskeyValid, nsValid bool) taRoot {
	t.Helper()
	now := time.Now()
	window := func(valid bool) (time.Time, time.Time) {
		if valid {
			return now.Add(-time.Hour), now.Add(time.Hour)
		}
		return now.Add(-48 * time.Hour), now.Add(-24 * time.Hour) // expired
	}
	ki, ke := window(dnskeyValid)
	ni, ne := window(nsValid)
	return taRoot{
		dnskey: signer.signWithin(t, ki, ke, signer.key),
		ns:     signer.signWithin(t, ni, ne, mustRR(t, ". 300 IN NS "+taRootNS)),
	}
}

func askType(t *testing.T, imr *Imr, qname string, qtype uint16) *dns.Msg {
	t.Helper()
	r, opts := verdictQuery{do: true}.msgFor(qname, qtype)
	cw := &captureWriter{}
	imr.Responder(context.Background(), cw, r, qname, qtype, opts)
	if cw.got == nil {
		t.Fatalf("%s %s: responder wrote nothing", qname, dns.TypeToString[qtype])
	}
	return cw.got
}

func wantServfail(t *testing.T, imr *Imr, got *dns.Msg) {
	t.Helper()
	if got.Rcode != dns.RcodeServerFailure || len(got.Answer) != 0 {
		t.Errorf("got %s, AD=%v, %d answers; want SERVFAIL (root zone state %s):\n%s",
			dns.RcodeToString[got.Rcode], got.AuthenticatedData, len(got.Answer), zoneStateOf(imr, "."), got)
	}
}

// Every signature valid: the control, Secure.
func TestDataUnderATrustAnchorThatValidatesIsSecure(t *testing.T) {
	for _, startup := range []bool{true, false} {
		t.Run("startup="+strconv.FormatBool(startup), func(t *testing.T) {
			root := newRefKey(t, ".")
			imr := anchorImr(t, root, rootServing(t, root, true, true), startup)
			got := askType(t, imr, ".", dns.TypeNS)
			if got.Rcode != dns.RcodeSuccess || len(got.Answer) == 0 || !got.AuthenticatedData {
				t.Errorf("got %s, AD=%v, %d answers; want NOERROR with AD:\n%s",
					dns.RcodeToString[got.Rcode], got.AuthenticatedData, len(got.Answer), got)
			}
		})
	}
}

// Expired signatures, on the NS RRset or on the DNSKEY RRset too. With the
// DNSKEY RRset's expired and no start-up fetch, the NS RRset used to be served
// without AD: the resolver did not count a DS anchor whose keys it had not yet
// matched as an anchor.
func TestExpiredSignaturesUnderATrustAnchorAreServfail(t *testing.T) {
	for _, tc := range []struct {
		name                 string
		dnskeyValid, nsValid bool
	}{
		{"NS signature expired", true, false},
		{"DNSKEY and NS signatures expired", false, false},
	} {
		for _, startup := range []bool{true, false} {
			t.Run(tc.name+"/startup="+strconv.FormatBool(startup), func(t *testing.T) {
				root := newRefKey(t, ".")
				imr := anchorImr(t, root, rootServing(t, root, tc.dnskeyValid, tc.nsValid), startup)
				wantServfail(t, imr, askType(t, imr, ".", dns.TypeNS))
			})
		}
	}
}

// A DNSKEY RRset that does not match the anchor, another key signing it and the
// NS RRset: the NS RRset is SERVFAIL, and so is unsigned data asked for next.
// The root used to be marked Indeterminate by the failed DNSKEY validation, and
// the unsigned data under it was then served.
func TestKeysNotMatchingTheAnchorAreServfail(t *testing.T) {
	for _, startup := range []bool{true, false} {
		t.Run("startup="+strconv.FormatBool(startup), func(t *testing.T) {
			other := newRefKey(t, ".")
			imr := anchorImr(t, newRefKey(t, "."), rootServing(t, other, true, true), startup)
			wantServfail(t, imr, askType(t, imr, ".", dns.TypeNS))
			wantServfail(t, imr, askType(t, imr, taUnsigned, dns.TypeA))
		})
	}
}

// Unsigned data under an anchor whose DNSKEY RRset was never fetched is
// SERVFAIL: the anchor makes the zone Secure from the moment it is loaded.
func TestUnsignedDataUnderAnUnfetchedAnchorIsServfail(t *testing.T) {
	root := newRefKey(t, ".")
	imr := anchorImr(t, root, rootServing(t, root, true, true), false)
	wantServfail(t, imr, askType(t, imr, taUnsigned, dns.TypeA))
}

// Unsigned data at the root's apex, under an anchor that was activated at
// start-up: SERVFAIL. The root was passed over when unsigned data looked for
// the zone it belongs to, and such data was served.
func TestUnsignedRootDataUnderAnActivatedAnchorIsServfail(t *testing.T) {
	root := newRefKey(t, ".")
	imr := anchorImr(t, root, rootServing(t, root, true, true), true)
	wantServfail(t, imr, askType(t, imr, ".", dns.TypeTXT))
}

// Every configured anchor is processed at start-up, and every zone is Secure,
// when the first one fails: here no anchor zone's DNSKEY RRset can be fetched.
// The first failure used to end the loop, and the anchors after it were not
// processed.
func TestEveryTrustAnchorIsProcessedWhenOneFails(t *testing.T) {
	imr := verdictImr(t, false)
	rootDS := newRefKey(t, ".").key.ToDS(dns.SHA256)
	otherDS := newRefKey(t, "anchor2.test.").key.ToDS(dns.SHA256)
	file := t.TempDir() + "/anchors"
	if err := os.WriteFile(file, []byte(otherDS.String()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ic := Config{}
	ic.TrustAnchorDS = rootDS.String()
	ic.TrustAnchorFile = file

	err := imr.initializeImrTrustAnchors(context.Background(), ic)
	if err == nil {
		t.Fatal("want an error: no anchor zone's DNSKEY RRset can be fetched")
	}
	for _, zone := range []string{".", "anchor2.test."} {
		if !strings.Contains(err.Error(), "trust anchor "+zone+":") {
			t.Errorf("error %q does not report the anchor for %s", err, zone)
		}
		if state := zoneStateOf(imr, zone); state != cache.ValidationStateToString[cache.ValidationStateSecure] {
			t.Errorf("%s is %s, want secure", zone, state)
		}
	}
	if !imr.hasTrustAnchors() {
		t.Error("hasTrustAnchors is false with two anchors configured")
	}
}

// Signed data under an anchor whose DNSKEY RRset cannot be fetched at all:
// the signature cannot be checked, and under a trust anchor that is SERVFAIL.
// A DS anchor whose keys had never been matched did not count as an anchor,
// and such data was served.
func TestUnfetchableKeysUnderATrustAnchorAreServfail(t *testing.T) {
	root := newRefKey(t, ".")
	serve := rootServing(t, root, true, true)
	serve.dnskey = nil // the DNSKEY question gets an empty answer
	imr := anchorImr(t, root, serve, false)
	wantServfail(t, imr, askType(t, imr, ".", dns.TypeNS))
}

// expireCached makes the cached <name, qtype> entry expired, as time passing
// would. It writes the entry directly: Set would compute a new expiration.
func expireCached(t *testing.T, imr *Imr, name string, qtype uint16) {
	t.Helper()
	for item := range imr.Cache.RRsets.IterBuffered() {
		if core.EqualNames(item.Val.Name, name) && item.Val.RRtype == qtype {
			expired := item.Val
			expired.Expiration = time.Now().Add(-time.Minute)
			imr.Cache.RRsets.Set(item.Key, expired)
			if imr.Cache.Get(name, qtype) != nil {
				t.Fatalf("precondition: %s %s is still cached", name, dns.TypeToString[qtype])
			}
			return
		}
	}
	t.Fatalf("precondition: no cached %s %s", name, dns.TypeToString[qtype])
}

func wantSecure(t *testing.T, got *dns.Msg) {
	t.Helper()
	if got.Rcode != dns.RcodeSuccess || len(got.Answer) == 0 || !got.AuthenticatedData {
		t.Errorf("got %s, AD=%v, %d answers; want NOERROR with AD:\n%s",
			dns.RcodeToString[got.Rcode], got.AuthenticatedData, len(got.Answer), got)
	}
}

// A flush leaves an anchor whose keys were never matched in force: its zone
// stays Secure, so unsigned data under it is still SERVFAIL, and its signed data
// still validates, from the anchor's DS (FlushAll removes the seeded copy). The
// flushes kept the anchor zones they found through a trust anchor key, which a
// DS anchor does not have until its keys have matched it.
func TestAFlushLeavesATrustAnchorInForce(t *testing.T) {
	for name, flush := range map[string]func(*Imr){
		"FlushAll":       func(imr *Imr) { imr.Cache.FlushAll() },
		"FlushDomain(.)": func(imr *Imr) { _, _ = imr.Cache.FlushDomain(".", false) },
	} {
		t.Run(name, func(t *testing.T) {
			root := newRefKey(t, ".")
			imr := anchorImr(t, root, rootServing(t, root, true, true), false)
			flush(imr)
			if state := zoneStateOf(imr, "."); state != cache.ValidationStateToString[cache.ValidationStateSecure] {
				t.Errorf("after the flush the root is %s, want secure", state)
			}
			wantServfail(t, imr, askType(t, imr, taUnsigned, dns.TypeA))
			wantSecure(t, askType(t, imr, ".", dns.TypeNS))
		})
	}
}

// The DS RRset seeded from a DS anchor expires like any other RRset. The anchor
// does not: signed data under it still validates.
func TestATrustAnchorOutlivesItsSeededDS(t *testing.T) {
	root := newRefKey(t, ".")
	imr := anchorImr(t, root, rootServing(t, root, true, true), false)
	expireCached(t, imr, ".", dns.TypeDS)
	wantSecure(t, askType(t, imr, ".", dns.TypeNS))
}

// A DS anchor for a zone below the root, whose parent publishes no DS for it
// (an island of security). Once the seeded DS had expired, the DS was asked of
// the parent, whose denial made the zone an insecure delegation and undid the
// anchor. The zone's data still validates.
func TestAnIslandAnchorOutlivesItsSeededDS(t *testing.T) {
	const zone, zoneNS = "island.test.", "ns.island.test."
	key := newRefKey(t, zone)
	now := time.Now()
	dnskey := key.signWithin(t, now.Add(-time.Hour), now.Add(time.Hour), key.key)
	ns := key.signWithin(t, now.Add(-time.Hour), now.Add(time.Hour), mustRR(t, zone+" 300 IN NS "+zoneNS))
	parentSOA := mustRR(t, "test. 300 IN SOA ns.test. hostmaster.test. 1 7200 1800 604800 300")
	port := startRefDouble(t, net.IPv4(127, 0, 0, 1), 0, func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		m.Authoritative = true
		switch q := r.Question[0]; {
		case dns.CanonicalName(q.Name) == zone && q.Qtype == dns.TypeDNSKEY:
			m.Answer = append(m.Answer, dnskey...)
		case dns.CanonicalName(q.Name) == zone && q.Qtype == dns.TypeNS:
			m.Answer = append(m.Answer, ns...)
		default: // the parent side: no DS for the island, unsigned
			m.Ns = append(m.Ns, parentSOA)
		}
		_ = w.WriteMsg(m)
	})
	imr := verdictImr(t, false)
	p := strconv.Itoa(port)
	imr.Cache.DNSClient[core.TransportDo53] = core.NewDNSClient(core.TransportDo53, p, nil)
	imr.Cache.DNSClient[core.TransportDo53TCP] = core.NewDNSClient(core.TransportDo53TCP, p, nil)
	for z, nsname := range map[string]string{zone: zoneNS, ".": taRootNS} {
		srv := imr.Cache.GetOrCreateAuthServer(nsname)
		srv.SetAddrs([]string{"127.0.0.1"})
		imr.Cache.ServerMap.Set(z, map[string]*cache.AuthServer{cache.ServerKey(nsname): srv})
	}
	imr.Cache.ZoneMap.Set(".", &cache.Zone{ZoneName: ".", State: cache.ValidationStateIndeterminate})
	ds := key.key.ToDS(dns.SHA256)
	ds.Hdr.Ttl = 3600
	imr.seedDSRRsetFromTrustAnchors(zone, []*dns.DS{ds})
	expireCached(t, imr, zone, dns.TypeDS)

	wantSecure(t, askType(t, imr, zone, dns.TypeNS))
	if state := zoneStateOf(imr, zone); state != cache.ValidationStateToString[cache.ValidationStateSecure] {
		t.Errorf("%s is %s, want secure", zone, state)
	}
}

// A DS anchor whose zone's keys could not be fetched at start-up, or did not
// match it, is processed again until they do (#1229). Until then no trust
// anchor key is loaded, and unsigned delegations below it are not judged
// insecure (ruling F2). It used to stay so until a restart.

// fastAnchorRetry makes Start's trust anchor retry wait a millisecond, for the
// rest of the test.
func fastAnchorRetry(t *testing.T) {
	t.Helper()
	prev := anchorKeysRetry
	anchorKeysRetry = []time.Duration{time.Millisecond}
	t.Cleanup(func() { anchorKeysRetry = prev })
}

// retryTrustAnchors is New's and Start's halves of the trust anchor set-up,
// as initializeImrTrustAnchors is, with Start's retry.
func retryTrustAnchors(ctx context.Context, imr *Imr, ic Config) {
	imr.loadConfiguredTrustAnchors(ic)
	imr.activateTrustAnchorsRetrying(ctx, ic)
}

// anchorKeyLoaded reports whether key is a trust anchor key of its zone: a DS
// anchor has been matched to it (AddTrustAnchorKey).
func anchorKeyLoaded(imr *Imr, key *dns.DNSKEY) bool {
	k := imr.Cache.DnskeyCache.Get(key.Hdr.Name, key.KeyTag())
	return k != nil && k.TrustAnchor
}

// waitForAnchorKey waits up to five seconds for key to be loaded as a trust
// anchor key.
func waitForAnchorKey(t *testing.T, imr *Imr, key *dns.DNSKEY, fetches *atomic.Int32) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		if anchorKeyLoaded(imr, key) {
			return
		}
	}
	t.Fatalf("no trust anchor key %d after %d fetches", key.KeyTag(), fetches.Load())
}

// The keys of the root's DS anchor cannot be fetched at first, then can, and
// the anchor is matched to them: through Start, as a daemon runs it.
func TestADSAnchorWhoseFetchFailedIsRetried(t *testing.T) {
	restoreProcessWideTuning(t)
	fastAnchorRetry(t)
	addr, port, _, stop := startTestUpstream(t)
	defer stop()
	root := newTestRoot(t, time.Now())
	noRefresh := false
	imr, err := New(context.Background(), Config{Forward: rootForward(addr, port), TrustAnchorDS: root.ds.String(),
		Testing: TestingConf{RootRefresh: &noRefresh}}, Options{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	var fetches atomic.Int32
	imr.anchorKeysFetch = func(context.Context, string) (*core.RRset, map[string]*cache.AuthServer, string, error) {
		if fetches.Add(1) <= 2 {
			return nil, nil, "", errors.New("failed to fetch . DNSKEY: i/o timeout")
		}
		return root.rrset, nil, "", nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	imr.Start(ctx)
	waitForAnchorKey(t, imr, root.ksk, &fetches)
	if n := fetches.Load(); n != 3 {
		t.Errorf("fetched the keys %d times, want 3: two failures and the match", n)
	}
}

// Keys that do not match the anchor are fetched again too: a key the DS names
// may not be published yet. The anchor is matched once it is.
func TestADSAnchorIsRetriedUntilAKeyMatches(t *testing.T) {
	fastAnchorRetry(t)
	root, other := newTestRoot(t, time.Now()), newTestRoot(t, time.Now())
	imr := newAnchorTestImr(t)
	var fetches atomic.Int32
	imr.anchorKeysFetch = func(context.Context, string) (*core.RRset, map[string]*cache.AuthServer, string, error) {
		if fetches.Add(1) <= 2 {
			return other.rrset, nil, "", nil
		}
		return root.rrset, nil, "", nil
	}
	retryTrustAnchors(t.Context(), imr, Config{TrustAnchorDS: root.ds.String()})
	if !anchorKeyLoaded(imr, root.ksk) {
		t.Fatalf("no trust anchor key after %d fetches", fetches.Load())
	}
	if anchorKeyLoaded(imr, other.ksk) {
		t.Error("a key that does not match the anchor was loaded as a trust anchor key")
	}
}

// A key that matches the DS anchor, in a DNSKEY RRset whose signature does
// not verify (stripped, or expired), is not loaded as a trust anchor key:
// activation has failed. Until the RRset validates, a delegation that nothing
// above it judges stays Indeterminate rather than Insecure (ruling F2). The
// key used to be loaded on its digest alone, before the signature was
// checked, and stayed loaded when the check failed.
func TestADSAnchorWhoseKeysDoNotValidateLoadsNoKey(t *testing.T) {
	fastAnchorRetry(t)
	const zone = "island.test."
	key := newRefKey(t, zone)
	now := time.Now()
	signedWithin := func(from, to time.Time) *core.RRset {
		signed := key.signWithin(t, from, to, key.key)
		return &core.RRset{Name: zone, Class: dns.ClassINET, RRtype: dns.TypeDNSKEY, RRs: signed[:1], RRSIGs: signed[1:]}
	}
	serve := []struct {
		name  string
		rrset *core.RRset
	}{
		{"stripped", &core.RRset{Name: zone, Class: dns.ClassINET, RRtype: dns.TypeDNSKEY, RRs: []dns.RR{key.key}}},
		{"expired", signedWithin(now.Add(-2*time.Hour), now.Add(-time.Hour))},
		{"valid", signedWithin(now.Add(-time.Hour), now.Add(time.Hour))},
	}
	imr := newAnchorTestImr(t)
	unjudged := func() cache.ValidationState {
		state, _ := imr.Cache.ReferralChildState(context.Background(), "kid.unanchored.", nil)
		return state
	}
	var fetches int
	imr.anchorKeysFetch = func(context.Context, string) (*core.RRset, map[string]*cache.AuthServer, string, error) {
		if fetches > 0 {
			// What the attempt before, which failed, left.
			before := serve[fetches-1].name
			if anchorKeyLoaded(imr, key.key) {
				t.Errorf("after the %s RRset the key is loaded as a trust anchor key", before)
			}
			if s := unjudged(); s != cache.ValidationStateIndeterminate {
				t.Errorf("after the %s RRset an unjudged delegation is %s, want indeterminate", before, cache.ValidationStateToString[s])
			}
		}
		rrset := serve[min(fetches, len(serve)-1)].rrset
		fetches++
		return rrset, nil, "", nil
	}
	ds := key.key.ToDS(dns.SHA256)
	retryTrustAnchors(t.Context(), imr, Config{TrustAnchorDS: ds.String()})
	if fetches != len(serve) {
		t.Errorf("fetched the keys %d times, want %d: two that do not validate and the match", fetches, len(serve))
	}
	if !anchorKeyLoaded(imr, key.key) {
		t.Fatal("no trust anchor key once the RRset validated")
	}
	if s := unjudged(); s != cache.ValidationStateInsecure {
		t.Errorf("with the key loaded an unjudged delegation is %s, want insecure", cache.ValidationStateToString[s])
	}
}

// A compiled-in root anchor chosen by the root's keys (rootAnchorByProbe) is a
// DS anchor like any other: when the fetch after the probe fails, it is
// retried, and the anchor is matched.
func TestARootAnchorChosenByProbeIsRetried(t *testing.T) {
	fastAnchorRetry(t)
	root := newTestRoot(t, time.Now())
	useTestRootAnchor(t, root)
	imr := newAnchorTestImr(t)
	var fetches atomic.Int32
	imr.anchorKeysFetch = func(context.Context, string) (*core.RRset, map[string]*cache.AuthServer, string, error) {
		if fetches.Add(1) == 2 { // the probe's fetch succeeds, the next fails
			return nil, nil, "", errors.New("failed to fetch . DNSKEY: i/o timeout")
		}
		return root.rrset, nil, "", nil
	}
	retryTrustAnchors(t.Context(), imr, Config{Stubs: []StubConf{stubConf(".", "a.root.test.", "192.0.2.1")}})
	if !anchorKeyLoaded(imr, root.ksk) {
		t.Fatalf("no trust anchor key after %d fetches", fetches.Load())
	}
	if n := fetches.Load(); n != 3 {
		t.Errorf("fetched the keys %d times, want 3: the probe, the failure and the match", n)
	}
}

// The retry ends with the resolver. A zone with only a DNSKEY anchor has its
// key from the configuration, and is not retried.
func TestTheTrustAnchorRetryEndsWithTheContext(t *testing.T) {
	fastAnchorRetry(t)
	root := newTestRoot(t, time.Now())
	for _, tc := range []struct {
		name      string
		ic        Config
		wantRetry bool
	}{
		{"DS anchor", Config{TrustAnchorDS: root.ds.String()}, true},
		{"DNSKEY anchor", Config{TrustAnchorDNSKEY: root.ksk.String()}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			imr := newAnchorTestImr(t)
			var fetches atomic.Int32
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			imr.anchorKeysFetch = func(context.Context, string) (*core.RRset, map[string]*cache.AuthServer, string, error) {
				if fetches.Add(1) == 3 {
					cancel()
				}
				return nil, nil, "", errors.New("failed to fetch . DNSKEY: i/o timeout")
			}
			done := make(chan struct{})
			go func() {
				defer close(done)
				retryTrustAnchors(ctx, imr, tc.ic)
			}()
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("still retrying after the context ended")
			}
			want := int32(1)
			if tc.wantRetry {
				want = 3
			}
			if n := fetches.Load(); n != want {
				t.Errorf("fetched the keys %d times, want %d", n, want)
			}
		})
	}
}

// The fetch of a DS anchor's keys caches the RRset it returns, with its
// verdict, and processTrustAnchorZone took a Secure DNSKEY entry for the
// zone as that verdict. Another lookup can store other keys there between
// the fetch and the check: a Secure entry of the zone's genuine keys then
// let a fetched RRset that does not validate through, and its keys went
// into the trust store with no signature checked (CodeRabbit on #1239).
// Keys are now taken only from the RRset the anchor validates, and an entry
// of other keys is not marked Secure because the fetched RRset validated.
// A Secure entry that holds the fetched RRset is still its verdict, as a
// trust-ad forward and a zone hosted here have it.
func TestAnAnchorsKeysComeOnlyFromTheRRsetThatValidates(t *testing.T) {
	const zone = "island.test."
	key := newRefKey(t, zone)
	rogue := newRefKey(t, zone)
	for rogue.key.KeyTag() == key.key.KeyTag() {
		rogue = newRefKey(t, zone)
	}
	rrsetOf := func(rrs, sigs []dns.RR) *core.RRset {
		return &core.RRset{Name: zone, Class: dns.ClassINET, RRtype: dns.TypeDNSKEY, RRs: rrs, RRSIGs: sigs}
	}
	signed := key.sign(t, key.key)
	genuine := rrsetOf(signed[:1], signed[1:])
	stripped := rrsetOf([]dns.RR{key.key}, nil)
	// The anchor's key, and a key of the attacker's, signed by the latter:
	// the anchor validates none of it.
	forgedSigned := rogue.sign(t, key.key, rogue.key)
	forged := rrsetOf(forgedSigned[:2], forgedSigned[2:])
	ds := key.key.ToDS(dns.SHA256)
	ds.Hdr.Ttl = 3600
	dsByName := map[string][]*dns.DS{zone: {ds}}
	cacheAs := func(imr *Imr, rrset *core.RRset, state cache.ValidationState) {
		imr.Cache.Set(zone, dns.TypeDNSKEY, &cache.CachedRRset{Name: zone, RRtype: dns.TypeDNSKEY, RRset: rrset,
			Context: cache.ContextAnswer, State: state, Expiration: time.Now().Add(time.Hour)})
	}
	secureKey := func(imr *Imr, k *dns.DNSKEY) bool {
		c := imr.Cache.DnskeyCache.Get(zone, k.KeyTag())
		return c != nil && c.State == cache.ValidationStateSecure
	}

	for _, tc := range []struct {
		name string
		// fetch caches what the fetch and a lookup beside it leave, and
		// returns what the fetch got.
		fetch     func(*Imr) *core.RRset
		wantErr   bool
		wantEntry *core.RRset // the DNSKEY entry left Secure, or nil for none of the forged keys
	}{
		{"a Secure entry of other keys", func(imr *Imr) *core.RRset {
			cacheAs(imr, forged, cache.ValidationStateIndeterminate)
			cacheAs(imr, genuine, cache.ValidationStateSecure)
			return forged
		}, true, genuine},
		{"an entry of other keys, not Secure", func(imr *Imr) *core.RRset {
			cacheAs(imr, genuine, cache.ValidationStateIndeterminate)
			cacheAs(imr, forged, cache.ValidationStateIndeterminate)
			return genuine
		}, false, genuine},
		{"the fetched RRset, Secure", func(imr *Imr) *core.RRset {
			cacheAs(imr, stripped, cache.ValidationStateSecure)
			return stripped
		}, false, stripped},
	} {
		t.Run(tc.name, func(t *testing.T) {
			imr := newAnchorTestImr(t)
			imr.anchorKeysFetch = func(context.Context, string) (*core.RRset, map[string]*cache.AuthServer, string, error) {
				return tc.fetch(imr), nil, "", nil
			}
			err := imr.processTrustAnchorZone(context.Background(), zone, dsByName)
			if (err != nil) != tc.wantErr {
				t.Errorf("processTrustAnchorZone: %v, want an error: %v", err, tc.wantErr)
			}
			if secureKey(imr, rogue.key) {
				t.Error("a key the anchor validates no RRset of is Secure in the DnskeyCache")
			}
			if loaded := anchorKeyLoaded(imr, key.key); loaded == tc.wantErr {
				t.Errorf("the anchor's key loaded as a trust anchor key: %v, want %v", loaded, !tc.wantErr)
			}
			crr := imr.Cache.Get(zone, dns.TypeDNSKEY)
			if crr == nil || crr.State != cache.ValidationStateSecure || !imr.Cache.HoldsRRset(crr, tc.wantEntry) {
				t.Errorf("the cached DNSKEY entry is %+v; want %v, Secure", crr, tc.wantEntry)
			}
			// An answer, as the fetch caches it, and within cache-max-ttl:
			// not a priming entry, which that bound leaves out.
			if crr != nil && crr.Context != cache.ContextAnswer {
				t.Errorf("the cached DNSKEY entry's context is %s; want %s",
					cache.CacheContextToString[crr.Context], cache.CacheContextToString[cache.ContextAnswer])
			}
		})
	}
}

// The entry the fetch of a DS anchor's keys cached holds the fetched RRset
// with a Bogus verdict and its EDE, as one that failed to validate before
// the anchor's DS was seeded is left. The RRset validates against the
// anchor, and the entry is made Secure in place: it loses the earlier
// verdict's EDE too. Kept, a Secure entry with an EDE was answered SERVFAIL
// (dispositionFor), not with AD.
func TestAnAnchorsDNSKEYEntryMadeSecureLosesTheEarlierEDE(t *testing.T) {
	const zone = "island.test."
	key := newRefKey(t, zone)
	signed := key.sign(t, key.key)
	genuine := &core.RRset{Name: zone, Class: dns.ClassINET, RRtype: dns.TypeDNSKEY, RRs: signed[:1], RRSIGs: signed[1:]}
	ds := key.key.ToDS(dns.SHA256)
	ds.Hdr.Ttl = 3600
	imr := newAnchorTestImr(t)
	imr.anchorKeysFetch = func(context.Context, string) (*core.RRset, map[string]*cache.AuthServer, string, error) {
		imr.Cache.Set(zone, dns.TypeDNSKEY, &cache.CachedRRset{Name: zone, RRtype: dns.TypeDNSKEY, RRset: genuine,
			Context: cache.ContextAnswer, State: cache.ValidationStateBogus,
			EDECode: edns0.EDEDNSSECBogus, EDEText: "No DNSKEY matches DS RRs of " + zone,
			Expiration: time.Now().Add(time.Hour)})
		return genuine, nil, "", nil
	}
	if err := imr.processTrustAnchorZone(context.Background(), zone, map[string][]*dns.DS{zone: {ds}}); err != nil {
		t.Fatalf("processTrustAnchorZone: %v", err)
	}
	crr := imr.Cache.Get(zone, dns.TypeDNSKEY)
	if crr == nil || crr.State != cache.ValidationStateSecure || !imr.Cache.HoldsRRset(crr, genuine) {
		t.Fatalf("the cached DNSKEY entry is %+v; want the fetched RRset, Secure", crr)
	}
	if crr.EDECode != 0 || crr.EDEText != "" {
		t.Errorf("the anchor's DNSKEY entry is Secure with EDE %d (%q); want none", crr.EDECode, crr.EDEText)
	}
	if d, _ := imr.dispositionFor(crr.State, crr.EDECode, true, nil); d != answerServeSecure {
		t.Errorf("the anchor's DNSKEY entry is served as disposition %d; want %d, with AD", d, answerServeSecure)
	}
}
