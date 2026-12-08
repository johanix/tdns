/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package tdns

import (
	"context"
	"log"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// johanix/tdns#1082 review: the first load of a zone and the refreshers that
// reach it while it is in progress.

// zonesNaming is the zone block of h's zone, naming policy.
func zonesNaming(h *reloadHarness, policy string) []ZoneConf {
	return []ZoneConf{{Name: h.zone, Type: "primary", Store: "map", Zonefile: h.file, DnssecPolicy: policy, OptionsStrs: h.options}}
}

// waitingForItsFirstLoad leaves h's zone waiting for its first load: the zone
// file is missing, so the load of the first refresher (parsed from a config that
// names policy and defines pols) fails, and the zone has the name stored. It
// returns the zone and the zone file's content, for the test to restore.
func waitingForItsFirstLoad(t *testing.T, h *reloadHarness, policy string, pols map[string]DnssecPolicy) (*ZoneData, []byte) {
	t.Helper()
	zoneFile, err := os.ReadFile(h.file)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(h.file); err != nil {
		t.Fatal(err)
	}
	h.conf.Internal.DnssecPolicies, h.conf.Zones = pols, zonesNaming(h, policy)
	if _, _, err := h.conf.ParseZones(context.Background(), false); err != nil {
		t.Fatalf("ParseZones: %v", err)
	}
	h.engineConf.Internal.RefreshZoneCh <- <-h.parsed
	var zd *ZoneData
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		if z, ok := Zones.Get(h.zone); ok && z.HasError(RefreshError) {
			zd = z
			break
		}
	}
	if zd == nil || !zd.FirstZoneLoad || zd.publishedSnapshot() != nil {
		t.Fatal("the zone is not waiting for its first load; the test has lost its point")
	}
	return zd, zoneFile
}

// A `zone reload` (and a NOTIFY) carries no config and names no policy, so the
// first load it does binds the name the zone has stored: the previous config's,
// until the refresher of a reload that is in progress has been applied. That
// reload has parsed and published its snapshot, which no longer defines the name,
// and its refreshers are not at the engine yet. The manual reload used to do the
// first load against that snapshot, which quarantined the zone for a policy "that
// does not exist" (DnssecError), and the engine skips a refresher for a zone in
// that state, so the new policy was never bound. It now waits for the refresher
// that is owed, as the ticker's retries do.
func TestAManualReloadOfAPendingFirstLoadWaitsForTheConfigRefresherThatIsOwed(t *testing.T) {
	authApp(t)
	h := newReloadHarness(t, Conf.Internal.KeyDB, "manualwaits.config.example.", "online-signing")
	const month = 30 * 86400
	polOld := map[string]DnssecPolicy{"old": named(validFor(kskzsk(dns.ED25519, dns.ED25519), month), "old")}
	polNew := map[string]DnssecPolicy{"new": named(validFor(kskzsk(dns.ED25519, dns.ED25519), 2*month), "new")}
	withLivePolicies(t, map[string]DnssecPolicy{}) // restores the snapshot the test publishes
	prevSync := delegationSyncConf.Load()
	t.Cleanup(func() { delegationSyncConf.Store(prevSync) })

	zd, zoneFile := waitingForItsFirstLoad(t, h, "old", polOld)

	// A reload that names "new", and no longer defines "old", has parsed and
	// published its snapshot, and has queued nothing yet. The zone file appears,
	// which a load now would read.
	h.conf.Internal.DnssecPolicies, h.conf.Zones = polNew, zonesNaming(h, "new")
	_, _, pending, err := h.conf.parseZones(context.Background(), true)
	if err != nil || len(pending) != 1 {
		t.Fatalf("parseZones: %d refreshers, err %v", len(pending), err)
	}
	liveConfig.Store(&RuntimeConfig{DnssecPolicies: polNew})
	if !zd.refresherOwed() {
		t.Fatal("the zone is not owed a refresher after the reload parsed; the test has lost its point")
	}
	if err := os.WriteFile(h.file, zoneFile, 0o644); err != nil {
		t.Fatal(err)
	}

	// The operator's `zone reload`. The engine answers a refresher without Wait
	// when it has dealt with it, whether it loaded the zone or not.
	resp := make(chan RefresherResponse, 1)
	h.engineConf.Internal.RefreshZoneCh <- ZoneRefresher{Name: h.zone, Force: true, Response: resp}
	select {
	case r := <-resp:
		if r.Error {
			t.Errorf("the engine refused the reload: %s", r.ErrorMsg)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the engine did not answer the manual reload")
	}
	if zd.HasError(DnssecError) {
		zd.mu.Lock()
		msg := zd.Errors[DnssecError].Msg
		zd.mu.Unlock()
		t.Fatalf("the manual reload quarantined the zone for the policy the reload replaced: %s", msg)
	}
	if !zd.FirstZoneLoad {
		t.Error("the manual reload did the first load while the reload's refresher was owed")
	}

	// The refresher arrives and does the first load, with the reload's name and
	// policies.
	h.engineConf.Internal.RefreshZoneCh <- pending[0]
	h.answered(ZoneRefresher{Name: h.zone, ZoneStore: MapZone})
	if zd.HasServiceImpactingError() {
		t.Errorf("the zone is in an error state: %s", zd.ErrorMsg)
	}
	if n, p, _ := policyState(zd); n != "new" || p == nil || validityOf(p) != 2*month {
		t.Errorf("after the first load: %q bound with signature validity %d; want %q bound to the reload's definition", n, validityOf(p), "new")
	}
}

// The wait is for a refresher that is owed, and for nothing else: a manual reload
// of a zone waiting for its first load, with no reload in progress, does the first
// load with the name the zone has stored.
func TestAManualReloadOfAPendingFirstLoadStillLoadsItWhenNoRefresherIsOwed(t *testing.T) {
	authApp(t)
	prevRetry := firstLoadRetrySeconds
	firstLoadRetrySeconds = 3600 // the ticker's retry is not the one that loads it
	t.Cleanup(func() { firstLoadRetrySeconds = prevRetry })
	h := newReloadHarness(t, Conf.Internal.KeyDB, "manualloads.config.example.", "online-signing")
	const month = 30 * 86400
	polOld := map[string]DnssecPolicy{"old": named(validFor(kskzsk(dns.ED25519, dns.ED25519), month), "old")}
	withLivePolicies(t, map[string]DnssecPolicy{})
	prevSync := delegationSyncConf.Load()
	t.Cleanup(func() { delegationSyncConf.Store(prevSync) })

	zd, zoneFile := waitingForItsFirstLoad(t, h, "old", polOld)
	liveConfig.Store(&RuntimeConfig{DnssecPolicies: polOld})
	if zd.refresherOwed() {
		t.Fatal("the zone is owed a refresher; the test has lost its point")
	}
	if err := os.WriteFile(h.file, zoneFile, 0o644); err != nil {
		t.Fatal(err)
	}

	resp := make(chan RefresherResponse, 1)
	h.engineConf.Internal.RefreshZoneCh <- ZoneRefresher{Name: h.zone, Force: true, Response: resp}
	select {
	case r := <-resp:
		if r.Error {
			t.Fatalf("the engine refused the reload: %s", r.ErrorMsg)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the engine did not answer the manual reload")
	}
	if zd.FirstZoneLoad {
		t.Fatal("the manual reload did not do the first load, with no refresher owed")
	}
	if zd.HasServiceImpactingError() {
		t.Errorf("the zone is in an error state: %s", zd.ErrorMsg)
	}
	if n, p, _ := policyState(zd); n != "old" || p == nil || validityOf(p) != month {
		t.Errorf("after the first load: %q bound with signature validity %d; want %q", n, validityOf(p), "old")
	}
}

// A first load can take long (a transfer), and a reload that parses meanwhile has
// queued the refresher with the config the zone is to be bound by. The load used
// to commit the policy of its own parse regardless: keys under an algorithm the
// newest config no longer names, and the newest config's change of algorithm then
// refused as the change for a signed zone it is, so that only a rollover got out
// of it. The load now leaves the bind to that refresher.
//
// The engine is held at the end of the first load, the second reload parses and
// queues its refresher, and the engine goes on.
func TestAFirstLoadThatANewerReloadOvertookWhileItLoadedLeavesItsPolicyToThatReload(t *testing.T) {
	authApp(t)
	kdb := Conf.Internal.KeyDB
	t.Cleanup(func() { firstBindProbe = nil })
	h := newReloadHarness(t, kdb, "overtookload.config.example.")
	withLivePolicies(t, map[string]DnssecPolicy{})
	prevSync := delegationSyncConf.Load()
	t.Cleanup(func() { delegationSyncConf.Store(prevSync) })

	conf := &Config{}
	conf.Internal.KeyDB = kdb
	conf.Internal.RefreshZoneCh = h.engineConf.Internal.RefreshZoneCh // the harness's engine
	conf.Internal.BumpZoneCh = make(chan BumperData, 1)
	policy := func(alg string) map[string]DnssecPolicyConf {
		pol := DnssecPolicyConf{Algorithm: alg}
		pol.KSK.Lifetime, pol.ZSK.Lifetime, pol.CSK.Lifetime = "forever", "forever", "none"
		pol.SigValidity = DnssecPolicySigValidityConf{Default: "30d", Dnskey: "30d", Ds: "30d"}
		return map[string]DnssecPolicyConf{"base": pol}
	}
	conf.Zones = []ZoneConf{{Name: h.zone, Type: "primary", Store: "map", Zonefile: h.file, DnssecPolicy: "base", OptionsStrs: []string{"online-signing"}}}

	inFlight, release := make(chan struct{}), make(chan struct{})
	var once, releaseOnce sync.Once
	closeRelease := func() { releaseOnce.Do(func() { close(release) }) }
	defer closeRelease()
	firstBindProbe = func(z *ZoneData, zr ZoneRefresher) {
		if z.ZoneName != h.zone {
			return
		}
		once.Do(func() {
			close(inFlight)
			<-release
		})
	}

	conf.Dnssec.Policies = policy("ED25519")
	if _, err := conf.ReloadZoneConfig(context.Background()); err != nil {
		t.Fatalf("the first reload: %v", err)
	}
	select {
	case <-inFlight:
	case <-time.After(10 * time.Second):
		t.Fatal("the engine did not reach the end of the first load")
	}
	conf.Dnssec.Policies = policy("ECDSAP256SHA256")
	if _, err := conf.ReloadZoneConfig(context.Background()); err != nil {
		t.Fatalf("the second reload: %v", err)
	}
	closeRelease()
	marker := ZoneRefresher{Name: "marker.config.example.", Wait: true, Response: make(chan RefresherResponse, 1)}
	h.engineConf.Internal.RefreshZoneCh <- marker
	select {
	case <-marker.Response:
	case <-time.After(15 * time.Second):
		t.Fatal("the engine did not get through the refreshers")
	}

	zd, ok := Zones.Get(h.zone)
	if !ok {
		t.Fatal("the zone is not registered")
	}
	if zd.firstBindOwed.Load() {
		t.Error("the completion of the first load is still owed after the newer reload's refresher was applied")
	}
	if zd.HasServiceImpactingError() {
		t.Errorf("the zone is in an error state: %s", zd.ErrorMsg)
	}
	if n, p, _ := policyState(zd); n != "base" || p == nil || p.KSKAlgorithm != dns.ECDSAP256SHA256 {
		t.Errorf("the zone records %q bound to KSK algorithm %d; want %q bound to the newer reload's %d",
			n, kskAlgOf(p), "base", dns.ECDSAP256SHA256)
	}
	if !zoneIsReady(zd) {
		t.Error("the zone is not Ready: the first load was never completed")
	}
	signed := 0
	for _, rr := range servedRRset(t, zd, h.zone, dns.TypeSOA).RRSIGs {
		if sig, ok := rr.(*dns.RRSIG); ok {
			signed++
			if sig.Algorithm != dns.ECDSAP256SHA256 {
				t.Errorf("the SOA is signed with algorithm %d, want the newer reload's %d", sig.Algorithm, dns.ECDSAP256SHA256)
			}
		}
	}
	if signed == 0 {
		t.Error("the SOA is unsigned")
	}
	// The older config's algorithm never got a key.
	keys, err := kdb.GetDnssecKeys(h.zone, DnskeyStateActive)
	if err != nil {
		t.Fatalf("reading the zone's signing keys: %v", err)
	}
	if len(keys.KSKs)+len(keys.ZSKs) == 0 {
		t.Error("the zone has no signing keys")
	}
	for _, k := range append(append([]*PrivateKeyCache{}, keys.KSKs...), keys.ZSKs...) {
		if k.Algorithm == dns.ED25519 {
			t.Errorf("the zone has a signing key under the older reload's algorithm %d", k.Algorithm)
		}
	}
}

// A first load that nothing overtook is completed by the engine as it always was:
// the check is for a newer parse, and a refresher that is the newest binds.
func TestAFirstLoadNothingOvertookIsCompletedByItself(t *testing.T) {
	authApp(t)
	t.Cleanup(func() { firstBindProbe = nil })
	h := newReloadHarness(t, Conf.Internal.KeyDB, "notovertaken.config.example.", "online-signing")
	const month = 30 * 86400
	pols := map[string]DnssecPolicy{"base": named(validFor(kskzsk(dns.ED25519, dns.ED25519), month), "base")}
	withLivePolicies(t, map[string]DnssecPolicy{})
	prevSync := delegationSyncConf.Load()
	t.Cleanup(func() { delegationSyncConf.Store(prevSync) })
	asked := make(chan struct{})
	var once sync.Once
	firstBindProbe = func(z *ZoneData, zr ZoneRefresher) {
		if z.ZoneName == h.zone {
			once.Do(func() { close(asked) })
		}
	}

	zd := h.reload(false, "base", pols)
	select {
	case <-asked: // the first load asked whether it was overtaken
	case <-time.After(10 * time.Second):
		t.Fatal("the first load never asked whether it was overtaken; the probe was skipped")
	}
	if zd.firstBindOwed.Load() {
		t.Error("a first load that nothing overtook left its completion owed")
	}
	if n, p, _ := policyState(zd); n != "base" || p == nil {
		t.Errorf("the first load bound %q (%v), want base", n, p != nil)
	}
	if !zoneIsReady(zd) {
		t.Error("the zone is not Ready after its first load")
	}
}

// zoneIsReady reads the zone's Ready flag under its lock.
func zoneIsReady(zd *ZoneData) bool {
	zd.mu.Lock()
	defer zd.mu.Unlock()
	return zd.Ready
}

// The same for the first load that fails: a secondary signs, its primary is down,
// and it adopts the copy it persisted (initialLoadZone), which binds the policy of
// the refresher on its way out. A newer reload that parsed while the refresh was
// in flight leaves that bind to its own refresher, which the zone, now loaded, gets
// as it gets any: with its config merged, and the first bind as its policy step.
//
// The newer reload changes the algorithm, so that a bind of the older one is the
// bind that cannot be undone.
func TestAFirstLoadThatAdoptedAPersistedCopyLeavesItsPolicyToANewerReload(t *testing.T) {
	kdb := newTestKeyDB(t)
	conf, dir := persistentConf(t, kdb)
	kdb = Conf.Internal.KeyDB
	conf.Internal.KeyDB = kdb
	conf.Internal.RefreshZoneCh = make(chan ZoneRefresher, 2)
	conf.Internal.BumpZoneCh = make(chan BumperData, 1)
	if err := os.WriteFile(filepath.Join(dir, "example.zone"), []byte(s2Zone), 0644); err != nil {
		t.Fatalf("write zone file: %v", err)
	}
	const month = 30 * 86400
	older := map[string]DnssecPolicy{"base": named(validFor(kskzsk(dns.ED25519, dns.ED25519), month), "base")}
	newer := map[string]DnssecPolicy{"base": named(validFor(kskzsk(dns.ECDSAP256SHA256, dns.ECDSAP256SHA256), month), "base")}
	withLivePolicies(t, map[string]DnssecPolicy{})
	t.Cleanup(func() {
		firstBindProbe = nil
		if z, ok := Zones.Get("example."); ok {
			z.stopPublisher()
		}
		Zones.Remove("example.")
	})
	runRefreshEngine(t, conf)

	// The zone as ParseZones registers it, and a parse that took its number.
	zd := &ZoneData{ZoneName: "example.", Logger: log.Default(), FirstZoneLoad: true}
	Zones.Set("example.", zd)
	zd.latestParseSeq.Store(1)
	refresher := func(seq uint64, pols map[string]DnssecPolicy) ZoneRefresher {
		return ZoneRefresher{
			Name:           "example.",
			ZoneType:       Secondary,
			ZoneStore:      MapZone,
			Primaries:      []PeerConf{{Addr: "127.0.0.1:1"}}, // nothing listening
			ConfigUpdate:   true,
			Registered:     zd,
			ParseSeq:       seq,
			Options:        map[ZoneOption]bool{OptApiManagedZone: true, OptInlineSigning: true},
			DnssecPolicy:   "base",
			DnssecPolicies: pols,
		}
	}
	// A reload parses while the refresh of the first refresher is in flight.
	var once sync.Once
	firstBindProbe = func(z *ZoneData, zr ZoneRefresher) {
		if z == zd {
			once.Do(func() { z.latestParseSeq.Store(2) })
		}
	}

	conf.Internal.RefreshZoneCh <- refresher(1, older)
	deadline := time.Now().Add(10 * time.Second)
	for !zd.HasError(RefreshError) {
		if time.Now().After(deadline) {
			t.Fatal("the zone never recorded the failed transfer")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if zd.publishedSnapshot() == nil {
		t.Fatal("the persisted copy was not adopted; the test has lost its point")
	}
	if !zd.firstBindOwed.Load() {
		t.Error("the first load bound its own policy although a newer reload had parsed")
	}
	if name, _, ok, err := GetZoneAppliedPolicy(kdb, "example."); err != nil || ok {
		t.Errorf("the older reload's policy was applied: record %q %v %v", name, ok, err)
	}

	// The newer reload's refresher.
	newest := refresher(2, newer)
	newest.Wait, newest.Response = true, make(chan RefresherResponse, 1)
	conf.Internal.RefreshZoneCh <- newest
	select {
	case <-newest.Response:
	case <-time.After(10 * time.Second):
		t.Fatal("the newer reload's refresher was not answered")
	}
	if zd.firstBindOwed.Load() {
		t.Error("the completion of the first load is still owed after the newer reload's refresher was applied")
	}
	if zd.HasServiceImpactingError() {
		t.Errorf("the zone is in an error state: %s", zd.ErrorMsg)
	}
	if n, p, _ := policyState(zd); n != "base" || p == nil || p.KSKAlgorithm != dns.ECDSAP256SHA256 {
		t.Errorf("the zone records %q bound to KSK algorithm %d; want %q bound to the newer reload's %d",
			n, kskAlgOf(p), "base", dns.ECDSAP256SHA256)
	}
	signed := 0
	for _, rr := range servedRRset(t, zd, "example.", dns.TypeSOA).RRSIGs {
		if sig, ok := rr.(*dns.RRSIG); ok {
			signed++
			if sig.Algorithm != dns.ECDSAP256SHA256 {
				t.Errorf("the SOA is signed with algorithm %d, want the newer reload's %d", sig.Algorithm, dns.ECDSAP256SHA256)
			}
		}
	}
	if signed == 0 {
		t.Error("the served SOA carries no signature")
	}
}

// The wait for an owed refresher is asked again once the load is through. A manual
// reload, a NOTIFY or the ticker's retry that starts while no reload is in
// progress is admitted, and its load can take long; a reload that parses and
// publishes its snapshot meanwhile has a snapshot that no longer defines the name
// the zone has stored, which is what the completion would resolve. The zone was
// quarantined for it (DnssecError) and the reload's refresher, skipped for a zone
// in that state, never bound the new policy. The load now leaves the bind to the
// refresher the reload owes.
func TestAFirstLoadAdmittedBeforeAReloadParsedLeavesThePolicyToItsRefresher(t *testing.T) {
	for _, trigger := range []string{"manual reload", "ticker retry"} {
		t.Run(trigger, func(t *testing.T) {
			authApp(t)
			const zoneName = "admitted.config.example."
			prevRetry := firstLoadRetrySeconds
			firstLoadRetrySeconds = 3600 // the manual reload's test: the ticker is not the one that loads it
			if trigger == "ticker retry" {
				firstLoadRetrySeconds = 1
			}
			t.Cleanup(func() { firstLoadRetrySeconds = prevRetry })

			// The probe holds the engine at the end of the load that the trigger
			// starts. It is installed before the engine starts, and cleared after the
			// engine has stopped (cleanups run last-in first-out, and the harness
			// registers the engine's), since the ticker's retry reads it whenever the
			// load succeeds and nothing else orders that against this goroutine.
			inFlight, release := make(chan struct{}), make(chan struct{})
			var once, releaseOnce sync.Once
			closeRelease := func() { releaseOnce.Do(func() { close(release) }) }
			defer closeRelease()
			firstBindProbe = func(z *ZoneData, zr ZoneRefresher) {
				if z.ZoneName != zoneName || zr.Registered != nil {
					return
				}
				once.Do(func() {
					close(inFlight)
					<-release
				})
			}
			t.Cleanup(func() { firstBindProbe = nil })
			h := newReloadHarness(t, Conf.Internal.KeyDB, zoneName, "online-signing")
			const month = 30 * 86400
			polOld := map[string]DnssecPolicy{"old": named(validFor(kskzsk(dns.ED25519, dns.ED25519), month), "old")}
			polNew := map[string]DnssecPolicy{"new": named(validFor(kskzsk(dns.ED25519, dns.ED25519), 2*month), "new")}
			withLivePolicies(t, map[string]DnssecPolicy{})
			prevSync := delegationSyncConf.Load()
			t.Cleanup(func() { delegationSyncConf.Store(prevSync) })

			zd, zoneFile := waitingForItsFirstLoad(t, h, "old", polOld)
			liveConfig.Store(&RuntimeConfig{DnssecPolicies: polOld})
			if zd.refresherOwed() {
				t.Fatal("the zone is owed a refresher; the test has lost its point")
			}
			if err := os.WriteFile(h.file, zoneFile, 0o644); err != nil {
				t.Fatal(err)
			}
			var resp chan RefresherResponse
			if trigger == "manual reload" {
				resp = make(chan RefresherResponse, 1)
				h.engineConf.Internal.RefreshZoneCh <- ZoneRefresher{Name: h.zone, Force: true, Response: resp}
			}
			select {
			case <-inFlight:
			case <-time.After(15 * time.Second):
				t.Fatal("the engine did not reach the end of the load")
			}

			// A reload names "new", and no longer defines "old": it has parsed and
			// published its snapshot, and its refresher is not at the engine yet.
			h.conf.Internal.DnssecPolicies, h.conf.Zones = polNew, zonesNaming(h, "new")
			_, _, pending, err := h.conf.parseZones(context.Background(), true)
			if err != nil || len(pending) != 1 {
				t.Fatalf("parseZones: %d refreshers, err %v", len(pending), err)
			}
			liveConfig.Store(&RuntimeConfig{DnssecPolicies: polNew})
			if !zd.refresherOwed() {
				t.Fatal("the zone is not owed a refresher after the reload parsed; the test has lost its point")
			}
			closeRelease()

			if resp != nil {
				select {
				case r := <-resp:
					if r.Error {
						t.Errorf("the engine refused the reload: %s", r.ErrorMsg)
					}
				case <-time.After(10 * time.Second):
					t.Fatal("the engine did not answer the manual reload")
				}
			}
			for deadline := time.Now().Add(10 * time.Second); !zd.firstBindOwed.Load(); time.Sleep(10 * time.Millisecond) {
				if time.Now().After(deadline) {
					t.Fatal("the load did not leave its bind to the refresher that is owed")
				}
			}
			if zd.HasError(DnssecError) {
				zd.mu.Lock()
				msg := zd.Errors[DnssecError].Msg
				zd.mu.Unlock()
				t.Fatalf("the load quarantined the zone for the policy the reload replaced: %s", msg)
			}
			if _, p, _ := policyState(zd); p != nil {
				t.Error("the load bound a policy although a refresher with the current config was owed")
			}

			// The refresher arrives and completes the first load, with its own name
			// and policies.
			// The marker is for a name no refresher builds a zone for, answered when
			// the engine is through with the reload's refresher. (Not a refresh of
			// the zone: the engine reads the zone's fields as it dispatches one,
			// while the refresh that this refresher started is still writing them.)
			h.engineConf.Internal.RefreshZoneCh <- pending[0]
			marker := ZoneRefresher{Name: "marker.config.example.", Wait: true, Response: make(chan RefresherResponse, 1)}
			h.engineConf.Internal.RefreshZoneCh <- marker
			select {
			case <-marker.Response:
			case <-time.After(15 * time.Second):
				t.Fatal("the engine did not get through the reload's refresher")
			}
			if zd.firstBindOwed.Load() {
				t.Error("the completion of the first load is still owed after the reload's refresher was applied")
			}
			if zd.HasServiceImpactingError() {
				t.Errorf("the zone is in an error state: %s", zd.ErrorMsg)
			}
			if n, p, _ := policyState(zd); n != "new" || p == nil || validityOf(p) != 2*month {
				t.Errorf("after the first load: %q bound with signature validity %d; want %q bound to the reload's definition", n, validityOf(p), "new")
			}
			if !zoneIsReady(zd) {
				t.Error("the zone is not Ready: the first load was never completed")
			}
		})
	}
}

// A zone a reload removes while its first load is in flight is not the zone's
// registration any more, and the load binds, signs and records nothing for it: the
// keys and the last-applied policy are the keystore's, under the zone's name, and
// a registration of the zone that comes after finds them and is bound by them.
func TestAFirstLoadOfAZoneAReloadRemovedBindsNoPolicyAndRecordsNone(t *testing.T) {
	authApp(t)
	kdb := Conf.Internal.KeyDB
	t.Cleanup(func() { firstBindProbe = nil })
	h := newReloadHarness(t, kdb, "removedbind.kept.config.example.")
	withLivePolicies(t, map[string]DnssecPolicy{})
	prevSync := delegationSyncConf.Load()
	t.Cleanup(func() { delegationSyncConf.Store(prevSync) })

	const gone = "removedbind.gone.config.example."
	goneFile := filepath.Join(t.TempDir(), "zone")
	body := gone + "\t3600\tIN\tSOA\tns1." + gone + " hostmaster." + gone + " 1 7200 1800 604800 7200\n" +
		gone + "\t3600\tIN\tNS\tns1." + gone + "\n" + "ns1." + gone + "\t3600\tIN\tA\t192.0.2.53\n"
	if err := os.WriteFile(goneFile, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if z, ok := Zones.Get(gone); ok {
			z.stopPublisher()
		}
		Zones.Remove(gone)
	})

	conf := &Config{}
	conf.Internal.KeyDB = kdb
	conf.Internal.RefreshZoneCh = h.engineConf.Internal.RefreshZoneCh // the harness's engine
	conf.Internal.BumpZoneCh = make(chan BumperData, 1)
	pol := DnssecPolicyConf{Algorithm: "ED25519"}
	pol.KSK.Lifetime, pol.ZSK.Lifetime, pol.CSK.Lifetime = "forever", "forever", "none"
	pol.SigValidity = DnssecPolicySigValidityConf{Default: "30d", Dnskey: "30d", Ds: "30d"}
	conf.Dnssec.Policies = map[string]DnssecPolicyConf{"base": pol}
	kept := ZoneConf{Name: h.zone, Type: "primary", Store: "map", Zonefile: h.file, DnssecPolicy: "base", OptionsStrs: []string{"online-signing"}}
	leaving := ZoneConf{Name: gone, Type: "primary", Store: "map", Zonefile: goneFile, DnssecPolicy: "base", OptionsStrs: []string{"online-signing"}}

	inFlight, release := make(chan struct{}), make(chan struct{})
	var once, releaseOnce sync.Once
	closeRelease := func() { releaseOnce.Do(func() { close(release) }) }
	defer closeRelease()
	firstBindProbe = func(z *ZoneData, zr ZoneRefresher) {
		if z.ZoneName != gone {
			return
		}
		once.Do(func() {
			close(inFlight)
			<-release
		})
	}

	conf.Zones = []ZoneConf{kept, leaving}
	if _, err := conf.ReloadZoneConfig(context.Background()); err != nil {
		t.Fatalf("the reload that adds the zones: %v", err)
	}
	select {
	case <-inFlight:
	case <-time.After(10 * time.Second):
		t.Fatal("the engine did not reach the end of the first load of the second zone")
	}
	goneZd, ok := Zones.Get(gone)
	if !ok {
		t.Fatal("the zone is not registered while its first load is in flight; the test has lost its point")
	}
	conf.Zones = []ZoneConf{kept}
	if _, err := conf.ReloadZoneConfig(context.Background()); err != nil {
		t.Fatalf("the reload that removes the zone: %v", err)
	}
	if _, still := Zones.Get(gone); still {
		t.Fatal("the reload did not remove the zone; the test has lost its point")
	}

	closeRelease()
	marker := ZoneRefresher{Name: "marker.config.example.", Wait: true, Response: make(chan RefresherResponse, 1)}
	h.engineConf.Internal.RefreshZoneCh <- marker
	select {
	case <-marker.Response:
	case <-time.After(10 * time.Second):
		t.Fatal("the engine did not get through the first load")
	}

	if name, _, ok, err := GetZoneAppliedPolicy(kdb, gone); err != nil || ok {
		t.Errorf("the load recorded a last-applied policy for the zone that was removed: %q %v %v", name, ok, err)
	}
	// The accessor's answer for a zone with no keys is an empty set and no error;
	// anything else says nothing about whether the keys exist.
	keys, err := kdb.GetDnssecKeys(gone, DnskeyStateActive)
	if err != nil || keys == nil {
		t.Fatalf("reading the signing keys of the zone that was removed: %v (keys %v)", err, keys)
	}
	if len(keys.KSKs)+len(keys.ZSKs) > 0 {
		t.Errorf("the load made signing keys for the zone that was removed: %d KSK, %d ZSK", len(keys.KSKs), len(keys.ZSKs))
	}
	goneZd.mu.Lock()
	bound := goneZd.DnssecPolicy != nil
	goneZd.mu.Unlock()
	if bound {
		t.Error("the load bound a policy to the zone that was removed")
	}
	if z, registered := Zones.Get(gone); registered {
		z.stopPublisher()
		t.Error("the zone a reload removed while its first load was in flight is registered again")
	}
}

// A first load that left its completion to a config refresher has published the
// zone's data and nothing else: the zone is not bound, signed, replayed or Ready,
// and its callbacks are owed. A later `zone reload` or NOTIFY for the zone, which
// carries no config and so cannot complete it, used to be dispatched as a refresh
// like any other, whose publish and post-refresh callbacks run as for a zone that
// is complete: before the bind. It now waits for the refresher that is owed,
// which completes the first load and then refreshes.
func TestARefreshThatCannotCompleteAnOwedFirstLoadWaitsForTheRefresherThatCan(t *testing.T) {
	authApp(t)
	const zoneName = "owedwaits.config.example."
	prevRetry := firstLoadRetrySeconds
	firstLoadRetrySeconds = 3600 // the ticker is not what refreshes it
	t.Cleanup(func() { firstLoadRetrySeconds = prevRetry })

	inFlight, release := make(chan struct{}), make(chan struct{})
	var once, releaseOnce sync.Once
	closeRelease := func() { releaseOnce.Do(func() { close(release) }) }
	defer closeRelease()
	firstBindProbe = func(z *ZoneData, zr ZoneRefresher) {
		if z.ZoneName != zoneName || zr.Registered != nil {
			return
		}
		once.Do(func() {
			close(inFlight)
			<-release
		})
	}
	t.Cleanup(func() { firstBindProbe = nil })
	h := newReloadHarness(t, Conf.Internal.KeyDB, zoneName, "online-signing")
	const month = 30 * 86400
	polOld := map[string]DnssecPolicy{"old": named(validFor(kskzsk(dns.ED25519, dns.ED25519), month), "old")}
	polNew := map[string]DnssecPolicy{"new": named(validFor(kskzsk(dns.ED25519, dns.ED25519), 2*month), "new")}
	withLivePolicies(t, map[string]DnssecPolicy{})
	prevSync := delegationSyncConf.Load()
	t.Cleanup(func() { delegationSyncConf.Store(prevSync) })

	zd, zoneFile := waitingForItsFirstLoad(t, h, "old", polOld)
	liveConfig.Store(&RuntimeConfig{DnssecPolicies: polOld})
	// The post-refresh callbacks of the zone, counted. Before anything is sent to
	// the engine, which ranges the slice without a lock once the zone is live.
	var posts atomic.Int32
	zd.OnZonePostRefresh = append(zd.OnZonePostRefresh, func(*ZoneData) { posts.Add(1) })

	// A manual reload loads the zone, and is held at the end of the load; a reload
	// parses and publishes its snapshot, and its refresher is not queued. The
	// load leaves its completion to that refresher.
	if err := os.WriteFile(h.file, zoneFile, 0o644); err != nil {
		t.Fatal(err)
	}
	first := make(chan RefresherResponse, 1)
	h.engineConf.Internal.RefreshZoneCh <- ZoneRefresher{Name: h.zone, Force: true, Response: first}
	select {
	case <-inFlight:
	case <-time.After(15 * time.Second):
		t.Fatal("the engine did not reach the end of the load")
	}
	h.conf.Internal.DnssecPolicies, h.conf.Zones = polNew, zonesNaming(h, "new")
	_, _, pending, err := h.conf.parseZones(context.Background(), true)
	if err != nil || len(pending) != 1 {
		t.Fatalf("parseZones: %d refreshers, err %v", len(pending), err)
	}
	liveConfig.Store(&RuntimeConfig{DnssecPolicies: polNew})
	closeRelease()
	select {
	case <-first:
	case <-time.After(10 * time.Second):
		t.Fatal("the engine did not answer the first manual reload")
	}
	if !zd.firstBindOwed.Load() || zd.FirstZoneLoad {
		t.Fatal("the zone is not loaded with its completion owed; the test has lost its point")
	}

	// A second manual reload, while the completion is owed.
	second := make(chan RefresherResponse, 1)
	h.engineConf.Internal.RefreshZoneCh <- ZoneRefresher{Name: h.zone, Force: true, Response: second}
	select {
	case r := <-second:
		if r.Error {
			t.Errorf("the engine refused the second reload: %s", r.ErrorMsg)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the engine did not answer the second manual reload")
	}
	time.Sleep(500 * time.Millisecond) // a refresh the engine dispatched would have run by now
	if n := posts.Load(); n != 0 {
		t.Errorf("the post-refresh callbacks ran %d times before the first load was completed: the refresh published ahead of the bind", n)
	}
	if _, p, _ := policyState(zd); p != nil {
		t.Error("a policy is bound before the refresher that completes the first load was applied")
	}
	if !zd.firstBindOwed.Load() {
		t.Error("the completion is no longer owed, and no refresher completed it")
	}

	// The refresher that is owed completes the load, then refreshes. The marker is
	// answered when the engine is through with it.
	h.engineConf.Internal.RefreshZoneCh <- pending[0]
	marker := ZoneRefresher{Name: "marker.config.example.", Wait: true, Response: make(chan RefresherResponse, 1)}
	h.engineConf.Internal.RefreshZoneCh <- marker
	select {
	case <-marker.Response:
	case <-time.After(15 * time.Second):
		t.Fatal("the engine did not get through the reload's refresher")
	}
	if zd.firstBindOwed.Load() {
		t.Error("the completion is still owed after the reload's refresher was applied")
	}
	if n, p, _ := policyState(zd); n != "new" || p == nil || validityOf(p) != 2*month {
		t.Errorf("after the first load: %q bound with signature validity %d; want %q bound to the reload's definition", n, validityOf(p), "new")
	}
	if !zoneIsReady(zd) {
		t.Error("the zone is not Ready: the first load was never completed")
	}
}
