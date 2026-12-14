/*
 * Copyright (c) 2026 Johan Stenstam, johani@johani.org
 *
 * ZoneData's side of v2/xfr: what tdns adds around a transfer (readiness,
 * expiry, signing, the parent for CDS/CSYNC, certificate checks).
 */
package tdns

import (
	"context"
	"crypto/x509"
	"fmt"
	"time"

	core "github.com/johanix/tdns/v2/core"
	"github.com/johanix/tdns/v2/xfr"
	"github.com/miekg/dns"
)

// --- transfer in ---

// inbound is what an inbound transfer of this zone needs: the keys, the
// source addresses, and service.maxtransferrecords as it is now
// (zone_sizes.go), so a reload changes the cap for the next transfer.
func (zd *ZoneData) inbound(conf *Config) xfr.Inbound {
	srcs, tier := zd.EffectiveTransferSrcWithSource()
	return xfr.Inbound{Security: conf, Sources: srcs, SourceTier: tier, MaxRecords: maxTransferRecords()}
}

// ZoneTransferIn pulls a whole zone from the upstream primary described by up:
// AXFR over Do53, or over TLS (XoT, RFC 9103) when up.Transport is dot. See
// xfr.Zone.AxfrIn.
func (zd *ZoneData) ZoneTransferIn(ctx context.Context, up PeerConf, serial uint32, ttype string, conf *Config) (uint32, error) {
	if up.Addr == "" {
		Fatal("ZoneTransfer: upstream not set")
	}

	// Refused rather than served. AxfrIn drains through SortFunc, which records
	// only the first SOA and appends everything else -- feed it a difference
	// stream and the deletes are applied as ADDITIONS and the bracket SOAs
	// vanish, which is silent corruption of the zone we serve. ixfrTransferIn
	// exists precisely because that cannot be done here.
	if ttype == "ixfr" {
		return 0, fmt.Errorf("ZoneTransferIn %s: incremental transfer must go through ixfrTransferIn, "+
			"which parses difference sequences; this path would apply deletes as additions", zd.ZoneName)
	}

	soaSerial, records, err := zd.AxfrIn(ctx, up, zd.inbound(conf))
	if err != nil {
		return 0, err
	}
	// The journal anchors to the FILE, not to whatever the serial becomes
	// after load-time signing and republication. See ZoneData.fileSerial.
	zd.fileSerial = soaSerial
	// The zone's record count (zone_sizes.go), as xfr counted it: every
	// record received, less the closing SOA.
	zd.inRecords = countedRecords(records)
	return soaSerial, nil
}

func (zd *ZoneData) ixfrTransferIn(ctx context.Context, up PeerConf, serial uint32, conf *Config) (ixfrOutcome, []dns.RR, error) {
	return zd.IxfrIn(ctx, up, serial, zd.inbound(conf))
}

func (zd *ZoneData) openTransferStream(ctx context.Context, up PeerConf, msg *dns.Msg, conf *Config) (<-chan *dns.Envelope, *dns.Transfer, error) {
	return zd.OpenTransferStream(ctx, up, msg, zd.inbound(conf))
}

func (zd *ZoneData) drainTransferEnvelopes(ctx context.Context, answerChan <-chan *dns.Envelope,
	upstream string, firstSoaSeen bool, abort func(), limit int) (int, error) {
	return zd.DrainTransferEnvelopes(ctx, answerChan, upstream, firstSoaSeen, abort, limit)
}

func materializeForIxfr(snap *zoneSnapshot, touched map[string]bool) (*core.NameMap[OwnerData], map[signedKey]bool) {
	if snap == nil {
		return xfr.MaterializeForIxfr(nil, touched)
	}
	return xfr.MaterializeForIxfr(&snap.Snapshot, touched)
}

// --- transfer out ---

// certCheck proves a downstream's client certificate for the tls-* mechanisms.
type certCheck struct{ imr *Imr }

func (certCheck) PinMatches(leaf *x509.Certificate, pins []string) bool {
	return pinMatches(leaf, pins)
}

func (certCheck) VerifyPKIX(leaf *x509.Certificate, presented []*x509.Certificate, caFile, name string) error {
	return verifyClientCertPKIX(leaf, presented, caFile, name)
}

func (c certCheck) VerifyDANE(ctx context.Context, leaf *x509.Certificate, name string) error {
	return verifyClientCertDANE(ctx, leaf, name, c.imr)
}

// authorizeTransfer is xfr.AuthorizeTransfer for this zone's downstreams and
// downstream-auth. imr may be nil; tls-dane then fails closed.
func (zd *ZoneData) authorizeTransfer(ctx context.Context, w dns.ResponseWriter, r *dns.Msg, imr *Imr) error {
	return xfr.AuthorizeTransfer(ctx, w, r, zd.Downstreams, zd.DownstreamAuth, certCheck{imr: imr})
}

func (zd *ZoneData) refuseTransfer(w dns.ResponseWriter, r *dns.Msg) (int, error) {
	return xfr.Refuse(w, r, zd.ZoneName, zd.Logger)
}

// ZoneTransferOut streams the zone to an authorized downstream. imr is only
// consulted by the downstream-auth tls-dane mechanism and may be nil (the
// mechanism then fails closed).
func (zd *ZoneData) ZoneTransferOut(ctx context.Context, w dns.ResponseWriter, r *dns.Msg, imr *Imr) (int, error) {
	zone := dns.Fqdn(zd.ZoneName)

	// The complete authorization gate: downstreams ACL (address + TSIG) plus
	// the per-zone downstream-auth mechanism ladder. See v2/downstream_auth.go.
	if err := zd.authorizeTransfer(ctx, w, r, imr); err != nil {
		zd.Logger.Printf("ZoneTransferOut: %s: refusing transfer to %s: %v", zone, w.RemoteAddr(), err)
		return zd.refuseTransfer(w, r)
	}

	// Admission is decided on Ready, the zone's "holds a servable published
	// snapshot" flag, and not on Status. Status is the refresh engine's
	// progress marker and reads `loading` for the whole of EVERY refresh --
	// including a refresh of a zone that is already loaded and still answering
	// queries from the snapshot it published. Refusing on it turned each
	// refresh into a window in which a downstream that asked was refused
	// although we could hand it the very zone we serve (#1016).
	//
	// What stays refused is a zone with nothing to offer yet (first load, a
	// withheld zone: Ready is false) and one in a service-impacting error, the
	// state whose queries are answered SERVFAIL. RefreshError is not one: the
	// published copy is still the zone's.
	//
	// Read together under one lock acquisition: Ready, Status, the store and the
	// error registry are all written under zd.mu, the store by the refresh's own
	// publish, so separate reads could mix two moments of the zone.
	zd.mu.Lock()
	ready, status, store := zd.Ready, zd.Status, zd.ZoneStore
	inError := zd.hasServiceImpactingErrorLocked()
	zd.mu.Unlock()

	if !ready {
		zd.Logger.Printf("ZoneTransferOut: %s: refusing transfer, zone status %s (not ready: nothing servable published yet)",
			zone, ZoneStatusToString[status])
		return zd.refuseTransfer(w, r)
	}
	if inError {
		zd.Logger.Printf("ZoneTransferOut: %s: refusing transfer, zone is in a service-impacting error", zone)
		return zd.refuseTransfer(w, r)
	}
	// A secondary past SOA EXPIRE is no longer entitled to answer from the copy
	// it holds (RFC 1034 section 4.3.5), and its queries are SERVFAILed on that
	// ground. A transfer is the same answer in bulk, so it is refused on the
	// same ground. Asked here, and not folded into inError above, because
	// expire is deliberately NOT a service-impacting error: the refresh ticker
	// skips those zones, and an expired zone would then have no way back. It
	// keeps being refreshed, and the next usable SOA un-expires it. HasExpired
	// takes zd.mu itself, so it is asked outside the lock above.
	if zd.HasExpired() {
		zd.Logger.Printf("ZoneTransferOut: %s: refusing transfer, the zone has passed SOA EXPIRE since its last confirmed refresh (%s)",
			zone, zd.lastRefresh().Format(time.RFC3339))
		return zd.refuseTransfer(w, r)
	}

	if store != MapZone {
		zd.Logger.Printf("ZoneTransferOut: %s: refusing transfer, zone store %s not supported",
			zone, ZoneStoreToString[store])
		return zd.refuseTransfer(w, r)
	}

	// Pin ONE snapshot for the whole transfer so every owner comes from the
	// same serial — no torn AXFR (M1).
	snap := zd.publishedSnapshot()
	if snap == nil {
		zd.Logger.Printf("ZoneTransferOut: %s: refusing transfer, no published snapshot", zone)
		return zd.refuseTransfer(w, r)
	}
	apex := getOwnerFrom(snap, zd.ZoneName)
	if apex == nil {
		zd.Logger.Printf("ZoneTransferOut: %s: refusing transfer, missing apex", zone)
		return zd.refuseTransfer(w, r)
	}
	// Fail-closed: a zone configured to be signed must never be transferred
	// unsigned. The SOA is an apex RRset and is always signed in a healthy
	// signed zone, so an SOA with no RRSIG means the pinned snapshot is not
	// (yet / any longer) signed — refuse rather than hand a secondary a zone it
	// would serve BOGUS. Catches both a persistent sign failure and the reload
	// re-sign window. (Surfacing WHY is deferred to the DnssecError redesign.)
	soaRRset := apex.RRtypes.GetOnlyRRSet(dns.TypeSOA)
	if len(soaRRset.RRs) != 0 && zd.signsHere() && len(soaRRset.RRSIGs) == 0 {
		zd.Logger.Printf("ZoneTransferOut: %s: refusing transfer, zone is configured to be signed but the SOA has no RRSIG (unsigned/broken)", zone)
		return zd.refuseTransfer(w, r)
	}

	// Said at the default level, because it is the one line that shows a
	// downstream was served in the middle of a refresh rather than refused.
	if status == ZoneStatusLoading {
		zd.Logger.Printf("ZoneTransferOut: %s: a refresh is in progress; serving the published copy, serial %d", zone, snap.Serial)
	}
	if zd.Verbose {
		zd.Logger.Printf("ZoneTransferOut: Will try to serve zone %s", zone)
	}

	return xfr.SendZone(w, r, xfr.Outbound{
		ZoneName: zd.ZoneName,
		Snapshot: &snap.Snapshot,
		Logger:   zd.Logger,
		Verbose:  zd.Verbose || Globals.Debug,
	})
}

// --- IXFR history ---

// updateIxfrChainLocked maintains zd.IxfrChain across one publish: called
// under zd.mu from publishWorkingSetLocked immediately before the snapshot is
// built, so the chain copied into the new snapshot always ends exactly at the
// new snapshot's serial. old is the currently-published snapshot; newSerial /
// newData describe the snapshot about to be built.
func (zd *ZoneData) updateIxfrChainLocked(old *zoneSnapshot, newSerial uint32, newData map[string]*OwnerData) {
	epochReset := zd.wsIxfrEpochReset
	zd.wsIxfrEpochReset = false

	budget := zd.ixfrBudget()
	// A wholesale replace (refresh/reload/AXFR-in) of a zone without
	// ixfr-from-differences starts a new epoch. With the option a replace is
	// diffed like any other publish: the guards in NextChain cover what can go
	// wrong across it (#1006).
	if budget >= 0 && epochReset {
		zd.IxfrChain = nil
		return
	}
	var prev *xfr.Snapshot
	if old != nil {
		prev = &old.Snapshot
	}
	zd.IxfrChain = xfr.NextChain(zd.ZoneName, zd.IxfrChain, prev, newSerial, newData, budget)
}

func ixfrDeltaSteps(snap *zoneSnapshot, clientSerial uint32) ([]Ixfr, bool) {
	if snap == nil {
		return nil, false
	}
	return xfr.DeltaSteps(&snap.Snapshot, clientSerial)
}

// --- NOTIFY ---

// Notifier drains the NOTIFY queue and sends outbound NOTIFYs, signing each with
// the matching notify-peer's TSIG key. conf is threaded for the key store. See
// xfr.RunNotifier. NOTE: tdns-mp pins a published tdns/v2 and calls Notifier at
// four sites (start_signer/agent/auditor/combiner) — when it bumps the
// dependency, pass its conf.Config: Notifier(ctx, conf.Config,
// conf.Config.Internal.NotifyQ).
func Notifier(ctx context.Context, conf *Config, notifyreqQ chan NotifyRequest) error {
	return xfr.RunNotifier(ctx, xfr.NotifierConfig{
		Tracker:       conf.Internal.NotifyTracker,
		Security:      conf,
		Retries:       conf.AuthEngine.NotifyRetries,
		RetryInterval: conf.AuthEngine.NotifyRetryInterval,
		Current: func(zone string) (xfr.NotifyZone, bool) {
			zd, ok := Zones.Get(zone)
			if !ok {
				return nil, false
			}
			return zd, true
		},
	}, notifyreqQ)
}

// SendNotify sends NOTIFY to every target and aggregates with any-success-wins
// semantics. See xfr.SendNotify.
func (zd *ZoneData) SendNotify(ctx context.Context, conf *Config, ntype uint16, targets []string) (int, []dns.EDNS0_EDE, error) {
	return xfr.SendNotify(ctx, zd, conf, ntype, targets)
}

func (zd *ZoneData) notifyOne(ctx context.Context, conf *Config, ntype uint16, dst string) notifyAttempt {
	return xfr.NotifyOne(ctx, zd, conf, ntype, dst)
}

func (zd *ZoneData) notifyOneOver(ctx context.Context, conf *Config, ntype uint16, dst, network string) notifyAttempt {
	return xfr.NotifyOneOver(ctx, zd, conf, ntype, dst, network)
}

func (zd *ZoneData) notifyMsg(ntype uint16) *dns.Msg {
	return xfr.NotifyMsg(zd, ntype)
}

// NotifyName, NotifySOA, NotifySources, NotifyRetry, NotifyPrecheck and
// NotifyDownstreams (with xfr.Zone's NotifyKeyFor) make ZoneData an
// xfr.NotifyZone.

func (zd *ZoneData) NotifyName() string { return zd.ZoneName }

// NotifySOA returns a copy of the SOA the zone is serving, or nil when nothing
// is published. A copy, because the snapshot's SOA is shared with every reader.
func (zd *ZoneData) NotifySOA() dns.RR {
	snap := zd.publishedSnapshot()
	if snap == nil || snap.SOA == nil {
		return nil
	}
	return dns.Copy(snap.SOA)
}

// NotifySources is the zone's effective transfer source: the zone's
// transfer-src, else authengine.transfer-src (#1062).
func (zd *ZoneData) NotifySources() ([]string, string) {
	// A config-update refresh replaces zd.TransferSrc under zd.mu, and NOTIFY
	// runs on the Notifier's worker goroutines, so copy the list under the lock.
	// The lookup runs outside it. No NOTIFY caller holds zd.mu.
	zd.mu.Lock()
	defer zd.mu.Unlock()
	srcs, tier := zd.EffectiveTransferSrcWithSource()
	return append([]string(nil), srcs...), tier
}

// NotifyRetry is the zone's own resend settings. Takes zd.mu, so never call it
// holding the tracker's lock (notifyIfServableLocked holds zd.mu when it calls
// Mark, which takes it).
func (zd *ZoneData) NotifyRetry() (*int, time.Duration) {
	zd.mu.Lock()
	defer zd.mu.Unlock()
	return zd.notifyRetries, zd.notifyRetryInterval
}

// NotifyPrecheck refuses a request that cannot be sent at all, with the rcode
// and error SendNotify has always returned for it.
func (zd *ZoneData) NotifyPrecheck(ntype uint16, targets []string) (int, error) {
	if zd.ZoneName == "." {
		return dns.RcodeServerFailure, fmt.Errorf("zone %q: error: zone name not specified. Ignoring notify request", zd.ZoneName)
	}

	switch ntype {
	case dns.TypeSOA:
		// We send to the targets passed in by the caller (derived from the
		// zone's notify peers), so validate that slice — not zd.Notify, which
		// can diverge from the actual targets for this request.
		if len(targets) == 0 {
			return dns.RcodeServerFailure, fmt.Errorf("zone %q: error: no downstreams. Ignoring notify request", zd.ZoneName)
		}

	case dns.TypeCSYNC, dns.TypeCDS:
		// Here we need the parent notify receiver addresses
		if _, err := zd.ResolveParent(); err != nil {
			return dns.RcodeServerFailure, fmt.Errorf("zone %q: error: failure locating parent zone name (%v). Ignoring notify request", zd.ZoneName, err)
		}

	case dns.TypeDNSKEY:
	//		lookupzone = zonename
	//		lookupserver = childpri

	default:
		lgDns.Error("unsupported notify type", "type", dns.TypeToString[ntype])
	}
	return dns.RcodeSuccess, nil
}

// NotifyDownstreams returns the zone's downstream NOTIFY targets, as a publish
// computes them.
func (zd *ZoneData) NotifyDownstreams() []string {
	zd.mu.Lock()
	defer zd.mu.Unlock()
	return peerAddrs(zd.Notify)
}

var _ xfr.NotifyZone = (*ZoneData)(nil)
