/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package tdns

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/johanix/tdns/v2/zonemd"
	"github.com/miekg/dns"
)

// Verifying the ZONEMD (RFC 8976) of a zone this server holds. The check
// itself is v2/zonemd.

// VerifyZonemdOfPublished verifies the zone as it is being served.
func (zd *ZoneData) VerifyZonemdOfPublished(opts zonemd.VerifyOpts) (*zonemd.Report, error) {
	if zd == nil {
		return nil, fmt.Errorf("no zone")
	}
	snap := zd.publishedSnapshot()
	if snap == nil {
		return nil, fmt.Errorf("zone %s: nothing published to verify", zd.ZoneName)
	}
	return zonemd.Verify(zd.ZoneName, zoneRRsFromSnapshot(snap), opts)
}

// verifyZonemdOfWorkingData verifies a zone that has been parsed or
// transferred but not yet published -- the scratch ZoneData the refresh path
// builds, which is the only moment at which an incoming zone can still be
// refused.
func (zd *ZoneData) verifyZonemdOfWorkingData(opts zonemd.VerifyOpts) (*zonemd.Report, error) {
	if zd == nil || zd.Data == nil {
		return nil, fmt.Errorf("no zone data")
	}
	var rrs []dns.RR
	for tuple := range zd.Data.Iter() {
		od := tuple.Val
		rrs = append(rrs, ownerRRsForDigest(&od)...)
	}
	return zonemd.Verify(zd.ZoneName, rrs, opts)
}

// gateIncomingZonemd is the `verify-zonemd` check, run against a zone that has
// been parsed or transferred but not yet adopted.
//
// The placement is the whole feature. It runs on the scratch ZoneData, before
// the pre-refresh callbacks and before the hard flip, because that is the last
// moment at which the answer can still change what the server does. Verifying
// after adoption would produce a log line about a zone already being served.
//
// Returns an error when the zone must be refused; the caller restores the
// previous status and keeps serving what it had. A refusal is not the end of
// the matter: the refresh engine turns the error into a RefreshError and tries
// again on the next interval, so a primary that fixes its digest is picked up
// without intervention.
//
// zd is the LIVE zone (whose options and failure mode apply); incoming is the
// scratch zone being considered.
func (zd *ZoneData) gateIncomingZonemd(ctx context.Context, incoming *ZoneData, source string) error {
	if zd == nil || incoming == nil || !zd.Option(OptVerifyZonemd) {
		return nil
	}

	// Digesting a large zone takes real time, and this runs between the
	// caller's own cancellation checks. Verifying a zone for a daemon that is
	// shutting down is work nobody will use, and doing it delays the shutdown
	// by the length of a full digest -- the same reasoning that puts a check
	// in front of the parse and the publish either side of here.
	if cerr := ctx.Err(); cerr != nil {
		return fmt.Errorf("verify-zonemd %s: %w", zd.ZoneName, cerr)
	}

	report, err := incoming.verifyZonemdOfWorkingData(zonemd.VerifyOpts{})
	if err != nil {
		// The check could not be RUN -- a zone with no apex SOA, which the
		// parse and transfer paths reject on their own account anyway. Not a
		// verification failure, and not something to refuse a zone over twice.
		lg.Warn("verify-zonemd: the check could not be run",
			"zone", zd.ZoneName, "source", source, "error", err)
		return nil
	}

	switch report.Outcome() {
	case zonemd.Valid:
		lg.Info("verify-zonemd: the incoming zone's digest describes it",
			"zone", zd.ZoneName, "source", source, "serial", report.SoaSerial,
			"took", report.Duration.Round(time.Millisecond))
		return nil

	case zonemd.Absent:
		// A zone with no ZONEMD is not a zone that failed verification. The
		// option says "check the digest if there is one"; making it mean "and
		// refuse a zone that publishes none" would turn it into a policy about
		// the upstream's configuration, which is a different setting and one
		// nobody asked for here.
		lg.Debug("verify-zonemd: the incoming zone publishes no ZONEMD; nothing to check",
			"zone", zd.ZoneName, "source", source, "serial", report.SoaSerial)
		return nil

	case zonemd.Unsupported:
		// Reserved and unimplemented codepoints exist so a publisher can say
		// "not for you". Refusing here would make every algorithm this build
		// does not yet implement an outage for every zone that adopts it.
		lg.Warn("verify-zonemd: the incoming zone's ZONEMD uses no scheme or algorithm"+
			" this build implements, so it could not be checked; adopting the zone",
			"zone", zd.ZoneName, "source", source, "serial", report.SoaSerial,
			"detail", report.Summary())
		return nil
	}

	// Invalid.
	if zd.zonemdVerifyFailureMode() == ZonemdOnFailureWarn {
		lg.Error("verify-zonemd: the incoming zone's ZONEMD does not describe it;"+
			" adopting it anyway because on-verify-failure is \"warn\"",
			"zone", zd.ZoneName, "source", source, "serial", report.SoaSerial,
			"detail", report.Summary())
		return nil
	}
	lg.Error("verify-zonemd: REFUSING the incoming zone, whose ZONEMD does not describe it;"+
		" the previously loaded content is still being served",
		"zone", zd.ZoneName, "source", source, "serial", report.SoaSerial,
		"detail", report.Summary())
	return fmt.Errorf("zone %s: refusing the zone received from %s: its ZONEMD does not"+
		" describe it (serial %d); set zonemd.on-verify-failure: warn to adopt it anyway",
		zd.ZoneName, source, report.SoaSerial)
}

// zonemdVerifyFailureMode returns the resolved on-verify-failure setting,
// defaulting to refuse for a zone whose config never set one.
func (zd *ZoneData) zonemdVerifyFailureMode() string {
	zd.mu.Lock()
	defer zd.mu.Unlock()
	if zd.zonemdOnVerifyFailure == "" {
		return ZonemdOnFailureRefuse
	}
	return zd.zonemdOnVerifyFailure
}

// ZonemdStatusReport builds the API/CLI view of a zone's ZONEMD.
//
// verify decides whether the digests are recomputed. Without it this reads the
// published RRset and reports what it says, which costs nothing; with it the
// zone is digested, which for a large zone is the expensive part of the
// feature and is why it is a separate verb.
func (zd *ZoneData) ZonemdStatusReport(verify bool, opts zonemd.VerifyOpts) (*ZonemdStatus, error) {
	if zd == nil {
		return nil, fmt.Errorf("no zone")
	}
	st := &ZonemdStatus{
		Zone:       zd.ZoneName,
		Publishing: zd.Option(OptPublishZonemd),
		Verifying:  zd.Option(OptVerifyZonemd),
	}
	zd.mu.Lock()
	st.Scheme, st.Algorithms = zd.zonemdSchemeLocked(), zd.zonemdAlgsLocked()
	st.OnVerifyFailure = zd.zonemdOnVerifyFailure
	// Reported for a zone that has actually digested something. A zone that
	// publishes no ZONEMD has no cache and saying "0 of 0" about it would be
	// noise dressed as information.
	if zd.zonemdCacheStats.Owners > 0 {
		cs := zd.zonemdCacheStats
		st.Cache = &cs
	}
	zd.mu.Unlock()
	if st.OnVerifyFailure == "" {
		st.OnVerifyFailure = ZonemdOnFailureRefuse
	}

	snap := zd.publishedSnapshot()
	if snap == nil {
		return nil, fmt.Errorf("zone %s: nothing published", zd.ZoneName)
	}
	if verify {
		report, err := zonemd.Verify(zd.ZoneName, zoneRRsFromSnapshot(snap), opts)
		if err != nil {
			return nil, err
		}
		st.Report = report
		return st, nil
	}

	// Status without a recomputation: describe what is published and say
	// nothing about whether it is right. Reporting "valid" here on the
	// strength of not having looked would be the worst answer available.
	report := &zonemd.Report{Zone: zd.ZoneName, SoaSerial: snap.Serial,
		Verdict: zonemd.Absent.String()}
	apex := getOwnerFrom(snap, zd.ZoneName)
	if apex != nil {
		for _, rr := range apex.RRtypes.GetOnlyRRSet(dns.TypeZONEMD).RRs {
			z, ok := rr.(*dns.ZONEMD)
			if !ok {
				continue
			}
			report.Verdict = "" // "published, not checked"
			report.Checks = append(report.Checks, zonemd.Check{
				Scheme:        z.Scheme,
				Algorithm:     z.Hash,
				AlgorithmName: zonemd.AlgName(z.Hash),
				Serial:        z.Serial,
				Published:     strings.ToLower(z.Digest),
				SerialMatch:   z.Serial == snap.Serial,
			})
		}
	}
	st.Report = report
	return st, nil
}
