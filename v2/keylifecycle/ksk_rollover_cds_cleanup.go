package keylifecycle

import (
	"context"
	"fmt"
	"time"

	tdns "github.com/johanix/tdns/v2"

	"github.com/miekg/dns"
)

// releaseRolloverCDS is CleanupCdsAfterConfirm's work, run by the DS
// engine.
//
// Behavior:
//   - last_published_cds_index_low/high NULL → no-op (we own no CDS).
//   - Reload the KSK rows referenced by the saved range. Re-derive
//     the expected CDS RRset from those rows (same path as
//     ComputeTargetCDSSetForZone — the rows' state may have advanced
//     since publish, but the key material is what defines a CDS).
//   - Read the current CDS RRset from the in-memory zone. Compare
//     expected vs current as a set of (KeyTag, Algorithm, DigestType,
//     Digest) tuples — TTL, ownername case, and order are immaterial.
//   - Equal sets → unpublish the CDS RRset and wait until the zone
//     serves none; then clear last_published_cds_index_low/high.
//   - Unequal sets → another caller has taken ownership; log INFO,
//     clear last_published_cds_index_low/high (so we don't retry next
//     cycle), leave CDS on the wire untouched.
func releaseRolloverCDS(ctx context.Context, kdb *tdns.KeyDB, zd *tdns.ZoneData) error {
	zone := dns.Fqdn(zd.ZoneName)

	row, err := LoadRolloverZoneRow(kdb, zone)
	if err != nil {
		return fmt.Errorf("load row: %w", err)
	}
	if row == nil {
		return nil
	}
	if !row.LastPublishedCdsIndexLow.Valid || !row.LastPublishedCdsIndexHigh.Valid {
		return nil
	}
	low := int(row.LastPublishedCdsIndexLow.Int64)
	high := int(row.LastPublishedCdsIndexHigh.Int64)

	// Re-derive the expected CDS set from KSK rows whose
	// rollover_index falls in [low, high]. State may have advanced
	// since we published, but key material is what defines a CDS
	// tuple — only the digest matters for comparison.
	// A failure to compare is not a mismatch. The claim stays, so the
	// next trigger can try again: cleared here, it would leave a CDS
	// that may well be ours with nothing left to ever remove it.
	expected, err := expectedCdsTuplesForRange(kdb, zone, low, high)
	if err != nil {
		return fmt.Errorf("re-derive expected CDS for index range [%d,%d]: %w", low, high, err)
	}

	current, err := tdns.CurrentCdsTuples(zd)
	if err != nil {
		return fmt.Errorf("read current CDS: %w", err)
	}

	if !tdns.CdsTupleSetsEqual(expected, current) {
		lgSigner.Info("rollover: CDS no longer matches last push, leaving in place",
			"zone", zone, "expected_count", len(expected), "current_count", len(current))
		return clearPublishedCdsRange(kdb, zone)
	}

	// Equal — we still own this CDS RRset. Unpublish, and give up the
	// claim only once the zone serves no CDS.
	if err := zd.UnpublishCDSAndWait(ctx, kdb); err != nil {
		// Don't clear the range yet — we'll retry on the next trigger.
		return err
	}
	if err := clearPublishedCdsRange(kdb, zone); err != nil {
		return fmt.Errorf("clearPublishedCdsRange: %w", err)
	}
	lgSigner.Info("rollover: CDS cleanup complete", "zone", zone)
	return nil
}

// expectedCdsTuplesForRange recomputes the CDS tuples from the keys of the
// DS target whose rollover_index is within [low, high]. Mirrors
// ComputeTargetCDSSetForZone but filtered by index range and returning
// tuples instead of RRs.
func expectedCdsTuplesForRange(kdb *tdns.KeyDB, zone string, low, high int) (map[tdns.CdsTuple]struct{}, error) {
	if kdb == nil {
		return nil, fmt.Errorf("nil kdb")
	}
	target, err := tdns.LoadDSTarget(kdb, zone)
	if err != nil {
		return nil, err
	}
	idx, err := rolloverKeyIndexes(kdb, zone)
	if err != nil {
		return nil, err
	}
	out := make(map[tdns.CdsTuple]struct{}, len(target.Keys))
	for _, k := range target.Keys {
		i, ok := idx[k.KeyID]
		if !ok || i < low || i > high {
			continue
		}
		rr, err := dns.NewRR(k.KeyRR)
		if err != nil {
			return nil, fmt.Errorf("parse DNSKEY keyid=%d: %w", k.KeyID, err)
		}
		dk, ok := rr.(*dns.DNSKEY)
		if !ok {
			continue
		}
		ds := dk.ToDS(uint8(dns.SHA256))
		if ds == nil {
			continue
		}
		out[tdns.NewCdsTuple(ds.KeyTag, ds.Algorithm, ds.DigestType, ds.Digest)] = struct{}{}
	}
	return out, nil
}

// cleanupCdsAfterHardfail is the Trigger 3 hook for terminal hardfail.
// Today the rollover state machine has no terminal-hardfail state
// (post-overhaul model is indefinite softfail with one probe per
// softfail-delay forever). This function exists so a future
// rollover-state-machine extension that introduces a terminal-hardfail
// transition can call it without re-discovering the cleanup helper.
//
//nolint:unused // wired by the future terminal-hardfail commit.
func cleanupCdsAfterHardfail(ctx context.Context, zd *tdns.ZoneData, kdb *tdns.KeyDB, _ time.Time) {
	tdns.CleanupCdsAfterConfirm(ctx, zd, kdb)
}
