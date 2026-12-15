package keylifecycle

import (
	"context"
	"testing"
	"time"

	tdns "github.com/johanix/tdns/v2"
	"github.com/miekg/dns"
)

// TestRolloverCleanupKeepsItsClaimWhenItCannotCompare: failing to compare is not
// a mismatch. Clearing the claim then would leave a CDS that may be the
// rollover's with nothing to ever remove it; kept, the next trigger retries.
func TestRolloverCleanupKeepsItsClaimWhenItCannotCompare(t *testing.T) {
	r := newDSEngineRig(t, 0, false)
	stageCDS(t, r.zd, cdsFor("example.", pubA))
	// A key in the claimed range, with its DS at the parent, whose stored
	// DNSKEY cannot be parsed. Raw: the one insert would not take the row
	// either way, and the point is the row's shape, not the writer.
	if _, err := r.kdb.DB.Exec(`INSERT INTO DnssecKeyStore (zonename, state, keyid, flags, algorithm, creator, privatekey, keyrr, pub, sign, ds)
		VALUES ('example.', ?, 4711, 257, ?, 'test', '', 'not a DNSKEY', 1, 1, 1)`, tdns.DnskeyStateActive, dns.ED25519); err != nil {
		t.Fatalf("seed unparseable key: %v", err)
	}
	if _, err := r.kdb.DB.Exec(`INSERT INTO RolloverKeyState (zone, keyid, rollover_index, rollover_method, rollover_state_at)
		VALUES ('example.', 4711, 0, 'multi-ds', ?)`, time.Now().UTC().Format(time.RFC3339)); err != nil {
		t.Fatalf("seed RolloverKeyState: %v", err)
	}
	if err := setPublishedCdsRange(r.kdb, "example.", 0, 0); err != nil {
		t.Fatalf("setPublishedCdsRange: %v", err)
	}

	tdns.CleanupCdsAfterConfirm(context.Background(), r.zd, r.kdb)

	row, err := LoadRolloverZoneRow(r.kdb, "example.")
	if err != nil || row == nil {
		t.Fatalf("LoadRolloverZoneRow: row=%v err=%v", row, err)
	}
	if !row.LastPublishedCdsIndexLow.Valid || !row.LastPublishedCdsIndexHigh.Valid {
		t.Error("the claim was cleared although the cleanup could not compare; nothing can remove the CDS now")
	}
	if got := servedCDS(t, r.zd); len(got) != 1 {
		t.Errorf("served CDS keyids %v; a cleanup that could not compare must not withdraw it", tdns.TupleKeyids(got))
	}
}

// TestRolloverCleanupWithdrawsItsCDSAndClearsTheClaim: a CDS published under
// the rollover's claim (by the rollover, or by delegation sync on its behalf)
// is the rollover's to take down. Its cleanup withdraws the CDS and the
// CDNSKEY with it, and clears the claim.
func TestRolloverCleanupWithdrawsItsCDSAndClearsTheClaim(t *testing.T) {
	ctx := context.Background()
	r := newDSEngineRig(t, 0, false)
	r.zd.DnssecPolicy = &tdns.DnssecPolicy{Rollover: tdns.RolloverPolicy{Method: tdns.RolloverMethodMultiDS}}
	seedKeyWithIndex(t, r.kdb, "example.", tdns.DnskeyStateActive, pubA, 3)
	seedKeyWithIndex(t, r.kdb, "example.", tdns.DnskeyStateCreated, pubB, 4)
	if err := r.zd.PublishCDSAndWait(ctx, r.kdb, cdsFor("example.", pubA, pubB)); err != nil {
		t.Fatalf("PublishCDSAndWait: %v", err)
	}
	if err := setPublishedCdsRange(r.kdb, "example.", 3, 4); err != nil {
		t.Fatalf("setPublishedCdsRange: %v", err)
	}
	if len(servedCdnskey(t, r.zd)) != 2 {
		t.Fatalf("the CDNSKEY was not published with the CDS: %v", servedCdnskey(t, r.zd))
	}

	tdns.CleanupCdsAfterConfirm(ctx, r.zd, r.kdb)

	if got := servedCDS(t, r.zd); len(got) != 0 {
		t.Errorf("the rollover's cleanup left the CDS in place (keyids %v)", tdns.TupleKeyids(got))
	}
	if got := servedCdnskey(t, r.zd); len(got) != 0 {
		t.Errorf("the rollover's cleanup left the CDNSKEY in place: %v", got)
	}
	row, err := LoadRolloverZoneRow(r.kdb, "example.")
	if err != nil || row == nil {
		t.Fatalf("LoadRolloverZoneRow: row=%v err=%v", row, err)
	}
	if row.LastPublishedCdsIndexLow.Valid || row.LastPublishedCdsIndexHigh.Valid {
		t.Errorf("the claim was not cleared after the CDS was withdrawn")
	}
}

// servedCdnskey is the CDNSKEY RRset the zone serves at its apex.
func servedCdnskey(t *testing.T, zd *tdns.ZoneData) []dns.RR {
	t.Helper()
	apex, err := zd.GetOwner(zd.ZoneName)
	if err != nil {
		t.Fatalf("read the served CDNSKEY: %v", err)
	}
	if apex == nil || apex.RRtypes == nil {
		return nil
	}
	return apex.RRtypes.GetOnlyRRSet(dns.TypeCDNSKEY).RRs
}
