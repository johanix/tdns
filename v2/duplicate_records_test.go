package tdns

import (
	"strings"
	"testing"

	core "github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
)

// Two spellings of one DS digest, which the parser keeps as written.
const (
	dupDigestLower = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
	dupDigestUpper = "ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789"
)

const dupZoneHead = "$ORIGIN dup.test.\n$TTL 300\n@ IN SOA ns. host. 1 3600 600 86400 300\n@ IN NS ns.\n"

func dupZone(t *testing.T, records string) *ZoneData {
	t.Helper()
	zd := &ZoneData{ZoneName: "dup.test.", ZoneStore: MapZone, ZoneType: Primary,
		Logger: discardLogger(), Ready: true, Status: ZoneStatusReady}
	if _, _, err := zd.ReadZoneData(dupZoneHead+records, true); err != nil {
		t.Fatalf("ReadZoneData: %v", err)
	}
	zd.InstallInitialSnapshot()
	t.Cleanup(zd.stopPublisher)
	return zd
}

// held is how many records, and signatures over them, www has of one type.
func held(t *testing.T, zd *ZoneData, rrtype uint16) (records, signatures int) {
	t.Helper()
	od := zd.publishedSnapshot().Data["www.dup.test."]
	if od == nil {
		t.Fatal("no www.dup.test. in the zone")
	}
	if rrtype == dns.TypeNSEC {
		return len(od.NSEC.RRs), len(od.NSEC.RRSIGs)
	}
	rs := od.RRtypes.GetOnlyRRSet(rrtype)
	return len(rs.RRs), len(rs.RRSIGs)
}

// A record given twice is held once, however the copies differ in spelling or
// TTL (RFC 2181 section 5).
func TestZoneLoadHoldsARecordOnce(t *testing.T) {
	const sig = " 20300101000000 20200101000000 1 dup.test. AAAA"
	for name, c := range map[string]struct {
		records           string
		rrtype            uint16
		want, wantSigners int
	}{
		"the same twice":     {"www IN A 192.0.2.1\nwww IN A 192.0.2.1\n", dns.TypeA, 1, 0},
		"owner case":         {"www IN CNAME t.\nWWW IN CNAME t.\n", dns.TypeCNAME, 1, 0},
		"name in the RDATA":  {"www IN MX 10 mail\nwww IN MX 10 MAIL\n", dns.TypeMX, 1, 0},
		"TTL":                {"www 300 IN A 192.0.2.1\nwww 600 IN A 192.0.2.1\n", dns.TypeA, 1, 0},
		"hex case":           {"www IN DS 1 15 2 " + dupDigestLower + "\nwww IN DS 1 15 2 " + dupDigestUpper + "\n", dns.TypeDS, 1, 0},
		"signature":          {"www IN A 192.0.2.1\nwww IN RRSIG A 15 3 300" + sig + "\nWWW IN RRSIG A 15 3 300" + sig + "\n", dns.TypeA, 1, 1},
		"NSEC and signature": {"www IN NSEC dup.test. A\nWWW IN NSEC DUP.test. A\nwww IN RRSIG NSEC 15 3 300" + sig + "\nWWW IN RRSIG NSEC 15 3 300" + sig + "\n", dns.TypeNSEC, 1, 1},
		"two records stay":   {"www IN A 192.0.2.1\nWWW IN A 192.0.2.2\n", dns.TypeA, 2, 0},
	} {
		t.Run(name, func(t *testing.T) {
			records, signatures := held(t, dupZone(t, c.records), c.rrtype)
			if records != c.want || signatures != c.wantSigners {
				t.Errorf("holds %d records and %d signatures, want %d and %d", records, signatures, c.want, c.wantSigners)
			}
		})
	}
}

// The delta between a version loaded from two spellings and one loaded from one
// is empty: there was one record all along.
func TestDeltaAfterDroppingASecondSpelling(t *testing.T) {
	a := dupZone(t, "www IN CNAME t.\nWWW IN CNAME t.\n")
	b := dupZone(t, "www IN CNAME t.\n")
	old := a.publishedSnapshot()
	a.mu.Lock()
	defer a.mu.Unlock()
	a.updateIxfrChainLocked(old, old.Serial+1, b.publishedSnapshot().Data)
	if len(a.IxfrChain) != 1 {
		t.Fatalf("chain of %d links, want 1", len(a.IxfrChain))
	}
	if link := a.IxfrChain[0]; len(link.Removed) != 0 || len(link.Added) != 0 {
		t.Errorf("delta removes %v and adds %v, want nothing", link.Removed, link.Added)
	}
}

// An update adding a record the zone has, with its hex in another case, adds
// nothing.
func TestUpdateAddOfAnotherHexCaseAddsNothing(t *testing.T) {
	zd := dupZone(t, "www IN NS ns.example.\nwww IN DS 1 15 2 "+dupDigestLower+"\n")
	kdb := newTestKeyDB(t)
	registerZones(t, zd) // a publish of a zone that is not live drops its changes
	zd.KeyDB = kdb
	zd.Options = map[ZoneOption]bool{OptAllowUpdates: true, OptAllowApiUpdates: true}
	zd.UpdatePolicy = policyAllowing(dns.TypeDS)
	if _, err := zd.ApplyZoneUpdateToZoneData(UpdateRequest{
		Cmd: "ZONE-UPDATE", ZoneName: zd.ZoneName, PreAuthorized: true,
		Actions: []dns.RR{
			mustRR(t, "www.dup.test. 300 IN DS 1 15 2 "+dupDigestUpper),
			mustRR(t, "www.dup.test. 300 IN DS 2 15 2 "+dupDigestUpper), // new: the add path ran
		},
	}, kdb); err != nil {
		t.Fatalf("ApplyZoneUpdateToZoneData: %v", err)
	}
	if _, err := zd.Publish(); err != nil {
		t.Fatalf("Publish: %v", err)
	}
	if records, _ := held(t, zd, dns.TypeDS); records != 2 {
		t.Errorf("holds %v, want the old record and the new one",
			zd.publishedSnapshot().Data["www.dup.test."].RRtypes.GetOnlyRRSet(dns.TypeDS).RRs)
	}
}

// The same through the calls that hand the zone a whole RRset.
func TestStagedRRsetHoldsARecordOnce(t *testing.T) {
	twice := core.RRset{Name: "www.dup.test.", Class: dns.ClassINET, RRtype: dns.TypeCNAME, RRs: []dns.RR{
		mustRR(t, "www.dup.test. 300 IN CNAME t.dup.test."),
		mustRR(t, "WWW.dup.test. 300 IN CNAME T.dup.test."),
	}}
	for name, stage := range map[string]func(*ZoneData) error{
		"StageRRset": func(zd *ZoneData) error {
			zd.StageRRset("www.dup.test.", twice)
			_, err := zd.Publish()
			return err
		},
		"StageBatch": func(zd *ZoneData) error {
			_, err := zd.StageBatch(func(s Stager) (bool, error) {
				s.SetRRset("www.dup.test.", twice)
				return true, nil
			})
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			zd := dupZone(t, "www IN A 192.0.2.1\n")
			registerZones(t, zd) // a publish of a zone that is not live drops its changes
			if err := stage(zd); err != nil {
				t.Fatal(err)
			}
			if records, _ := held(t, zd, dns.TypeCNAME); records != 1 {
				t.Errorf("holds %d records, want 1", records)
			}
		})
	}
}

// once compares a record only with those whose RDATA folds to the same bytes,
// so the folding must not part two spellings of one record, nor be taken for
// the match itself.
func TestOnceMatchesByRecordNotByFoldedBytes(t *testing.T) {
	for _, tc := range []struct {
		name, first, second string
		want                int
	}{
		{"case of a name in RDATA", "www.dup.test. 300 IN MX 10 mail.dup.test.",
			"WWW.dup.test. 60 IN MX 10 MAIL.dup.test.", 1},
		{"case of a hex digest", "www.dup.test. 300 IN DS 1 13 2 " + dupDigestLower,
			"www.dup.test. 300 IN DS 1 13 2 " + dupDigestUpper, 1},
		{"case of a text", `www.dup.test. 300 IN TXT "a"`, `www.dup.test. 300 IN TXT "A"`, 2},
	} {
		got := once([]dns.RR{mustRR(t, tc.first), mustRR(t, tc.second)})
		if len(got) != tc.want || got[0].String() != mustRR(t, tc.first).String() {
			t.Errorf("%s: got %v, want %d records, the first copy first", tc.name, got, tc.want)
		}
	}
}

// The copy kept is the first one, with its spelling and its TTL.
func TestZoneLoadKeepsTheFirstCopy(t *testing.T) {
	const sig = " 20300101000000 20200101000000 1 dup.test. AAAA"
	for name, c := range map[string]struct {
		records string
		rrtype  uint16
		owner   string
		ttl     uint32
		rdata   string
	}{
		"TTL":               {"www 300 IN A 192.0.2.1\nwww 600 IN A 192.0.2.1\n", dns.TypeA, "www.dup.test.", 300, "192.0.2.1"},
		"owner case":        {"WWW IN CNAME t.\nwww IN CNAME t.\n", dns.TypeCNAME, "WWW.dup.test.", 300, "t."},
		"name in the RDATA": {"www IN MX 10 MAIL\nwww IN MX 10 mail\n", dns.TypeMX, "www.dup.test.", 300, "10 MAIL.dup.test."},
		"signature":         {"www IN A 192.0.2.1\nWWW 600 IN RRSIG A 15 3 300" + sig + "\nwww IN RRSIG A 15 3 300" + sig + "\n", dns.TypeRRSIG, "WWW.dup.test.", 600, ""},
		"NSEC":              {"WWW 600 IN NSEC dup.test. A\nwww IN NSEC DUP.test. A\n", dns.TypeNSEC, "WWW.dup.test.", 600, "dup.test. A"},
	} {
		t.Run(name, func(t *testing.T) {
			od := dupZone(t, c.records).publishedSnapshot().Data["www.dup.test."]
			var rrs []dns.RR
			switch c.rrtype {
			case dns.TypeRRSIG:
				rrs = od.RRtypes.GetOnlyRRSet(dns.TypeA).RRSIGs
			case dns.TypeNSEC:
				rrs = od.NSEC.RRs
			default:
				rrs = od.RRtypes.GetOnlyRRSet(c.rrtype).RRs
			}
			if len(rrs) != 1 {
				t.Fatalf("holds %d, want 1", len(rrs))
			}
			h := rrs[0].Header()
			if h.Name != c.owner || h.Ttl != c.ttl {
				t.Errorf("kept %s with TTL %d, want %s with TTL %d", h.Name, h.Ttl, c.owner, c.ttl)
			}
			if rdata := strings.TrimPrefix(rrs[0].String(), h.String()); c.rdata != "" && rdata != c.rdata {
				t.Errorf("kept %q, want %q", rdata, c.rdata)
			}
		})
	}
}
