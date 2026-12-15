package tdns

import (
	"fmt"
	"strings"
	"testing"

	"github.com/miekg/dns"
)

const sizeApex = "size.test. 300 IN SOA ns.size.test. host.size.test. 1 3600 600 86400 300\n" +
	"size.test. 300 IN NS ns.size.test.\nns.size.test. 300 IN A 192.0.2.53\n"

// bigTXT is n records of a little over 200 bytes each at big.size.test.
func bigTXT(n int) []string {
	lines := make([]string, n)
	for i := range lines {
		lines[i] = fmt.Sprintf("big.size.test. 300 IN TXT \"%0200d\"", i)
	}
	return lines
}

// fitting is how many of them make the largest RRset that still fits.
func fitting(t *testing.T) int {
	return maxRRsetSize / dns.Len(mustRR(t, bigTXT(1)[0]))
}

func sizeZone(zonetype ZoneType, text string) (*ZoneData, error) {
	zd := &ZoneData{ZoneName: "size.test.", ZoneStore: MapZone, ZoneType: zonetype,
		Logger: discardLogger(), Ready: true, Status: ZoneStatusReady}
	_, _, err := zd.ReadZoneData(text, true)
	return zd, err
}

func TestZoneLoadRefusesAnRRsetTooLargeToServe(t *testing.T) {
	n := fitting(t)
	fits := sizeApex + strings.Join(bigTXT(n), "\n") + "\n"
	over := sizeApex + strings.Join(bigTXT(n+1), "\n") + "\n"

	if _, err := sizeZone(Primary, fits); err != nil {
		t.Errorf("%d records, which fit: %v", n, err)
	}
	if _, err := sizeZone(Primary, over); err == nil || !strings.Contains(err.Error(), "big.size.test. TXT") {
		t.Errorf("%d records: err = %v, want a refusal naming the RRset", n+1, err)
	}
	// A secondary serves what its primary sent.
	if _, err := sizeZone(Secondary, over); err != nil {
		t.Errorf("a secondary refused its primary's zone: %v", err)
	}
	// In a signed zone the signatures take room too, also for a set the file
	// does not sign: what the apex SOA carries is counted.
	sig := "size.test. 300 IN RRSIG SOA 13 2 300 20270101000000 20261201000000 12345 size.test. " +
		strings.Repeat("AAAA", 500) + "\n"
	if _, err := sizeZone(Primary, fits+sig); err == nil || !strings.Contains(err.Error(), "big.size.test. TXT") {
		t.Errorf("a set that leaves no room for the zone's signatures was accepted")
	}
}

// The NSEC set is held apart from an owner's other sets, and is measured too.
func TestZoneLoadRefusesAnNSECSetTooLargeToServe(t *testing.T) {
	var zone strings.Builder
	zone.WriteString(sizeApex)
	for i := range 800 {
		fmt.Fprintf(&zone, "big.size.test. 300 IN NSEC n%03d.%s.size.test. A\n", i, strings.Repeat("a", 60))
	}
	if _, err := sizeZone(Primary, zone.String()); err == nil || !strings.Contains(err.Error(), "big.size.test. NSEC") {
		t.Errorf("err = %v, want a refusal naming the NSEC set", err)
	}
}

// updatableZone holds n of the TXT records, published.
func updatableZone(t *testing.T, n int) (*ZoneData, *KeyDB) {
	t.Helper()
	zd, err := sizeZone(Primary, sizeApex+strings.Join(bigTXT(n), "\n")+"\n")
	if err != nil {
		t.Fatal(err)
	}
	zd.InstallInitialSnapshot()
	t.Cleanup(zd.stopPublisher)
	kdb := newTestKeyDB(t)
	registerZones(t, zd) // a publish of a zone that is not live drops its changes
	zd.KeyDB = kdb
	zd.Options = map[ZoneOption]bool{OptAllowUpdates: true, OptAllowApiUpdates: true}
	zd.UpdatePolicy = policyAllowing(dns.TypeTXT)
	zd.UpdatePolicy.Child = UpdatePolicyDetail{Type: "selfsub", RRtypes: map[uint16]bool{dns.TypeNS: true}, TTL: 300}
	return zd, kdb
}

func TestUpdateRefusedThatWouldGrowAnRRsetPastServing(t *testing.T) {
	n := fitting(t)
	more := bigTXT(n + 1)[n]
	apply := func(zd *ZoneData, kdb *KeyDB, replay bool, actions ...dns.RR) error {
		_, err := zd.ApplyZoneUpdateToZoneData(UpdateRequest{Cmd: "ZONE-UPDATE", ZoneName: zd.ZoneName,
			PreAuthorized: true, Replay: replay, Actions: actions}, kdb)
		if _, perr := zd.Publish(); perr != nil {
			t.Fatalf("Publish: %v", perr)
		}
		return err
	}
	held := func(zd *ZoneData, name string, rrtype uint16) int {
		od := getOwnerFrom(zd.publishedSnapshot(), name)
		if od == nil {
			return 0
		}
		return len(od.RRtypes.GetOnlyRRSet(rrtype).RRs)
	}

	t.Run("refused whole", func(t *testing.T) {
		zd, kdb := updatableZone(t, n)
		other := mustRR(t, `other.size.test. 300 IN TXT "x"`)
		err := apply(zd, kdb, false, other, mustRR(t, more))
		if err == nil || !strings.Contains(err.Error(), "big.size.test. TXT") {
			t.Fatalf("err = %v, want a refusal naming the RRset", err)
		}
		if got := held(zd, "big.size.test.", dns.TypeTXT); got != n {
			t.Errorf("holds %d records, want %d", got, n)
		}
		if held(zd, "other.size.test.", dns.TypeTXT) != 0 {
			t.Errorf("another action of the refused update was applied")
		}
		if zd.workingSet != nil {
			t.Errorf("the refused update left a working set")
		}
	})
	t.Run("a record it already holds", func(t *testing.T) {
		zd, kdb := updatableZone(t, n)
		if err := apply(zd, kdb, false, mustRR(t, bigTXT(1)[0])); err != nil {
			t.Errorf("adding a record again: %v", err)
		}
	})
	t.Run("replacing within the limit", func(t *testing.T) {
		zd, kdb := updatableZone(t, n)
		gone := mustRR(t, bigTXT(1)[0])
		gone.Header().Class = dns.ClassNONE
		if err := apply(zd, kdb, false, gone, mustRR(t, more)); err != nil {
			t.Errorf("one record out and one in: %v", err)
		}
	})
	t.Run("a replayed change", func(t *testing.T) {
		zd, kdb := updatableZone(t, n)
		if err := apply(zd, kdb, true, mustRR(t, more)); err != nil {
			t.Errorf("replay: %v", err)
		}
		if got := held(zd, "big.size.test.", dns.TypeTXT); got != n+1 {
			t.Errorf("holds %d records, want %d", got, n+1)
		}
		// Taking records out of a set that is too large is how it is repaired.
		gone := mustRR(t, bigTXT(1)[0])
		gone.Header().Class = dns.ClassNONE
		if err := apply(zd, kdb, false, gone); err != nil {
			t.Errorf("removing from an oversize set: %v", err)
		}
	})
	t.Run("a child update", func(t *testing.T) {
		zd, kdb := updatableZone(t, 1)
		update := func(actions ...dns.RR) error {
			_, err := zd.ApplyChildUpdateToZoneData(UpdateRequest{Cmd: "CHILD-UPDATE",
				ZoneName: zd.ZoneName, Actions: actions}, kdb)
			return err
		}
		have := mustRR(t, "child.size.test. 300 IN NS ns.example.")
		if err := update(dns.Copy(have)); err != nil {
			t.Fatal(err)
		}
		if _, perr := zd.Publish(); perr != nil {
			t.Fatalf("Publish: %v", perr)
		}
		// Its delete is looked up before the size is checked.
		gone := dns.Copy(have)
		gone.Header().Class, gone.Header().Ttl = dns.ClassNONE, 0
		actions := []dns.RR{gone}
		size := 0
		for i := 0; size <= maxRRsetSize; i++ {
			rr := mustRR(t, fmt.Sprintf("child.size.test. 300 IN NS ns%05d.%s.example.", i, strings.Repeat("a", 60)))
			actions, size = append(actions, rr), size+dns.Len(rr)
		}
		if err := update(actions...); err == nil || !strings.Contains(err.Error(), "child.size.test. NS") {
			t.Fatalf("err = %v, want a refusal naming the RRset", err)
		}
		if zd.workingSet != nil {
			t.Errorf("the refused child update left a working set")
		}
		if _, perr := zd.Publish(); perr != nil {
			t.Fatalf("Publish: %v", perr)
		}
		if held(zd, "child.size.test.", dns.TypeNS) != 1 {
			t.Errorf("part of the refused child update was applied")
		}
	})
}

// In a zone signed here the signatures' room is kept too.
func TestUpdateCountsTheSignaturesOfASignedZone(t *testing.T) {
	zd, kdb := signedTestZone(t, "size.test.", sizeApex, false)
	zd.Options[OptAllowUpdates] = true
	zd.UpdatePolicy = policyAllowing(dns.TypeTXT)
	update := func(actions ...dns.RR) error {
		_, err := zd.ApplyZoneUpdateToZoneData(UpdateRequest{Cmd: "ZONE-UPDATE", ZoneName: zd.ZoneName,
			PreAuthorized: true, Actions: actions}, kdb)
		if _, perr := zd.Publish(); perr != nil {
			t.Fatalf("Publish: %v", perr)
		}
		return err
	}
	// An ordinary update first, so the apex is as an update leaves it.
	if err := update(mustRR(t, `www.size.test. 300 IN TXT "x"`)); err != nil {
		t.Fatal(err)
	}
	sigs := recordsSize(getOwnerFrom(zd.publishedSnapshot(), "size.test.").RRtypes.GetOnlyRRSet(dns.TypeSOA).RRSIGs)
	if sigs == 0 {
		t.Fatal("no signatures on the apex SOA")
	}

	// Records that fit on their own by half of what the signatures take.
	target := maxRRsetSize - sigs/2
	var actions []dns.RR
	size := 0
	for _, line := range bigTXT(fitting(t) - 2) {
		rr := mustRR(t, line)
		actions, size = append(actions, rr), size+dns.Len(rr)
	}
	empty := dns.Len(mustRR(t, `big.size.test. 300 IN TXT "" "" ""`))
	k := target - size - empty
	last := mustRR(t, fmt.Sprintf("big.size.test. 300 IN TXT %q %q %q",
		strings.Repeat("x", k/3), strings.Repeat("y", k/3), strings.Repeat("z", k-2*(k/3))))
	actions, size = append(actions, last), size+dns.Len(last)
	if size != target {
		t.Fatalf("made %d bytes of records, want %d", size, target)
	}
	if err := update(actions...); err == nil || !strings.Contains(err.Error(), "big.size.test. TXT") {
		t.Errorf("err = %v, want a refusal: %d bytes of records and %d of signatures", err, size, sigs)
	}
}

// dns.Len counts an escaped byte of text data as it is written, so such a
// record can look four times its size. It loads, and an update may add it.
func TestAnRRsetThatOnlyLooksTooLargeIsAccepted(t *testing.T) {
	record := "big.size.test. 300 IN TXT" + strings.Repeat(` "`+strings.Repeat(`\000`, 250)+`"`, 64)
	if got := dns.Len(mustRR(t, record)); got < safeMessageSize {
		t.Fatalf("dns.Len no longer overestimates the record (%d), so this tests nothing", got)
	}
	if _, err := sizeZone(Primary, sizeApex+record+"\n"); err != nil {
		t.Errorf("load: %v", err)
	}
	zd, kdb := updatableZone(t, 0)
	if _, err := zd.ApplyZoneUpdateToZoneData(UpdateRequest{Cmd: "ZONE-UPDATE", ZoneName: zd.ZoneName,
		PreAuthorized: true, Actions: []dns.RR{mustRR(t, record)}}, kdb); err != nil {
		t.Errorf("update: %v", err)
	}
}

// longNS is n NS records of about 200 bytes each at the apex.
func longNS(n int) []string {
	label := strings.Repeat("n", 60)
	lines := make([]string, n)
	for i := range lines {
		lines[i] = fmt.Sprintf("size.test. 300 IN NS ns%05d.%s.%s.%s.size.test.", i, label, label, label)
	}
	return lines
}

// Delete-everything at the apex keeps the NS set, so what an update then adds
// to it is added to what is there.
func TestUpdateCountsTheApexSetsADeleteLeaves(t *testing.T) {
	n := maxRRsetSize / dns.Len(mustRR(t, longNS(1)[0]))
	// The zone's own NS record is among them, and is small.
	zd, err := sizeZone(Primary, sizeApex+strings.Join(longNS(n), "\n")+"\n")
	if err != nil {
		t.Fatal(err)
	}
	zd.InstallInitialSnapshot()
	t.Cleanup(zd.stopPublisher)
	kdb := newTestKeyDB(t)
	registerZones(t, zd)
	zd.KeyDB = kdb
	zd.Options = map[ZoneOption]bool{OptAllowUpdates: true}
	zd.UpdatePolicy = policyAllowing(dns.TypeNS)

	all := mustRR(t, `size.test. 300 IN TXT "x"`)
	all.Header().Class, all.Header().Rrtype = dns.ClassANY, dns.TypeANY
	wipe := &dns.ANY{Hdr: *all.Header()}
	set := &dns.ANY{Hdr: dns.RR_Header{Name: "size.test.", Rrtype: dns.TypeNS, Class: dns.ClassANY}}
	more := longNS(n + 2)[n:]
	for _, actions := range [][]dns.RR{
		{wipe, mustRR(t, more[0]), mustRR(t, more[1])},
		// A lone delete of the apex NS is not applied either.
		{mustRR(t, more[0]), mustRR(t, more[1]), set},
	} {
		_, err := zd.ApplyZoneUpdateToZoneData(UpdateRequest{Cmd: "ZONE-UPDATE", ZoneName: zd.ZoneName,
			PreAuthorized: true, Actions: actions}, kdb)
		if err == nil || !strings.Contains(err.Error(), "size.test. NS") {
			t.Errorf("%d actions: err = %v, want a refusal of the apex NS set", len(actions), err)
		}
	}
}

// A DNSKEY RRset is accepted whatever its size.
func TestDNSKEYRRsetIsNotSizeChecked(t *testing.T) {
	key := func(i int) string {
		return fmt.Sprintf("size.test. 300 IN DNSKEY 256 3 8 %04d%s", 1000+i, strings.Repeat("ABCD", 333))
	}
	var lines []string
	for i := range 70 {
		lines = append(lines, key(i))
	}
	if total := recordsSize([]dns.RR{mustRR(t, key(0))}) * len(lines); total <= maxRRsetSize {
		t.Fatalf("the set is %d bytes, so this tests nothing", total)
	}
	zd, err := sizeZone(Primary, sizeApex+strings.Join(lines, "\n")+"\n")
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	zd.InstallInitialSnapshot()
	t.Cleanup(zd.stopPublisher)
	kdb := newTestKeyDB(t)
	registerZones(t, zd)
	zd.KeyDB = kdb
	zd.Options = map[ZoneOption]bool{OptAllowUpdates: true}
	zd.UpdatePolicy = policyAllowing(dns.TypeDNSKEY)
	if _, err := zd.ApplyZoneUpdateToZoneData(UpdateRequest{Cmd: "ZONE-UPDATE", ZoneName: zd.ZoneName,
		PreAuthorized: true, Actions: []dns.RR{mustRR(t, key(70))}}, kdb); err != nil {
		t.Errorf("update: %v", err)
	}
}

// The signatures of a set carry its owner's name, so a set under a long name
// has less room than the apex SOA's signatures alone suggest.
func TestSignatureRoomCountsTheOwnerName(t *testing.T) {
	label := strings.Repeat("a", 63)
	owner := label + "." + label + "." + label + ".size.test."
	sig := "size.test. 300 IN RRSIG SOA 13 2 300 20270101000000 20261201000000 12345 size.test. " +
		strings.Repeat("AAAA", 500)
	// Records that leave the apex SOA's signature room, but not the room of
	// that signature under the long name.
	target := maxRRsetSize - dns.Len(mustRR(t, sig)) - 90
	record := func(data ...string) string {
		return owner + ` 300 IN TXT "` + strings.Join(data, `" "`) + `"`
	}
	text := sizeApex
	size := 0
	for i := 0; ; i++ {
		line := record(fmt.Sprintf("%0200d", i))
		n := dns.Len(mustRR(t, line))
		if size+2*n > target {
			break
		}
		text, size = text+line+"\n", size+n
	}
	k := target - size - dns.Len(mustRR(t, record("", "", "", "")))
	last := record(strings.Repeat("w", k/4), strings.Repeat("x", k/4), strings.Repeat("y", k/4), strings.Repeat("z", k-3*(k/4)))
	text, size = text+last+"\n", size+dns.Len(mustRR(t, last))
	if size != target {
		t.Fatalf("made %d bytes of records, want %d", size, target)
	}
	if _, err := sizeZone(Primary, text); err != nil {
		t.Errorf("unsigned: %v", err)
	}
	if _, err := sizeZone(Primary, text+sig+"\n"); err == nil || !strings.Contains(err.Error(), owner+" TXT") {
		t.Errorf("signed: err = %v, want a refusal", err)
	}
}

// The apex may be written with escapes where an owner under it is not: the room
// goes by what the names take on the wire.
func TestSignatureRoomGoesByWireLength(t *testing.T) {
	sig := mustRR(t, "size.test. 300 IN RRSIG SOA 13 2 300 20270101000000 20261201000000 12345 size.test. AAAA")
	room := signatureRoom([]dns.RR{sig}, `s\105ze.test.`)
	if got, want := room("big.size.test."), dns.Len(sig)+4; got != want {
		t.Errorf("room = %d, want %d: the signature and the label big", got, want)
	}
	if got := nameLen(`a\.b.size.test.`); got != 15 {
		t.Errorf("nameLen of a name with an escaped dot = %d, want 15", got)
	}
}

// A set admitted by a load or an update fits a transfer whatever the zone and
// the key are called.
func TestAdmittedRRsetFitsAnyTransfer(t *testing.T) {
	label := strings.Repeat("a", 63) + "."
	longest := label + label + label + strings.Repeat("a", 61) + "."
	if got := nameLen(longest); got != 255 {
		t.Fatalf("the name takes %d bytes, want the longest there is", got)
	}
	r := new(dns.Msg)
	r.SetAxfr(longest)
	r.Extra = []dns.RR{&dns.TSIG{Hdr: dns.RR_Header{Name: longest, Rrtype: dns.TypeTSIG, Class: dns.ClassANY},
		Algorithm: dns.HmacSHA512, MACSize: 64, MAC: strings.Repeat("ab", 64)}}
	if room := dns.MaxMsgSize - dnsHeaderSize - messageOverhead(r); maxRRsetSize > room {
		t.Errorf("a set of %d bytes is admitted, and a message has room for %d", maxRRsetSize, room)
	}
}
