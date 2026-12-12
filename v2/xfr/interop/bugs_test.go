package interop

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/johanix/tdns/v2/xfr"
	"github.com/miekg/dns"
)

// The tests in this file fail on library bugs; see README.md.

// The same record given twice to Publish in two spellings is one record to DNS.
// When the next version has it once, the IXFR delta deletes the other spelling
// and adds nothing, and the secondary drops the record the primary still has.
//
// The history-off case is the control: the same publishes by full transfer.
func TestDuplicateSpellingLostByIXFR(t *testing.T) {
	requireRig(t)
	const zone = "dup.test."
	once := []string{
		"listed." + zone + " 300 IN CNAME .",
		"mxed." + zone + " 300 IN MX 10 mail." + zone,
	}
	twice := with(once,
		"LISTED."+zone+" 300 IN CNAME .",        // owner in another case
		"mxed."+zone+" 300 IN MX 10 Mail."+zone, // RDATA name in another case
	)
	for _, c := range []struct {
		name   string
		budget int
		kind   string
	}{{"history off", -1, "full"}, {"with IXFR", 0, "delta"}} {
		t.Run(c.name, func(t *testing.T) {
			r := newPair(t, zone, "", func(z *xfr.ZoneConfig) { z.IxfrChainMaxBytes = c.budget })
			serial := r.publish(with(baseZone(zone), twice...))
			r.start()
			r.converged(serial, with(baseZone(zone), twice...))

			mark := r.p.rec.mark()
			serial = r.publish(with(baseZone(zone), once...))
			// What the primary now serves does hold both records.
			snap := r.zone.Snapshot()
			for name, rrtype := range map[string]uint16{"listed." + zone: dns.TypeCNAME, "mxed." + zone: dns.TypeMX} {
				od := snap.Owner(name)
				if od == nil || len(od.RRtypes.GetOnlyRRSet(rrtype).RRs) != 1 {
					t.Errorf("the primary does not hold one %s at %s", dns.TypeToString[rrtype], name)
				}
			}
			r.converged(serial, with(baseZone(zone), once...))
			sent(t, r.p, mark, c.kind, r.secondaries()...)
		})
	}
}

// An RRset of 64 to 65 KB can be served in one TCP response and may be spread
// over several messages of a transfer. Publish accepts it; the transfer out
// gives up on it, and no secondary ever gets the zone.
func TestRRsetPast64000Bytes(t *testing.T) {
	requireRig(t)
	const under, over = "under.test.", "over.test."
	rrset := func(zone string, n int) []string {
		var out []string
		for i := range n {
			chunk := `"` + fmt.Sprintf("%03d", i) + strings.Repeat("x", 242) + `"`
			out = append(out, fmt.Sprintf("big.%s 300 IN TXT %s %s %s %s", zone, chunk, chunk, chunk, chunk))
		}
		return out
	}
	key := newKey("rig-key.", "hmac-sha256")
	p := newPrimary(t, "", "bind", "nsd")
	p.setKey(key)
	bind := newBIND(t, "bind", p.secZone("bind", under, key), p.secZone("bind", over, key))
	nsd := newNSD(t, "nsd", p.secZone("nsd", under, key), p.secZone("nsd", over, key))
	content := map[string][]string{
		under: with(baseZone(under), rrset(under, 60)...), // 60 KB: the control
		over:  with(baseZone(over), rrset(over, 64)...),   // 65 KB
	}
	serial := map[string]uint32{}
	for name, lines := range content {
		z := p.addZone(xfr.ZoneConfig{Name: name, Downstreams: downstreams(key)})
		serial[name] = publish(t, z, records(t, name, lines))
		size := 0
		for _, rr := range records(t, name, lines) {
			if rr.Header().Rrtype == dns.TypeTXT {
				size += dns.Len(rr)
			}
		}
		t.Logf("%s: the TXT RRset is %d bytes", name, size)
	}
	bind.start()
	nsd.start()
	for _, s := range []*secondary{bind, nsd} {
		mustServe(t, s, under, serial[under], records(t, under, content[under]))
		if _, ok := waitSerial(t, s, over, serial[over], 10*time.Second); ok {
			sameContent(t, s.Label, s.addr(), over, serial[over], records(t, over, content[over]))
		}
	}
	for _, line := range firstLines(grepString(libLog.String(), `oversize`), 2) {
		t.Logf("library log: %s", line)
	}
}

// Two NOTIFY targets on one address with different keys: the second is signed
// with the first one's key, because Zone.NotifyKeyFor matches on the address
// and ignores the port.
func TestNotifyKeyOfTwoTargetsOnOneAddress(t *testing.T) {
	requireRig(t)
	const zone = "twokeys.test."
	bindKey, nsdKey := newKey("bind-key.", "hmac-sha256"), newKey("nsd-key.", "hmac-sha256")
	p := newPrimary(t, "", "bind", "nsd")
	p.setKey(bindKey)
	p.setKey(nsdKey)
	bind := newBIND(t, "bind", p.secZone("bind", zone, bindKey))
	nsd := newNSD(t, "nsd", p.secZone("nsd", zone, nsdKey))
	z := p.addZone(xfr.ZoneConfig{
		Name:        zone,
		Notify:      append(notifyList(bindKey, bind), notifyList(nsdKey, nsd)...),
		Downstreams: downstreams(bindKey, nsdKey),
	})
	lines := baseZone(zone)
	serial := publish(t, z, records(t, zone, lines))
	bind.start()
	nsd.start()
	for _, s := range []*secondary{bind, nsd} {
		mustServe(t, s, zone, serial, records(t, zone, lines))
	}
	lines = with(lines, "v2.twokeys.test. 300 IN A 192.0.2.2")
	serial = publish(t, z, records(t, zone, lines))
	for _, s := range []*secondary{bind, nsd} {
		if _, ok := waitSerial(t, s, zone, serial, 10*time.Second); ok {
			sameContent(t, s.Label, s.addr(), zone, serial, records(t, zone, lines))
		}
	}
	for _, st := range z.NotifyStatus() {
		t.Logf("NOTIFY to %s: %s %s", st.Target, st.State, st.LastError)
	}
	for _, line := range firstLines(nsd.grep(0, `bad tsig|tsig error`), 2) {
		t.Logf("nsd log: %s", line)
	}
}
