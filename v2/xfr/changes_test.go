package xfr_test

import (
	"fmt"
	"io"
	"log"
	"slices"
	"strings"
	"testing"

	"github.com/johanix/tdns/v2/xfr"
	"github.com/miekg/dns"
)

const deltaSOA = "example. 3600 IN SOA ns.example. host.example. 1 3600 600 86400 300"

// deltaBase is the zone the PublishDelta tests change, without its SOA.
var deltaBase = []string{
	"example. 3600 IN NS ns.example.",
	"ns.example. 3600 IN A 192.0.2.1",
	"a.example. 60 IN A 192.0.2.10",
	"a.example. 60 IN A 192.0.2.11",
	"a.example. 60 IN TXT \"a\"",
	"c.example. 60 IN CNAME a.example.",
	"below.a.example. 60 IN A 192.0.2.12",
}

// published is a primary holding deltaBase at serial 1.
func published(t *testing.T, conf xfr.ZoneConfig, cfg xfr.ServerConfig) *xfr.Served {
	t.Helper()
	cfg.Logger = log.New(io.Discard, "", 0)
	conf.Name = zone
	z, err := xfr.NewServer(cfg).AddZone(conf)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := z.Publish(rrs(t, append([]string{deltaSOA}, deltaBase...)...)); err != nil {
		t.Fatal(err)
	}
	return z
}

var mayTransfer = []xfr.AclEntry{{Prefix: "127.0.0.1/32", Key: xfr.NOKEY}}

// contents is every record of snap but the SOA, as sorted text.
func contents(snap *xfr.Snapshot) []string {
	var out []string
	for _, od := range snap.Data {
		for _, t := range od.RRtypes.Keys() {
			if t == dns.TypeSOA {
				continue
			}
			for _, rr := range od.RRtypes.GetOnlyRRSet(t).RRs {
				out = append(out, rr.String())
			}
		}
	}
	slices.Sort(out)
	return out
}

// changed is deltaBase without the lines in gone and with those in new.
func changed(t *testing.T, gone, new []string) []string {
	t.Helper()
	var out []string
	for _, rr := range rrs(t, deltaBase...) {
		out = append(out, rr.String())
	}
	for _, rr := range rrs(t, gone...) {
		i := slices.Index(out, rr.String())
		if i < 0 {
			t.Fatalf("%s is not in the base zone", rr)
		}
		out = slices.Delete(out, i, i+1)
	}
	for _, rr := range rrs(t, new...) {
		out = append(out, rr.String())
	}
	slices.Sort(out)
	return out
}

func rr(t *testing.T, text string) dns.RR {
	t.Helper()
	return rrs(t, text)[0]
}

func TestPublishDelta(t *testing.T) {
	for _, c := range []struct {
		name      string
		changes   func(c *xfr.Changes)
		gone, new []string
	}{
		{
			name:    "add a name",
			changes: func(c *xfr.Changes) { c.AddRR(rr(t, "b.example. 60 IN A 192.0.2.20")) },
			new:     []string{"b.example. 60 IN A 192.0.2.20"},
		},
		{
			name:    "an added record gives its RRset its TTL",
			changes: func(c *xfr.Changes) { c.AddRR(rr(t, "a.example. 120 IN A 192.0.2.13")) },
			gone:    []string{"a.example. 60 IN A 192.0.2.10", "a.example. 60 IN A 192.0.2.11"},
			new: []string{"a.example. 120 IN A 192.0.2.10", "a.example. 120 IN A 192.0.2.11",
				"a.example. 120 IN A 192.0.2.13"},
		},
		{
			name:    "adding a record that is there with another TTL changes the TTL",
			changes: func(c *xfr.Changes) { c.AddRR(rr(t, "a.example. 30 IN A 192.0.2.10")) },
			gone:    []string{"a.example. 60 IN A 192.0.2.10", "a.example. 60 IN A 192.0.2.11"},
			new:     []string{"a.example. 30 IN A 192.0.2.10", "a.example. 30 IN A 192.0.2.11"},
		},
		{
			name:    "adding a record that is there",
			changes: func(c *xfr.Changes) { c.AddRR(rr(t, "A.example. 60 IN A 192.0.2.10")) },
		},
		{
			name:    "a CNAME replaces the CNAME",
			changes: func(c *xfr.Changes) { c.AddRR(rr(t, "c.example. 60 IN CNAME ns.example.")) },
			gone:    []string{"c.example. 60 IN CNAME a.example."},
			new:     []string{"c.example. 60 IN CNAME ns.example."},
		},
		{
			name:    "delete a record, whatever its TTL and the case of its name",
			changes: func(c *xfr.Changes) { c.DeleteRR(rr(t, "A.Example. 0 IN A 192.0.2.10")) },
			gone:    []string{"a.example. 60 IN A 192.0.2.10"},
		},
		{
			name:    "delete the last record of a name",
			changes: func(c *xfr.Changes) { c.DeleteRR(rr(t, "below.a.example. 60 IN A 192.0.2.12")) },
			gone:    []string{"below.a.example. 60 IN A 192.0.2.12"},
		},
		{
			name: "delete what is not there",
			changes: func(c *xfr.Changes) {
				c.DeleteRR(rr(t, "a.example. 60 IN A 192.0.2.99"))
				c.DeleteRR(rr(t, "no.example. 60 IN A 192.0.2.99"))
				c.DeleteRRset("a.example.", dns.TypeMX)
				c.DeleteRRset("no.example.", dns.TypeA)
				c.DeleteName("no.example.")
			},
		},
		{
			name:    "delete an RRset",
			changes: func(c *xfr.Changes) { c.DeleteRRset("A.example", dns.TypeA) },
			gone:    []string{"a.example. 60 IN A 192.0.2.10", "a.example. 60 IN A 192.0.2.11"},
		},
		{
			name:    "delete a name, not what is below it",
			changes: func(c *xfr.Changes) { c.DeleteName("a.example.") },
			gone: []string{"a.example. 60 IN A 192.0.2.10", "a.example. 60 IN A 192.0.2.11",
				"a.example. 60 IN TXT \"a\""},
		},
		{
			name: "deleting the apex name leaves its SOA and NS",
			changes: func(c *xfr.Changes) {
				c.AddRR(rr(t, "example. 60 IN TXT \"apex\""))
				c.DeleteName("example.")
			},
		},
		{
			name: "a CNAME takes the place of what was deleted before it",
			changes: func(c *xfr.Changes) {
				c.DeleteName("a.example.")
				c.AddRR(rr(t, "a.example. 60 IN CNAME ns.example."))
			},
			gone: []string{"a.example. 60 IN A 192.0.2.10", "a.example. 60 IN A 192.0.2.11",
				"a.example. 60 IN TXT \"a\""},
			new: []string{"a.example. 60 IN CNAME ns.example."},
		},
		{
			name: "added and deleted again",
			changes: func(c *xfr.Changes) {
				c.AddRR(rr(t, "b.example. 60 IN A 192.0.2.20"))
				c.DeleteName("b.example.")
			},
		},
		{
			name: "the apex NS set replaced in one call",
			changes: func(c *xfr.Changes) {
				c.DeleteRRset("example.", dns.TypeNS)
				c.AddRR(rr(t, "example. 3600 IN NS ns2.example."))
			},
			gone: []string{"example. 3600 IN NS ns.example."},
			new:  []string{"example. 3600 IN NS ns2.example."},
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			z := published(t, xfr.ZoneConfig{Downstreams: mayTransfer}, xfr.ServerConfig{})
			before := z.Snapshot()
			want := changed(t, c.gone, c.new)

			var changes xfr.Changes
			c.changes(&changes)
			serial, err := z.PublishDelta(changes)
			if err != nil {
				t.Fatal(err)
			}
			snap := z.Snapshot()
			if got := contents(snap); !slices.Equal(got, want) {
				t.Errorf("zone:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
			}
			// contents leaves out the SOA, which Records counts once.
			if got, want := snap.Records, int64(len(contents(snap))+1); got != want {
				t.Errorf("the version says it holds %d records, and holds %d", got, want)
			}
			if got, unchanged := contents(before), changed(t, nil, nil); !slices.Equal(got, unchanged) {
				t.Errorf("the version served before was written to:\n%s", strings.Join(got, "\n"))
			}
			if len(c.gone)+len(c.new) == 0 {
				if serial != 1 || snap != before {
					t.Errorf("serial %d and a new version, for no change", serial)
				}
				return
			}
			if serial != 2 || snap.Serial != 2 || snap.SOA.Serial != 2 {
				t.Errorf("serial %d, snapshot %d, SOA %d; want 2", serial, snap.Serial, snap.SOA.Serial)
			}
			apex := snap.Owner(zone).RRtypes.GetOnlyRRSet(dns.TypeSOA).RRs
			if len(apex) != 1 || apex[0].(*dns.SOA).Serial != 2 {
				t.Errorf("apex SOA: %v", apex)
			}
			// What a secondary at serial 1 is sent.
			if len(snap.IxfrChain) != 1 {
				t.Fatalf("%d deltas", len(snap.IxfrChain))
			}
			link := snap.IxfrChain[0]
			if link.FromSerial != 1 || link.ToSerial != 2 || link.FromSOA.Serial != 1 || link.ToSOA.Serial != 2 {
				t.Errorf("delta %d->%d, SOAs %d and %d", link.FromSerial, link.ToSerial, link.FromSOA.Serial, link.ToSOA.Serial)
			}
			held := changed(t, nil, nil)
			records := 0
			for _, set := range link.Removed {
				for _, rr := range set.RRs {
					i := slices.Index(held, rr.String())
					if i < 0 {
						t.Fatalf("the delta removes %s, which is not held", rr)
					}
					held = slices.Delete(held, i, i+1)
					records++
				}
			}
			for _, set := range link.Added {
				for _, rr := range set.RRs {
					held = append(held, rr.String())
					records++
				}
			}
			slices.Sort(held)
			if !slices.Equal(held, want) {
				t.Errorf("serial 1 with the delta:\n%s\nwant:\n%s", strings.Join(held, "\n"), strings.Join(want, "\n"))
			}
			if link.Records != records {
				t.Errorf("Records = %d, want %d", link.Records, records)
			}
		})
	}
}

// halfMessage is a TXT record of about 35 kB: one fits in a message, two do not.
func halfMessage(owner, fill string) dns.RR {
	txt := &dns.TXT{Hdr: dns.RR_Header{Name: owner, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 60}}
	for range 140 {
		txt.Txt = append(txt.Txt, strings.Repeat(fill, 250))
	}
	return txt
}

// An RRset that fits in no message cannot be transferred, so a version that
// holds one is not published.
func TestPublishRefusesAnRRsetTooLargeToServe(t *testing.T) {
	z := published(t, xfr.ZoneConfig{Downstreams: mayTransfer}, xfr.ServerConfig{})
	before := z.Snapshot()
	records := append(rrs(t, append([]string{deltaSOA}, deltaBase...)...),
		halfMessage("big.example.", "x"), halfMessage("big.example.", "y"))
	if serial, err := z.Publish(records); err == nil || !strings.Contains(err.Error(), "one DNS message") {
		t.Errorf("serial %d, error %v; want a refusal", serial, err)
	}
	if z.Snapshot() != before {
		t.Error("there is a new version")
	}
	if _, err := z.Publish(records[:len(records)-1]); err != nil {
		t.Errorf("a set that fits: %v", err)
	}
}

func TestPublishDeltaRefuses(t *testing.T) {
	good := "b.example. 60 IN A 192.0.2.20"
	for _, c := range []struct {
		name    string
		changes func(c *xfr.Changes)
		want    string
	}{
		{"a CNAME beside other records", func(c *xfr.Changes) { c.AddRR(rr(t, "a.example. 60 IN CNAME ns.example.")) }, "CNAME"},
		{"records beside a CNAME", func(c *xfr.Changes) { c.AddRR(rr(t, "c.example. 60 IN A 192.0.2.1")) }, "CNAME"},
		{"the last apex NS", func(c *xfr.Changes) { c.DeleteRR(rr(t, "example. 0 IN NS ns.example.")) }, "NS"},
		{"the apex NS set", func(c *xfr.Changes) { c.DeleteRRset("example.", dns.TypeNS) }, "NS"},
		{"a name outside the zone", func(c *xfr.Changes) { c.AddRR(rr(t, "a.example.net. 60 IN A 192.0.2.1")) }, "not a name in the zone"},
		{"no name", func(c *xfr.Changes) { c.DeleteName("") }, "not a name in the zone"},
		{"an added SOA", func(c *xfr.Changes) { c.AddRR(rr(t, deltaSOA)) }, "Publish"},
		{"a deleted SOA", func(c *xfr.Changes) { c.DeleteRRset("example.", dns.TypeSOA) }, "Publish"},
		{"a signature", func(c *xfr.Changes) {
			c.AddRR(&dns.RRSIG{Hdr: dns.RR_Header{Name: "a.example.", Rrtype: dns.TypeRRSIG, Class: dns.ClassINET}})
		}, "signed zone"},
		{"a query type", func(c *xfr.Changes) { c.DeleteRRset("a.example.", dns.TypeANY) }, "not a type"},
		{"another class", func(c *xfr.Changes) { c.AddRR(rr(t, "b.example. 60 CH TXT \"x\"")) }, "class"},
		{"no record", func(c *xfr.Changes) { c.DeleteRR(nil) }, "without a record"},
		{"a relative name", func(c *xfr.Changes) {
			c.AddRR(&dns.TXT{Hdr: dns.RR_Header{Name: "example", Rrtype: dns.TypeTXT, Class: dns.ClassINET}, Txt: []string{"x"}})
		}, "fully qualified"},
		{"an RRset too large to serve", func(c *xfr.Changes) {
			c.AddRR(halfMessage("big.example.", "x"))
			c.AddRR(halfMessage("big.example.", "y"))
		}, "one DNS message"},
	} {
		t.Run(c.name, func(t *testing.T) {
			z := published(t, xfr.ZoneConfig{Downstreams: mayTransfer}, xfr.ServerConfig{})
			before := z.Snapshot()
			var changes xfr.Changes
			changes.AddRR(rr(t, good)) // and the good change before it is not made either
			c.changes(&changes)
			serial, err := z.PublishDelta(changes)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("serial %d, error %v; want one with %q", serial, err, c.want)
			}
			if z.Snapshot() != before {
				t.Error("there is a new version")
			}
		})
	}
}

func TestPublishDeltaNeedsAPublishedUnsignedPrimary(t *testing.T) {
	var changes xfr.Changes
	changes.AddRR(rr(t, "b.example. 60 IN A 192.0.2.20"))
	s := xfr.NewServer(xfr.ServerConfig{Logger: log.New(io.Discard, "", 0)})
	add := func(name string, upstreams ...xfr.PeerConf) *xfr.Served {
		z, err := s.AddZone(xfr.ZoneConfig{Name: name, Upstreams: upstreams})
		if err != nil {
			t.Fatal(err)
		}
		return z
	}
	refuses := func(z *xfr.Served, want string) {
		t.Helper()
		if _, err := z.PublishDelta(changes); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v; want an error with %q", z.ZoneName, err, want)
		}
	}
	z := add("example.")
	refuses(z, "Publish comes first")
	signed := []string{deltaSOA, deltaBase[0],
		"example. 3600 IN RRSIG SOA 13 1 3600 20300101000000 20200101000000 1 example. c2lnbmF0dXJl"}
	if _, err := z.Publish(rrs(t, signed...)); err != nil {
		t.Fatal(err)
	}
	refuses(z, "signed")
	if err := s.RemoveZone("example."); err != nil {
		t.Fatal(err)
	}
	refuses(z, "removed")

	changes = xfr.Changes{}
	changes.AddRR(rr(t, "b.other. 60 IN A 192.0.2.20"))
	refuses(add("other.", xfr.PeerConf{Addr: "192.0.2.1"}), "secondary")
}

func TestPublishRefusesCNAMEBesideOtherRecords(t *testing.T) {
	z := published(t, xfr.ZoneConfig{}, xfr.ServerConfig{})
	for _, records := range [][]string{
		{"b.example. 60 IN CNAME a.example.", "b.example. 60 IN A 192.0.2.1"},
		{"b.example. 60 IN CNAME a.example.", "B.example. 60 IN CNAME ns.example."},
	} {
		if _, err := z.Publish(rrs(t, append([]string{deltaSOA}, records...)...)); err == nil || !strings.Contains(err.Error(), "CNAME") {
			t.Errorf("%v: %v", records, err)
		}
	}
}

// deltaSerials are the serials the history of the zone goes back to.
// A name is the same owner however it is written: \097 is a, \098 is b.
func TestOwnersAreFoundHoweverTheyAreWritten(t *testing.T) {
	z := published(t, xfr.ZoneConfig{}, xfr.ServerConfig{})
	var add xfr.Changes
	add.AddRR(rr(t, `\098.example. 60 IN A 192.0.2.20`))
	if _, err := z.PublishDelta(add); err != nil {
		t.Fatal(err)
	}
	if got := addresses(z.Snapshot(), "b.example."); len(got) != 1 {
		t.Errorf("b.example. is %v", got)
	}
	var gone xfr.Changes
	gone.DeleteName(`\097.example.`)
	if _, err := z.PublishDelta(gone); err != nil {
		t.Fatal(err)
	}
	if got := addresses(z.Snapshot(), "a.example."); got != nil {
		t.Errorf("a.example. is still there: %v", got)
	}
	// A CNAME under another spelling meets what the name already holds.
	var alias xfr.Changes
	alias.AddRR(rr(t, `\110s.example. 60 IN CNAME elsewhere.`))
	if _, err := z.PublishDelta(alias); err == nil {
		t.Error("a CNAME beside ns.example.'s address was accepted")
	}
	// And as published whole.
	if _, err := z.Publish(rrs(t, deltaSOA, "example. 3600 IN NS ns.example.", `\100.example. 60 IN A 192.0.2.21`)); err != nil {
		t.Fatal(err)
	}
	if got := addresses(z.Snapshot(), "d.example."); len(got) != 1 {
		t.Errorf("d.example. is %v", got)
	}
}

func deltaSerials(z *xfr.Served) []uint32 {
	var out []uint32
	for _, link := range z.Snapshot().IxfrChain {
		out = append(out, link.FromSerial)
	}
	return out
}

// addName publishes one more name, which is one record.
func addName(t *testing.T, z *xfr.Served, names ...string) {
	t.Helper()
	var changes xfr.Changes
	for _, name := range names {
		changes.AddRR(rr(t, name+".example. 60 IN A 192.0.2.30"))
	}
	if _, err := z.PublishDelta(changes); err != nil {
		t.Fatal(err)
	}
}

func TestIxfrLimits(t *testing.T) {
	z := published(t, xfr.ZoneConfig{Downstreams: mayTransfer, IxfrLimits: xfr.IxfrLimits{Deltas: 3}}, xfr.ServerConfig{})
	for _, name := range []string{"n1", "n2", "n3", "n4"} {
		addName(t, z, name)
	}
	check := func(want ...uint32) {
		t.Helper()
		if got := deltaSerials(z); !slices.Equal(got, want) {
			t.Errorf("history from %v, want %v", got, want)
		}
	}
	check(2, 3, 4)

	// The new limits hold from the next version.
	z.SetIxfrLimits(xfr.IxfrLimits{Records: 3})
	check(2, 3, 4)
	addName(t, z, "n5") // 6: the default number of deltas, three records
	check(3, 4, 5)
	addName(t, z, "n6", "n7") // 7: two more records
	check(5, 6)
	addName(t, z, "m1", "m2", "m3", "m4") // 8: more than the history may hold
	check()

	z.SetIxfrLimits(xfr.IxfrLimits{Deltas: -1})
	addName(t, z, "n8")
	check()
	z.SetIxfrLimits(xfr.IxfrLimits{})
	for i := range xfr.DefaultIxfrChainMaxDeltas + 2 {
		addName(t, z, fmt.Sprintf("d%d", i))
	}
	if got := len(deltaSerials(z)); got != xfr.DefaultIxfrChainMaxDeltas {
		t.Errorf("%d deltas, want %d", got, xfr.DefaultIxfrChainMaxDeltas)
	}

	// Nobody may transfer the zone: no history, whatever the limits say.
	z = published(t, xfr.ZoneConfig{}, xfr.ServerConfig{})
	addName(t, z, "n1")
	check()
}

func TestPublishDeltaSerials(t *testing.T) {
	store := xfr.FileSerials{Dir: t.TempDir()}
	z := published(t, xfr.ZoneConfig{Downstreams: mayTransfer}, xfr.ServerConfig{Serials: store})
	addName(t, z, "n1")
	if last, ok, err := store.Load(zone); err != nil || !ok || last != 2 {
		t.Errorf("saved serial %d, %v, %v; want 2", last, ok, err)
	}
	// Publish moves past it, as past its own.
	serial, err := z.Publish(rrs(t, deltaSOA, deltaBase[0]))
	if err != nil || serial != 3 {
		t.Errorf("serial %d, %v; want 3", serial, err)
	}
}
