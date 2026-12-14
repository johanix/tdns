package xfr

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	core "github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
)

// Changes is a list of changes to a published zone. Served.PublishDelta makes
// them in the order they were listed, as DNS UPDATE does (RFC 2136 section
// 3.4.2). The zero value is an empty list.
type Changes struct {
	list []change
}

type changeKind uint8

const (
	addRR changeKind = iota
	deleteRR
	deleteRRset
	deleteName
)

type change struct {
	kind   changeKind
	name   string
	rrtype uint16 // the record's, or the RRset's
	rr     dns.RR // addRR and deleteRR: a copy of the caller's
}

// AddRR adds rr. Its whole RRset takes rr's TTL, and a CNAME takes the place of
// the CNAME the name has.
func (c *Changes) AddRR(rr dns.RR) { c.record(addRR, rr) }

// DeleteRR deletes the record with rr's name, type and data, whatever its TTL.
func (c *Changes) DeleteRR(rr dns.RR) { c.record(deleteRR, rr) }

// DeleteRRset deletes every record of one type at name.
func (c *Changes) DeleteRRset(name string, rrtype uint16) {
	c.list = append(c.list, change{kind: deleteRRset, name: oneSpelling(name), rrtype: rrtype})
}

// DeleteName deletes every record at name, and none below it. The apex keeps its
// SOA and NS.
func (c *Changes) DeleteName(name string) {
	c.list = append(c.list, change{kind: deleteName, name: oneSpelling(name)})
}

func (c *Changes) record(kind changeKind, rr dns.RR) {
	ch := change{kind: kind}
	if rr != nil {
		ch.rr = dns.Copy(rr)
		ch.rr.Header().Name = oneSpelling(ch.rr.Header().Name)
	}
	if ch.rr != nil {
		ch.name, ch.rrtype = ch.rr.Header().Name, ch.rr.Header().Rrtype
	}
	c.list = append(c.list, ch)
}

// oneSpelling is name as it reads off the wire. A name written with escapes is
// the same owner as the plain one (\097 is a), and a zone is keyed by text. A
// name that is not fully qualified, or not a name, is left for check to refuse.
func oneSpelling(name string) string {
	if !strings.Contains(name, `\`) || !dns.IsFqdn(name) {
		return name
	}
	var wire [256]byte
	n, err := dns.PackDomainName(name, wire[:], 0, nil, false)
	if err != nil {
		return name
	}
	plain, _, err := dns.UnpackDomainName(wire[:n], 0)
	if err != nil {
		return name
	}
	return plain
}

// check refuses a change that cannot be made to a zone.
func (ch change) check(zone string) error {
	if ch.rr == nil && (ch.kind == addRR || ch.kind == deleteRR) {
		return errors.New("a change without a record")
	}
	name := dns.Fqdn(ch.name)
	if _, ok := dns.IsDomainName(name); !ok || ch.name == "" || !dns.IsSubDomain(zone, name) {
		return fmt.Errorf("%q is not a name in the zone", ch.name)
	}
	if ch.rr != nil {
		if !dns.IsFqdn(ch.name) {
			return fmt.Errorf("%s: the owner name is not fully qualified", ch.name)
		}
		if ch.rr.Header().Class != dns.ClassINET {
			return fmt.Errorf("%s: the class is not IN", ch.name)
		}
	}
	if ch.kind == deleteName {
		return nil
	}
	switch t := ch.rrtype; {
	case t == dns.TypeSOA:
		return fmt.Errorf("%s: the SOA is changed with Publish", name)
	case t == dns.TypeRRSIG || t == dns.TypeNSEC:
		return fmt.Errorf("%s: %s: a signed zone is published whole", name, dns.Type(t))
	case t == dns.TypeNone || t == dns.TypeOPT || t >= 128 && t <= 255: // RFC 6895: meta and query types
		return fmt.Errorf("%s: %s is not a type a zone holds", name, dns.Type(t))
	}
	return nil
}

// PublishDelta makes a new version of a published zone by making changes to the
// one being served: the serial moves on, the difference is kept for IXFR and the
// downstreams are notified. It returns the serial now served, which is the old
// one when the changes leave the zone as it was. One change that cannot be made
// refuses them all, and so does a result with a CNAME beside other records, or
// with no NS left at the apex.
//
// The work grows with the number of changes, apart from a copy of the zone's
// name index. Each call makes one version, so a program with many changes hands
// them over together: IxfrLimits counts versions as well as records.
func (z *Served) PublishDelta(changes Changes) (uint32, error) {
	if len(z.Upstreams) > 0 {
		return 0, fmt.Errorf("xfr: zone %s is a secondary; it has nothing to publish", z.ZoneName)
	}
	for _, ch := range changes.list {
		if err := ch.check(z.ZoneName); err != nil {
			return 0, fmt.Errorf("xfr: zone %s: %w", z.ZoneName, err)
		}
	}

	z.mu.Lock()
	defer z.mu.Unlock()
	if z.removed {
		return 0, fmt.Errorf("xfr: zone %s has been removed", z.ZoneName)
	}
	old := z.current().snap
	if old == nil {
		return 0, fmt.Errorf("xfr: zone %s: nothing is published yet; Publish comes first", z.ZoneName)
	}
	if len(old.Apex.RRtypes.GetOnlyRRSet(dns.TypeSOA).RRSIGs) > 0 {
		return 0, fmt.Errorf("xfr: zone %s is signed, and nothing here can sign", z.ZoneName)
	}

	touched := applyChanges(z.ZoneName, old, changes)
	names := slices.Sorted(maps.Keys(touched))
	for _, name := range names {
		if cnameConflict(touched[name]) {
			return 0, fmt.Errorf("xfr: zone %s: %s would hold a CNAME beside other records", z.ZoneName, name)
		}
		// No signatures to make room for: a signed zone was refused above.
		if big := oversizeAt(name, touched[name], 0); len(big) > 0 {
			return 0, fmt.Errorf("xfr: zone %s: %s", z.ZoneName, big[0])
		}
	}
	if apex := touched[z.ZoneName]; apex != nil &&
		len(old.Apex.RRtypes.GetOnlyRRSet(dns.TypeNS).RRs) > 0 && len(apex.RRtypes.GetOnlyRRSet(dns.TypeNS).RRs) == 0 {
		return 0, fmt.Errorf("xfr: zone %s: the apex would have no NS left", z.ZoneName)
	}

	var removed, added []core.RRset
	records := 0
	for _, name := range names {
		rem, add, n := diffOwner(z.ZoneName, name, old.Data[name], touched[name])
		removed, added, records = append(removed, rem...), append(added, add...), records+n
	}
	if records == 0 {
		return old.Serial, nil
	}

	serial, err := z.pastSaved(old.Serial + 1)
	if err != nil {
		return 0, err
	}
	if err := z.saveSerial(serial); err != nil {
		return 0, err
	}

	// The names not touched are the old version's own.
	data := maps.Clone(old.Data)
	for name, od := range touched {
		if od.RRtypes.Count() == 0 && len(od.NSEC.RRs) == 0 {
			delete(data, name)
		} else {
			data[name] = od
		}
	}
	apex := copyOwner(z.ZoneName, data[z.ZoneName])
	soaSet := apex.RRtypes.GetOnlyRRSet(dns.TypeSOA)
	soaSet.RRs = []dns.RR{SOAFromApex(serial, apex)}
	apex.RRtypes.Set(dns.TypeSOA, soaSet) // mutator-ok: PublishDelta: the apex of the version being built, its own copy
	data[z.ZoneName] = apex

	// The count moves as an IXFR moves it (Snapshot.Records): the apex SOA is
	// in neither list, and stays one record.
	count := old.Records
	for _, rs := range removed {
		count -= int64(rrsetRecords(rs))
	}
	for _, rs := range added {
		count += int64(rrsetRecords(rs))
	}
	next := &Snapshot{Serial: serial, SOA: SOAFromApex(serial, apex), Apex: apex, Data: data, Records: count}
	if limits, keep := z.ixfrLimits().resolved(); keep {
		next.IxfrChain = appendDelta(z.ZoneName, old.IxfrChain, Ixfr{
			FromSerial: old.Serial,
			ToSerial:   serial,
			FromSOA:    old.SOA,
			ToSOA:      SOAFromApex(serial, apex),
			Removed:    removed,
			Added:      added,
			Records:    records,
		}, limits)
	}
	z.cur.Store(&held{snap: next, confirmed: time.Now().UnixNano()})
	z.notify()
	return serial, nil
}

// applyChanges returns the owners the changes reach, as they come out of them.
// Each is a copy of its own: the version being served is never written to. apex
// is the canonical zone name.
func applyChanges(apex string, old *Snapshot, changes Changes) map[string]*OwnerData {
	touched := map[string]*OwnerData{}
	for _, ch := range changes.list {
		name := dns.Fqdn(ch.name)
		key := core.CanonicalizeName(name)
		od := touched[key]
		if od == nil {
			od = copyOwner(name, old.Data[key])
			touched[key] = od
		}
		switch ch.kind {
		case addRR:
			addRecord(od, ch.rr)
		case deleteRR:
			rs := od.RRtypes.GetOnlyRRSet(ch.rrtype)
			rrs, found := RemoveExact(rs.RRs, ch.rr)
			switch {
			case !found:
			case len(rrs) == 0:
				od.RRtypes.Delete(ch.rrtype) // mutator-ok: applyChanges: a touched owner's own store
			default:
				rs.RRs = rrs
				od.RRtypes.Set(ch.rrtype, rs) // mutator-ok: applyChanges: a touched owner's own store
			}
		case deleteRRset:
			od.RRtypes.Delete(ch.rrtype) // mutator-ok: applyChanges: a touched owner's own store
		case deleteName:
			for _, t := range od.RRtypes.Keys() {
				if key != apex || t != dns.TypeSOA && t != dns.TypeNS {
					od.RRtypes.Delete(t) // mutator-ok: applyChanges: a touched owner's own store
				}
			}
			od.NSEC = core.RRset{}
		}
	}
	return touched
}

// addRecord puts rr into its RRset, which takes rr's TTL.
func addRecord(od *OwnerData, rr dns.RR) {
	t, ttl := rr.Header().Rrtype, rr.Header().Ttl
	rs := od.RRtypes.GetOnlyRRSet(t)
	rrs := slices.Clone(rs.RRs)
	switch {
	case ContainsRR(rrs, rr):
	case t == dns.TypeCNAME:
		rrs = []dns.RR{rr}
	default:
		rrs = append(rrs, rr)
	}
	for i, have := range rrs {
		if have.Header().Ttl != ttl {
			have = dns.Copy(have) // the version being served may hold this one
			have.Header().Ttl = ttl
			rrs[i] = have
		}
	}
	rs.Name, rs.RRtype, rs.Class, rs.RRs = od.Name, t, dns.ClassINET, rrs
	od.RRtypes.Set(t, rs) // mutator-ok: addRecord: a touched owner's own store
}

// copyOwner is an owner with a type store of its own, empty when od is nil. The
// RRsets are shared: they are replaced, never written into.
func copyOwner(name string, od *OwnerData) *OwnerData {
	if od == nil {
		return NewOwnerData(name)
	}
	out := NewOwnerData(od.Name)
	out.NSEC = od.NSEC
	for _, t := range od.RRtypes.Keys() {
		out.RRtypes.Set(t, od.RRtypes.GetOnlyRRSet(t)) // mutator-ok: copyOwner: a new store
	}
	return out
}

// cnameConflict reports whether an owner holds a CNAME beside what may not stand
// with one: another CNAME, or any other data but KEY (RFC 4035 section 2.5).
func cnameConflict(od *OwnerData) bool {
	switch cnames := len(od.RRtypes.GetOnlyRRSet(dns.TypeCNAME).RRs); cnames {
	case 0:
		return false
	case 1:
		return slices.ContainsFunc(od.RRtypes.Keys(), func(t uint16) bool {
			return t != dns.TypeCNAME && t != dns.TypeKEY && len(od.RRtypes.GetOnlyRRSet(t).RRs) > 0
		})
	default:
		return true
	}
}
