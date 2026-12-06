/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package tdns

import (
	"sort"
	"sync"
	"sync/atomic"
	"time"

	core "github.com/johanix/tdns/v2/core"
	"github.com/johanix/tdns/v2/edns0"
	"github.com/miekg/dns"
)

// The NOTIFY record: what each zone of this server has done with the
// NOTIFY(SOA)s sent to it. A secondary that refuses its primary's NOTIFYs --
// because they come from an address that is not the configured primary, from
// the other address family, or from a signer in front -- otherwise says so
// only in its log. The record is read over the API with the stats command
// notify-received (APIstats), so that whoever provisions the zone can see the
// refusal and correct the zone's allow-notify.
//
// Only zones this server holds are recorded: a NOTIFY for an unknown zone is
// not kept. The record is in memory only and starts again at restart; Since
// says when it started.

// maxNotifyRefusedSources bounds the refused sources kept per zone. A new
// source beyond it evicts the one seen least recently.
const maxNotifyRefusedSources = 16

// The reason codes of a refused NOTIFY.
const (
	NotifyRefusedACL   = "acl"   // the source is not permitted by allow-notify (or is not a primary)
	NotifyRefusedTSIG  = "tsig"  // TSIG required and missing, failed to verify, or the wrong key
	NotifyRefusedOther = "other" // anything else, e.g. the zone is in error state
)

// NotifyReceivedReport is the stats command notify-received's answer.
type NotifyReceivedReport struct {
	Since time.Time          `json:"since"`
	Zones []NotifyZoneRecord `json:"zones"` // sorted by zone name; only zones that received a NOTIFY
}

// NotifyZoneRecord is one zone's record.
type NotifyZoneRecord struct {
	Zone          string          `json:"zone"` // FQDN, trailing dot
	Accepted      *NotifyAccepted `json:"accepted,omitempty"`
	AcceptedCount uint64          `json:"accepted_count"`
	Refused       []NotifyRefused `json:"refused,omitempty"` // most recently seen first, at most 16
}

// NotifyAccepted is the last NOTIFY a zone accepted.
type NotifyAccepted struct {
	Time   time.Time `json:"time"`
	Source string    `json:"source"` // IP address, no port
	Serial *uint32   `json:"serial,omitempty"`
}

// NotifyRefused is the refused NOTIFYs of a zone from one source.
type NotifyRefused struct {
	Source string    `json:"source"`
	Count  uint64    `json:"count"`
	First  time.Time `json:"first"`
	Last   time.Time `json:"last"`
	Reason string    `json:"reason"` // "acl", "tsig" or "other"
	Detail string    `json:"detail,omitempty"`
	Serial *uint32   `json:"serial,omitempty"`
}

// notifyRecord holds the record. Safe for concurrent use.
type notifyRecord struct {
	mu    sync.Mutex
	since time.Time
	// seq orders the refused entries by when they were last seen. A clock
	// can give two NOTIFYs the same time; the sequence never does.
	seq   uint64
	zones map[string]*notifyZoneEntry // by canonical zone name
}

type notifyZoneEntry struct {
	accepted      *NotifyAccepted
	acceptedCount uint64
	refused       map[string]*notifyRefusedEntry // by source
}

type notifyRefusedEntry struct {
	NotifyRefused
	seq uint64
}

func newNotifyRecord(since time.Time) *notifyRecord {
	return &notifyRecord{since: since, zones: map[string]*notifyZoneEntry{}}
}

// notifyRecordPtr is the server's record. It starts with the process; a
// test swaps in a fresh one.
var notifyRecordPtr atomic.Pointer[notifyRecord]

func init() { notifyRecordPtr.Store(newNotifyRecord(time.Now())) }

// notifyRecv is the server's NOTIFY record.
func notifyRecv() *notifyRecord { return notifyRecordPtr.Load() }

func cloneSerial(s *uint32) *uint32 {
	if s == nil {
		return nil
	}
	v := *s
	return &v
}

// zoneLocked is the zone's entry, made on first use. The caller holds r.mu.
func (r *notifyRecord) zoneLocked(zone string) *notifyZoneEntry {
	key := core.CanonicalizeName(dns.Fqdn(zone))
	ze := r.zones[key]
	if ze == nil {
		ze = &notifyZoneEntry{refused: map[string]*notifyRefusedEntry{}}
		r.zones[key] = ze
	}
	return ze
}

// accepted records a NOTIFY the zone acted on.
func (r *notifyRecord) accepted(zone, source string, serial *uint32, at time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	ze := r.zoneLocked(zone)
	ze.acceptedCount++
	ze.accepted = &NotifyAccepted{Time: at, Source: source, Serial: cloneSerial(serial)}
}

// refused records a NOTIFY the zone refused. A source already kept is
// counted; a new one, when maxNotifyRefusedSources are kept, takes the place
// of the one seen least recently.
func (r *notifyRecord) refused(zone, source, reason, detail string, serial *uint32, at time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	ze := r.zoneLocked(zone)
	r.seq++
	if e := ze.refused[source]; e != nil {
		e.Count++
		e.Last = at
		e.Reason = reason
		e.Detail = detail
		e.Serial = cloneSerial(serial)
		e.seq = r.seq
		return
	}
	if len(ze.refused) >= maxNotifyRefusedSources {
		var oldest string
		var oldestSeq uint64
		for src, e := range ze.refused {
			if oldest == "" || e.seq < oldestSeq {
				oldest, oldestSeq = src, e.seq
			}
		}
		delete(ze.refused, oldest)
	}
	ze.refused[source] = &notifyRefusedEntry{
		NotifyRefused: NotifyRefused{
			Source: source,
			Count:  1,
			First:  at,
			Last:   at,
			Reason: reason,
			Detail: detail,
			Serial: cloneSerial(serial),
		},
		seq: r.seq,
	}
}

// forget drops a zone's record: the zone is gone.
func (r *notifyRecord) forget(zone string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.zones, core.CanonicalizeName(dns.Fqdn(zone)))
}

// report is a copy of the record, sorted by zone name, each zone's refused
// sources most recently seen first. With zones, only those zones are in it.
func (r *notifyRecord) report(zones []string) NotifyReceivedReport {
	var want map[string]bool
	if len(zones) > 0 {
		want = make(map[string]bool, len(zones))
		for _, z := range zones {
			want[core.CanonicalizeName(dns.Fqdn(z))] = true
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	rep := NotifyReceivedReport{Since: r.since, Zones: []NotifyZoneRecord{}}
	for name, ze := range r.zones {
		if want != nil && !want[name] {
			continue
		}
		zr := NotifyZoneRecord{Zone: name, AcceptedCount: ze.acceptedCount}
		if ze.accepted != nil {
			a := *ze.accepted
			a.Serial = cloneSerial(a.Serial)
			zr.Accepted = &a
		}
		if len(ze.refused) > 0 {
			entries := make([]*notifyRefusedEntry, 0, len(ze.refused))
			for _, e := range ze.refused {
				entries = append(entries, e)
			}
			sort.Slice(entries, func(i, j int) bool { return entries[i].seq > entries[j].seq })
			zr.Refused = make([]NotifyRefused, len(entries))
			for i, e := range entries {
				zr.Refused[i] = e.NotifyRefused
				zr.Refused[i].Serial = cloneSerial(e.Serial)
			}
		}
		rep.Zones = append(rep.Zones, zr)
	}
	sort.Slice(rep.Zones, func(i, j int) bool { return rep.Zones[i].Zone < rep.Zones[j].Zone })
	return rep
}

// notifyRefusalReason maps the EDE of a refused NOTIFY(SOA) to its reason
// code. parsed is whether the source address could be read: one that could
// not was not refused by the ACL as such.
func notifyRefusalReason(ede uint16, parsed bool) string {
	switch {
	case !parsed:
		return NotifyRefusedOther
	case ede == edns0.EDENotifyNotPermitted:
		return NotifyRefusedACL
	case ede == edns0.EDETsigRequired || ede == edns0.EDETsigValidationFailure:
		return NotifyRefusedTSIG
	}
	return NotifyRefusedOther
}

// notifySource is the source address of a NOTIFY as the record keeps it: the
// IP address without the port, or the address as given when it cannot be
// read.
func notifySource(w dns.ResponseWriter) (string, bool) {
	if w == nil || w.RemoteAddr() == nil {
		return "", false
	}
	raw := w.RemoteAddr().String()
	if ip, ok := peerIP(raw); ok {
		return ip.String(), true
	}
	return raw, false
}

// notifySerial is the serial of the SOA a NOTIFY carries for zone in its
// answer section (RFC 1996 3.7), or nil.
func notifySerial(m *dns.Msg, zone string) *uint32 {
	if m == nil {
		return nil
	}
	for _, rr := range m.Answer {
		if soa, ok := rr.(*dns.SOA); ok && core.EqualNames(dns.Fqdn(soa.Hdr.Name), dns.Fqdn(zone)) {
			s := soa.Serial
			return &s
		}
	}
	return nil
}

// recordNotifyAccepted records a NOTIFY(SOA) that zone acted on.
func recordNotifyAccepted(dnr *DnsNotifyRequest, zone string) {
	src, _ := notifySource(dnr.ResponseWriter)
	notifyRecv().accepted(zone, src, notifySerial(dnr.Msg, zone), time.Now())
}

// recordNotifySoaRefused records a NOTIFY(SOA) that zone refused, with the
// EDE it was refused with and the text that was logged.
func recordNotifySoaRefused(dnr *DnsNotifyRequest, zone string, ede uint16, detail string) {
	src, parsed := notifySource(dnr.ResponseWriter)
	notifyRecv().refused(zone, src, notifyRefusalReason(ede, parsed), detail, notifySerial(dnr.Msg, zone), time.Now())
}
