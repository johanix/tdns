/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package tdns

import (
	"fmt"
	"net"
	"net/netip"
	"runtime"
	"sort"
	"sync/atomic"
	"time"

	"github.com/johanix/tdns/v2/edns0"
	"github.com/miekg/dns"
)

// Query counters for tdns-auth (tdns#1228): how many queries arrived over
// which transport (Do53 over UDP and TCP, DoT, DoQ, DoH), and, for the first
// few client addresses seen, the same per client. tdns-imr's `stats
// auth-transports` shows which transports a resolver uses to reach each auth
// server; these show that traffic from the auth server's side, so that one
// can show a resolver that follows a transport signal next to one that does
// not.
//
// The per-transport totals are always on. The per-client rows are for
// demonstrating that, not for production: off by default
// (authengine.client-stats.enabled), and only for the first
// authengine.tuning.client-stats-slots addresses (default 8) to send a query.
// tdns-imr has the same switch and knob. There is no eviction: a client seen
// after the rows are taken is counted under "other clients". A reset frees
// the rows.
//
// No locks. A row is a slot whose address is an atomic pointer, nil while the
// slot is free and never changed once set; its counters are atomics. A query
// from an address not yet held claims the first free slot with a
// compare-and-swap. Two queries from the same new address race for the same
// first free slot, and the one that loses reads the slot again and finds its
// own address there, so an address never gets two rows. A reset swaps in a
// fresh period through one more atomic pointer. A query being counted at that
// moment is not lost: each period counts the queries counting into it, a
// query that finds its period retired once it has said so counts into the new
// one instead, and the reset reads the retired period only once that count is
// zero. Nothing blocks a query; only a reset waits, for counts in progress.
//
// What is counted is queries (opcode QUERY) with a question: NOTIFY and
// UPDATE are not, nor a message with no question section, which DoT answers
// FORMERR before its handler runs. Nor is a request whose TSIG fails: on Do53
// and DoT, the transports that check TSIG, the counter sits inside that
// check. A zone transfer is a query and is counted under its transport. No
// query names and no answers are recorded.

const (
	// DefaultAuthClientStatsSlots is authengine.tuning.client-stats-slots
	// when unset.
	DefaultAuthClientStatsSlots = 8
	// MaxAuthClientStatsSlots caps it: every query not from a held client
	// scans all the rows.
	MaxAuthClientStatsSlots = 64
)

// AuthTuningConf holds tuning knobs for tdns-auth, as imrengine.tuning does
// for the resolver. Each is optional; zero is the default.
type AuthTuningConf struct {
	// ClientStatsSlots is how many per-client rows the query counters keep
	// when authengine.client-stats is on: one for each of the first that
	// many client addresses seen. 0: DefaultAuthClientStatsSlots. Set up
	// with the listeners: a change needs a restart, not a reload.
	ClientStatsSlots int `yaml:"client-stats-slots,omitempty" mapstructure:"client-stats-slots"`
}

// Validate refuses a client-stats-slots outside 0..MaxAuthClientStatsSlots,
// rather than quietly clamping a typo.
func (t AuthTuningConf) Validate() error {
	if t.ClientStatsSlots < 0 || t.ClientStatsSlots > MaxAuthClientStatsSlots {
		return fmt.Errorf("authengine.tuning.client-stats-slots: %d is outside 0..%d (0 is the default, %d)",
			t.ClientStatsSlots, MaxAuthClientStatsSlots, DefaultAuthClientStatsSlots)
	}
	return nil
}

// authClientSlots is the number of per-client rows ae gives: none while
// client-stats is off, else client-stats-slots or its default, clamped.
func authClientSlots(ae AuthEngineConf) int {
	switch n := ae.Tuning.ClientStatsSlots; {
	case !ae.ClientStats.Enabled:
		return 0
	case n <= 0:
		return DefaultAuthClientStatsSlots
	default:
		return min(n, MaxAuthClientStatsSlots)
	}
}

// authCounters is one row's counters, or the other clients'.
type authCounters struct {
	counts [numClientTransports][numPrivacyLevels]atomic.Uint64
	h3     [numPrivacyLevels]atomic.Uint64   // DoH over HTTP/3, in counts as doh too
	last   [numClientTransports]atomic.Int64 // unix nanoseconds; 0: never
}

// authClientSlot is a per-client row.
type authClientSlot struct {
	addr atomic.Pointer[netip.Addr] // nil: free; set once, never changed
	authCounters
}

// authStatsPeriod is the counters since startup or the last reset.
type authStatsPeriod struct {
	since    time.Time
	inflight atomic.Int64 // queries counting into this period right now
	slots    []authClientSlot
	others   authCounters // the queries of clients without a row
}

// AuthQueryStats is tdns-auth's query counters.
type AuthQueryStats struct {
	rows int
	cur  atomic.Pointer[authStatsPeriod]
}

func newAuthQueryStats(rows int) *AuthQueryStats {
	s := &AuthQueryStats{rows: rows}
	s.cur.Store(s.newPeriod())
	return s
}

func (s *AuthQueryStats) newPeriod() *authStatsPeriod {
	return &authStatsPeriod{since: time.Now(), slots: make([]authClientSlot, s.rows)}
}

// countersFor is addr's row, claiming the first free one if addr has none, or
// the other clients' counters when every row is taken.
func (p *authStatsPeriod) countersFor(addr netip.Addr) *authCounters {
	for i := range p.slots {
		sl := &p.slots[i]
		held := sl.addr.Load()
		if held == nil {
			a := addr
			if sl.addr.CompareAndSwap(nil, &a) {
				return &sl.authCounters
			}
			// Another query took the slot first: perhaps one from addr.
			held = sl.addr.Load()
		}
		if *held == addr {
			return &sl.authCounters
		}
	}
	return &p.others
}

// record counts one query from ra over t, carrying PRIVACY level, into the
// current period. It says so on the period's inflight count first and then
// checks that the period is still current: a reset that swapped it out before
// that check is not waiting for this query, which then counts into the new
// period; one that swaps it out after the check waits until this query is
// counted (Snapshot). h3 says a DoH query came over HTTP/3 (overHTTP3).
func (s *AuthQueryStats) record(ra net.Addr, t clientTransport, h3 bool, level edns0.PrivacyLevel, now time.Time) {
	if int(level) >= numPrivacyLevels {
		level = edns0.PrivacyNone
	}
	for {
		p := s.cur.Load()
		p.inflight.Add(1)
		if s.cur.Load() != p {
			p.inflight.Add(-1)
			continue
		}
		c := &p.others
		if len(p.slots) > 0 {
			if addr, ok := clientAddr(ra); ok {
				c = p.countersFor(addr)
			}
		}
		c.counts[t][level].Add(1)
		if h3 && t == ctDoH {
			c.h3[level].Add(1)
		}
		storeLatest(&c.last[t], now.UnixNano())
		p.inflight.Add(-1)
		return
	}
}

// storeLatest sets a to ns unless it already holds a later time: a query
// that took longer to get here than one after it must not move the last-seen
// time back.
func storeLatest(a *atomic.Int64, ns int64) {
	for {
		old := a.Load()
		if ns <= old || a.CompareAndSwap(old, ns) {
			return
		}
	}
}

// load reads c into the plain form splitCounts and splitH3Counts take.
func (c *authCounters) load() (counts [numClientTransports][numPrivacyLevels]uint64, h3 [numPrivacyLevels]uint64, last map[string]time.Time, lastAny time.Time) {
	last = map[string]time.Time{}
	for l := range c.h3 {
		h3[l] = c.h3[l].Load()
	}
	for i := range c.counts {
		for l := range c.counts[i] {
			counts[i][l] = c.counts[i][l].Load()
		}
		if ns := c.last[i].Load(); ns != 0 {
			ts := time.Unix(0, ns)
			last[ImrClientTransports[i]] = ts
			if ts.After(lastAny) {
				lastAny = ts
			}
		}
	}
	return counts, h3, last, lastAny
}

// AuthQueryStatsReport is a snapshot of tdns-auth's query counters. The rows
// and the other clients' counts together are every query counted.
type AuthQueryStatsReport struct {
	Since      time.Time           `json:"since"`       // startup or the last reset
	MaxClients int                 `json:"max_clients"` // per-client rows the server keeps; 0: client-stats is off
	Clients    int                 `json:"clients"`     // rows taken, before any filter
	Rows       []ImrClientStatsRow `json:"rows"`        // the clients that matched, by address
	// Others counts the queries of the clients without a row: all of them
	// when the rows are off. Keyed by the names in ImrClientTransports.
	// Absent when a filter selected rows: a client without a row has no
	// address to select it by.
	Others          map[string]uint64            `json:"others,omitempty"`
	OthersByPrivacy map[string]map[string]uint64 `json:"others_by_privacy,omitempty"`
	OthersLastSeen  map[string]time.Time         `json:"others_last_seen,omitempty"`
	// OthersH3Used and OthersH3ByPrivacy are their DoH queries over HTTP/3,
	// as a row's H3Used and H3ByPrivacy.
	OthersH3Used      uint64            `json:"others_doh_h3_used,omitempty"`
	OthersH3ByPrivacy map[string]uint64 `json:"others_doh_h3_by_privacy,omitempty"`
	Reset             bool              `json:"reset,omitempty"` // a new period started after this snapshot
}

// Snapshot returns the counters, with only the rows of the clients filter
// selects and then no others (all rows and the others when it is empty). With
// reset a new period starts, with every row free, whatever the filter: a
// filter only chooses what is returned. The period just ended is read once
// no query is counting into it any more, so its counts are final.
func (s *AuthQueryStats) Snapshot(filter []netip.Prefix, reset bool) AuthQueryStatsReport {
	var p *authStatsPeriod
	if reset {
		p = s.cur.Swap(s.newPeriod())
		for p.inflight.Load() != 0 {
			runtime.Gosched()
		}
	} else {
		p = s.cur.Load()
	}
	rep := AuthQueryStatsReport{Since: p.since, MaxClients: len(p.slots), Reset: reset}
	for i := range p.slots {
		sl := &p.slots[i]
		addr := sl.addr.Load()
		if addr == nil {
			break // the rows are taken in order
		}
		rep.Clients++
		if len(filter) > 0 && !prefixesContain(filter, *addr) {
			continue
		}
		counts, h3, last, lastAny := sl.load()
		row := ImrClientStatsRow{Client: addr.String(), LastSeen: last, LastAny: lastAny}
		row.Counts, row.ByPrivacy, row.Total = splitCounts(&counts)
		row.H3Used, row.H3ByPrivacy = splitH3Counts(&h3)
		rep.Rows = append(rep.Rows, row)
	}
	sort.Slice(rep.Rows, func(i, j int) bool {
		a, _ := netip.ParseAddr(rep.Rows[i].Client)
		b, _ := netip.ParseAddr(rep.Rows[j].Client)
		return a.Less(b)
	})
	if len(filter) > 0 {
		return rep
	}
	counts, h3, last, _ := p.others.load()
	if others, byPrivacy, n := splitCounts(&counts); n > 0 {
		rep.Others, rep.OthersByPrivacy, rep.OthersLastSeen = others, byPrivacy, last
		rep.OthersH3Used, rep.OthersH3ByPrivacy = splitH3Counts(&h3)
	}
	return rep
}

// authQueryStatsFor is the store DnsEngine counts into: in tdns-auth always,
// with as many rows as authengine.client-stats gives; nil elsewhere.
func authQueryStatsFor(conf *Config) *AuthQueryStats {
	slots := authClientSlots(conf.AuthEngine)
	if Globals.App.Type != AppTypeAuth {
		// tdns-agent runs the same listeners but has no command to read
		// counters with; counting there would only cost.
		if slots > 0 {
			lgDns.Warn("authengine.client-stats is on, but only tdns-auth counts queries; ignored",
				"app", AppTypeToString[Globals.App.Type])
		}
		return nil
	}
	return newAuthQueryStats(slots)
}

// countAuthQueries returns handler, counting each query (opcode QUERY, with a
// question) by its client and t first. With s nil it returns handler itself.
func countAuthQueries(s *AuthQueryStats, t clientTransport, handler func(dns.ResponseWriter, *dns.Msg)) func(dns.ResponseWriter, *dns.Msg) {
	if s == nil {
		return handler
	}
	return func(w dns.ResponseWriter, r *dns.Msg) {
		if r != nil && r.Opcode == dns.OpcodeQuery && len(r.Question) > 0 {
			s.record(w.RemoteAddr(), t, t == ctDoH && overHTTP3(w), queryPrivacy(r), time.Now())
		}
		handler(w, r)
	}
}

// warnAuthClientStatsChanged warns, on a reload, that a changed
// authengine.client-stats or tuning.client-stats-slots waits for the next
// restart: the rows are set up with the listeners.
func warnAuthClientStatsChanged(conf *Config) {
	running := conf.Internal.authQueryStats.Load()
	if Globals.App.Type != AppTypeAuth || running == nil {
		return
	}
	if want := authClientSlots(conf.AuthEngine); want != running.rows {
		lgConfig.Warn("authengine.client-stats changed; it takes effect at the next restart",
			"configured-rows", want, "running-rows", running.rows)
	}
}
