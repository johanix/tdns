/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package tdns

import (
	"fmt"
	"slices"
	"strings"
	"time"

	imrcore "github.com/johanix/tdns/v2/imr"

	"github.com/johanix/tdns/v2/cache"
	core "github.com/johanix/tdns/v2/core"
	"github.com/johanix/tdns/v2/edns0"
	"github.com/miekg/dns"
)

// Per-server transport counters for the resolver's own queries: for each
// authoritative server, how many answers came back over which transport, how
// many attempts failed, and the transport signal (OOTS) the server gave -- so
// that what a server asked for and what the resolver did can be read side by
// side. They are the counters "imr stats transport-stats" lists per zone, read
// once per server: a server serving five zones is one row here, not five.

// ImrAuthTransportsRow is one auth server in a report. Counts, LastUsed and Failed
// are keyed by the names in ImrClientTransports (Do53 over UDP and TCP apart);
// a transport never used is absent.
type ImrAuthTransportsRow struct {
	Server string `json:"server"`
	Src    string `json:"src,omitempty"` // "answer", "glue", "hint", "priming", "stub", ...
	Shared bool   `json:"shared"`        // false: a stub zone's private instance, or a redirect target's, counted apart
	// Target marks a redirect target's own instance: a name a transport
	// signal sent a transport to, which serves no zone of its own and
	// carries no signal. It counts the attempts sent to that target, from
	// whichever nameserver.
	Target       bool              `json:"target,omitempty"`
	Zones        []string          `json:"zones,omitempty"`         // the zones that list this server
	Signal       map[string]uint8  `json:"signal,omitempty"`        // the signal as given, in its tokens (udp, tcp, dot, doq, doh; do53 read as udp and tcp): only the transports it named. Absent: none
	SignalSource string            `json:"signal_source,omitempty"` // "oots", "alpn", "config" (a stub), "operator" (set server transport)
	SignalPorts  map[string]uint16 `json:"signal_ports,omitempty"`  // non-default port per transport the signal named, keyed as Signal
	// SignalTargets is the host other than the server itself that a validated
	// signal record sent each transport to, keyed as Signal.
	SignalTargets map[string]string `json:"signal_targets,omitempty"`
	// SignalDoHPath is the dohpath URI template (RFC 9461 section 5) the
	// signal gave doh, as received: DoH is POSTed to the path it expands
	// to. Absent when it gave none (/dns-query).
	SignalDoHPath string `json:"signal_dohpath,omitempty"`
	// SignalDoHHTTP are the HTTP versions the signal offers doh over, h2
	// and h3. Absent without doh.
	SignalDoHHTTP []string `json:"signal_doh_http,omitempty"`
	// SignalAlias is the owner each AliasMode hop led to when the signal
	// was read through an alias (_dns.<ns> SVCB 0 <owner>), in the order
	// followed: the signal is the last one's. Absent when it was read at
	// the server's own _dns owner. Present with the details off too, so
	// that a reader can tell an alias without them.
	SignalAlias []string `json:"signal_alias,omitempty"`
	// Redirected counts the answers such a target carried for this server.
	// They are counted in the target's own row (Target), not in Counts.
	Redirected map[string]uint64 `json:"redirected,omitempty"`
	// IgnoredRedirects counts signal records with a target ignored because
	// their path did not validate Secure.
	IgnoredRedirects uint64            `json:"ignored_redirects,omitempty"`
	Counts           map[string]uint64 `json:"counts"` // answers carried, by actual wire transport
	// ByPrivacy splits Counts by whose query it was: a client's PRIVACY level
	// ("none", "opportunistic", "strict") or "internal" (the resolver's own).
	// Only the classes with answers are present.
	ByPrivacy map[string]map[string]uint64 `json:"by_privacy,omitempty"`
	// Expected is the share, in percent, of first picks selection gives each
	// transport (do53, dot, doq, doh) for a query at each privacy level, from
	// the weights it uses. "strict" is absent when the server cannot carry a
	// strict query.
	Expected    map[string]map[string]uint8 `json:"expected,omitempty"`
	LastUsed    map[string]time.Time        `json:"last_used"`
	LastAny     time.Time                   `json:"last_any,omitzero"`
	Total       uint64                      `json:"total"`
	Failed      map[string]uint64           `json:"failed,omitempty"` // attempts that errored, by actual wire transport
	FailedTotal uint64                      `json:"failed_total"`
	Truncated   uint64                      `json:"truncated"` // Do53/UDP answers TC=1, retried over TCP
	// Fails are the server's latest distinct fails, the latest first
	// (imrengine.tuning.auth-fail-details), and FailsNotItemised is how many
	// of FailedTotal are in none of them: older ones, or from when no
	// details were kept. Present only when the details were asked for.
	Fails            []ImrAuthFail `json:"fails,omitempty"`
	FailsNotItemised uint64        `json:"fails_not_itemised,omitempty"`
	// H3Used counts the DoH answers carried over HTTP/3 (in Counts as doh
	// too), H3ByPrivacy splits it as ByPrivacy splits Counts, and H3Failed
	// counts the DoH attempts over HTTP/3 that failed, whether HTTP/2 then
	// answered or not.
	H3Used      uint64            `json:"doh_h3_used,omitempty"`
	H3ByPrivacy map[string]uint64 `json:"doh_h3_by_privacy,omitempty"`
	H3Failed    uint64            `json:"doh_h3_failed,omitempty"`
	// SignalPath, SignalRecords and SignalRecordsMissing are present only
	// with imrengine.tuning.detailed-transport-stats, and only for a server
	// with a received signal (authTransportsDetails).
	SignalPath           []ImrSignalHop    `json:"signal_path,omitempty"`
	SignalRecords        []ImrSignalRecord `json:"signal_records,omitempty"`
	SignalRecordsMissing bool              `json:"signal_records_missing,omitempty"`
}

// ImrAuthFail is one distinct fail of a server: attempts for one zone over one
// transport to one address that failed in one way.
type ImrAuthFail struct {
	Zone      string    `json:"zone"`      // "" when not known
	Transport string    `json:"transport"` // the actual wire transport, keyed as Counts
	Addr      string    `json:"addr"`      // with the port unless it is the transport's own
	Kind      string    `json:"kind"`      // "timeout", "refused", "unreachable", "reset", "tls", "wrong-reply", "other"
	Count     uint64    `json:"count"`
	Probes    uint64    `json:"probes"` // of Count, probes the resolver sent to an endpoint in backoff
	Last      time.Time `json:"last"`
	Error     string    `json:"error"` // the latest one's, cut short when long
	// The latest one's query: what the server was asked, and the DNS client's
	// question that led to it. The client's fields are absent when no
	// client's query was behind it. Client is an address, or "imr query" for
	// a question asked over this API.
	Qname       string `json:"qname,omitempty"`
	Qtype       string `json:"qtype,omitempty"`
	Client      string `json:"client,omitempty"`
	ClientQname string `json:"client_qname,omitempty"`
	ClientQtype string `json:"client_qtype,omitempty"`
}

// ImrSignalHop is one RRset on the path a server's transport signal was read
// from: its owner and its validation state, "secure", "insecure", "bogus" or
// "unknown" (cache.SignalStateString).
type ImrSignalHop struct {
	Owner string `json:"owner"`
	State string `json:"state"`
}

// ImrSignalRecord is one SVCB record of a cached RRset on that path, as
// published: Target as written ("." stays "."), Port 0 when the record has no
// port key, Oots the oots SvcParam's presentation value.
type ImrSignalRecord struct {
	Owner    string   `json:"owner"`
	Priority uint16   `json:"priority"`
	Target   string   `json:"target"`
	Port     uint16   `json:"port,omitempty"`
	Oots     string   `json:"oots,omitempty"`
	Alpn     []string `json:"alpn,omitempty"`
	DoHPath  string   `json:"dohpath,omitempty"`
}

// ImrAuthTransportsReport is a snapshot of the per-server counters.
type ImrAuthTransportsReport struct {
	Since   time.Time `json:"since"`          // resolver start or the last reset
	Zone    string    `json:"zone,omitempty"` // only the servers of this zone were selected
	Servers int       `json:"servers"`        // servers held, before any filter
	// Slots is imrengine.tuning.auth-server-slots: how many servers that
	// no cached zone lists the resolver holds before it evicts the least
	// recently used of them. Servers may exceed it: the servers a cached
	// zone lists take no slot, one used within twice the query budget is
	// not evicted, and Servers counts the stubs' and the redirect targets'
	// own instances too. 0 from a resolver that predates the slots.
	Slots int `json:"slots,omitempty"`
	// EvictedServers counts the servers evicted in the period, and Evicted
	// is what they counted, folded into one row without a name. Evicted is
	// absent when a zone or a server name selected the rows: an evicted
	// server has neither to select it by.
	EvictedServers uint64                 `json:"evicted_servers,omitempty"`
	Evicted        *ImrAuthTransportsRow  `json:"evicted,omitempty"`
	Rows           []ImrAuthTransportsRow `json:"rows"` // the servers that matched, by name
	Reset          bool                   `json:"reset,omitempty"`
	// Details says the rows carry their signals' paths and records
	// (imrengine.tuning.detailed-transport-stats). Absent when off.
	Details bool `json:"details,omitempty"`
	// FailDetails is imrengine.tuning.auth-fail-details, how many distinct
	// fails are kept per server (0: none), when the fails were asked for.
	// Absent when they were not, and from a resolver that predates them.
	FailDetails *int `json:"fail_details,omitempty"`
	// EvictedFails are the latest fails of the servers evicted in the
	// period, the latest first, at most cache.MaxEvictedFails for all of
	// them together. Present only when the fails were asked for. A server
	// name selects those servers' fails, and a zone those for that zone.
	EvictedFails []ImrEvictedFail `json:"evicted_fails,omitempty"`
}

// ImrEvictedFail is a fail of a server the resolver has evicted.
type ImrEvictedFail struct {
	Server string `json:"server"`
	ImrAuthFail
}

// ParseServerFilter reads server names for ImrAuthTransportsSnapshot. A name
// selects that server and every server below it, as a prefix does for an
// address: "example.net." selects ns1.example.net. and ns2.example.net.
func ParseServerFilter(specs []string) ([]string, error) {
	var out []string
	for _, spec := range specs {
		spec = strings.TrimSpace(spec)
		if spec == "" {
			continue
		}
		name := dns.Fqdn(spec)
		if _, ok := dns.IsDomainName(name); !ok {
			return nil, fmt.Errorf("%q is not a domain name", spec)
		}
		out = append(out, name)
	}
	return out, nil
}

// ImrAuthTransportsSnapshot returns the counters of the servers filter selects
// (all when it is empty), and with zone only those of the servers zone lists.
// With reset, EVERY server's counters are cleared afterwards, whatever the
// selection, as with the client counters: clearing only the selected servers
// would let an operator believe a new period had started when it had not.
func ImrAuthTransportsSnapshot(rc *cache.RRsetCacheT, filter []string, zone string, reset bool) ImrAuthTransportsReport {
	return withoutFails(authTransportsSnapshot(rc, nil, filter, zone, reset, false))
}

// AuthTransportsSnapshot is ImrAuthTransportsSnapshot for the resolver's
// cache, with a row for each redirect target's own instance as well
// (RedirectTargetServers), marked Target. A target serves no zone, so a
// selection by zone leaves the targets out; with reset their counters are
// cleared too. With imrengine.tuning.detailed-transport-stats the rows carry
// their signals' paths and records (authTransportsDetails). With fails they
// carry what the failed attempts were.
func (imr *Imr) AuthTransportsSnapshot(filter []string, zone string, reset, fails bool) ImrAuthTransportsReport {
	rep := authTransportsSnapshot(imr.Cache, imr.RedirectTargetServers(), filter, zone, reset, imr.DetailedTransportStats())
	if !fails {
		return withoutFails(rep)
	}
	limit := imr.AuthFailDetails()
	rep.FailDetails = &limit
	if limit == 0 {
		rep.EvictedFails = nil
	}
	if rep.Evicted != nil {
		// Nothing selects the rows then, so every evicted fail is listed.
		rep.Evicted.FailsNotItemised = rep.Evicted.FailedTotal
		for _, f := range rep.EvictedFails {
			rep.Evicted.FailsNotItemised -= f.Count
		}
	}
	for i := range rep.Rows {
		row := &rep.Rows[i]
		row.Fails = row.Fails[:min(limit, len(row.Fails))]
		row.FailsNotItemised = row.FailedTotal
		for _, f := range row.Fails {
			row.FailsNotItemised -= f.Count
		}
	}
	return rep
}

// withoutFails is rep without what the failed attempts were, which a report
// carries only when asked: it names clients and what they looked up.
func withoutFails(rep ImrAuthTransportsReport) ImrAuthTransportsReport {
	for i := range rep.Rows {
		rep.Rows[i].Fails = nil
	}
	rep.EvictedFails = nil
	return rep
}

func authTransportsSnapshot(rc *cache.RRsetCacheT, targets []*cache.AuthServer, filter []string, zone string, reset, details bool) ImrAuthTransportsReport {
	since, stats, evicted := rc.AuthServerStats(reset)
	rep := ImrAuthTransportsReport{Since: since, Details: details, Zone: zone, Servers: len(stats) + len(targets), Reset: reset,
		Slots: rc.AuthServerSlots(), EvictedServers: evicted.Servers}
	if zone == "" && len(filter) == 0 && (evicted.Servers > 0 || hasTransportCounts(evicted.TransportStats)) {
		row := authTransportsRow(cache.AuthServerStats{TransportStats: evicted.TransportStats})
		row.Expected = nil
		rep.Evicted = &row
	}
	for _, f := range evicted.EvictedFails {
		if (len(filter) == 0 || namesCover(filter, f.Server)) && (zone == "" || zonesInclude([]string{f.Zone}, zone)) {
			rep.EvictedFails = append(rep.EvictedFails, ImrEvictedFail{Server: f.Server, ImrAuthFail: imrAuthFail(f.FailDetail)})
		}
	}
	for _, s := range stats {
		if len(filter) > 0 && !namesCover(filter, s.Name) {
			continue
		}
		if zone != "" && !zonesInclude(s.Zones, zone) {
			continue
		}
		row := authTransportsRow(s)
		if details && s.Received != nil {
			row.SignalPath, row.SignalRecords, row.SignalRecordsMissing = authTransportsDetails(rc, s.Name, s.Received.Path)
		}
		rep.Rows = append(rep.Rows, row)
	}
	for _, as := range targets {
		s := cache.AuthServerStats{Name: as.Name, Src: as.GetSrc()}
		if reset {
			s.TransportStats = as.TakeTransportStats()
		} else {
			s.TransportStats = as.SnapshotTransportStats()
		}
		if zone != "" || (len(filter) > 0 && !namesCover(filter, s.Name)) {
			continue
		}
		row := authTransportsRow(s)
		row.Target = true
		rep.Rows = append(rep.Rows, row)
	}
	return rep
}

// authTransportsDetails is the path a server's signal was read from and the
// SVCB records of the RRset at each owner on it, in path order; with no path
// (a signal not read from SVCB, or stored before paths were), the RRset at
// the server's own _dns. owner. They are read from the cache as it stands,
// with Peek: nothing is looked up, and an expired entry is neither used nor
// dropped. missing says that an owner had no unexpired SVCB RRset there; the
// records found at the others are listed all the same. The resolver keeps
// nothing for this: what is shown is what the cache still holds, which may
// have changed since the signal was installed.
func authTransportsDetails(rc *cache.RRsetCacheT, server string, path []cache.SignalHop) (hops []ImrSignalHop, recs []ImrSignalRecord, missing bool) {
	owners := make([]string, 0, max(len(path), 1))
	for _, hop := range path {
		hops = append(hops, ImrSignalHop{Owner: hop.Owner, State: cache.SignalStateString(hop.State)})
		owners = append(owners, hop.Owner)
	}
	if len(owners) == 0 {
		owners = append(owners, dns.Fqdn(imrcore.OOBTransportPrefix+strings.TrimSuffix(server, ".")))
	}
	now := cache.Now()
	for _, owner := range owners {
		c := rc.Peek(owner, dns.TypeSVCB)
		if c == nil || c.Context != cache.ContextAnswer || c.RRset == nil || now.After(c.Expiration) {
			missing = true
			continue
		}
		found := false
		for _, rr := range c.RRset.RRs {
			if svcb, ok := rr.(*dns.SVCB); ok {
				recs = append(recs, imrSignalRecord(svcb))
				found = true
			}
		}
		missing = missing || !found
	}
	return hops, recs, missing
}

// imrSignalRecord is svcb as the report lists it.
func imrSignalRecord(svcb *dns.SVCB) ImrSignalRecord {
	rec := ImrSignalRecord{Owner: svcb.Hdr.Name, Priority: svcb.Priority, Target: svcb.Target}
	for _, kv := range svcb.Value {
		switch v := kv.(type) {
		case *dns.SVCBPort:
			rec.Port = v.Port
		case *dns.SVCBOots:
			rec.Oots = v.String()
		case *dns.SVCBAlpn:
			rec.Alpn = slices.Clone(v.Alpn)
		case *dns.SVCBDoHPath:
			rec.DoHPath = v.Template
		}
	}
	return rec
}

// hasTransportCounts reports whether ts counted anything.
func hasTransportCounts(ts cache.TransportStats) bool {
	return len(ts.Attempted)+len(ts.Used)+len(ts.Failed)+len(ts.Redirected) > 0 || ts.Truncated+ts.IgnoredRedirects+ts.H3Failed > 0
}

// imrAuthFail is f as the report has it.
func imrAuthFail(f cache.FailDetail) ImrAuthFail {
	fail := ImrAuthFail{Zone: f.Zone, Transport: authTransportColumn(f.Transport), Addr: f.Addr,
		Kind: f.Kind, Count: f.Count, Probes: f.Probes, Last: f.Last, Error: f.Error, Client: f.Query.Client}
	if q := f.Query.Sent; q.Name != "" {
		fail.Qname, fail.Qtype = q.Name, dns.Type(q.Type).String()
	}
	if q := f.Query.ClientQ; q.Name != "" {
		fail.ClientQname, fail.ClientQtype = q.Name, dns.Type(q.Type).String()
	}
	return fail
}

// authTransportsRow is the report's row for one instance's counters.
func authTransportsRow(s cache.AuthServerStats) ImrAuthTransportsRow {
	row := ImrAuthTransportsRow{
		Server:    s.Name,
		Src:       s.Src,
		Shared:    s.Shared,
		Zones:     s.Zones,
		Counts:    map[string]uint64{},
		LastUsed:  map[string]time.Time{},
		Truncated: s.Truncated,
		H3Used:    s.H3Used(),
		H3Failed:  s.H3Failed,
		Expected:  map[string]map[string]uint8{},
	}
	if s.Received != nil {
		row.Signal = signalWeightsToTokens(s.Received.Weights)
		row.SignalSource = s.Received.Source
		row.SignalPorts = transportPortsToStrings(s.Received.Ports)
		row.SignalTargets = transportTargetsToStrings(s.Received.Targets)
		row.SignalDoHPath = s.Received.DoHPath
		row.SignalDoHHTTP = slices.Clone(s.Received.DoHHTTP)
		for _, hop := range s.Received.Path[min(1, len(s.Received.Path)):] {
			row.SignalAlias = append(row.SignalAlias, hop.Owner)
		}
	}
	row.IgnoredRedirects = s.IgnoredRedirects
	for t, c := range s.Redirected {
		if row.Redirected == nil {
			row.Redirected = map[string]uint64{}
		}
		row.Redirected[authTransportColumn(t)] += c
	}
	for _, level := range []edns0.PrivacyLevel{edns0.PrivacyNone, edns0.PrivacyOpportunistic, edns0.PrivacyStrict} {
		if shares := imrcore.ExpectedShares(s.Transports, s.Weights, level); shares != nil {
			row.Expected[level.String()] = transportWeightsToStrings(shares)
		}
	}
	for t, c := range s.Used {
		row.Counts[authTransportColumn(t)] += c
		row.Total += c
	}
	for class, used := range s.UsedByClass {
		if len(used) == 0 {
			continue
		}
		if row.ByPrivacy == nil {
			row.ByPrivacy = map[string]map[string]uint64{}
		}
		counts := map[string]uint64{}
		for t, c := range used {
			counts[authTransportColumn(t)] += c
		}
		row.ByPrivacy[cache.TrafficClass(class).String()] = counts
	}
	for class, n := range s.H3UsedByClass {
		if n == 0 {
			continue
		}
		if row.H3ByPrivacy == nil {
			row.H3ByPrivacy = map[string]uint64{}
		}
		row.H3ByPrivacy[cache.TrafficClass(class).String()] = n
	}
	for t, at := range s.LastUsed {
		row.LastUsed[authTransportColumn(t)] = at
		if at.After(row.LastAny) {
			row.LastAny = at
		}
	}
	if len(s.Failed) > 0 {
		row.Failed = map[string]uint64{}
		for t, c := range s.Failed {
			row.Failed[authTransportColumn(t)] += c
			row.FailedTotal += c
		}
	}
	for _, f := range s.Fails {
		row.Fails = append(row.Fails, imrAuthFail(f))
	}
	return row
}

// authTransportColumn names a wire transport as the client counters do, so
// that the two tables share their columns.
func authTransportColumn(t core.Transport) string {
	switch t {
	case core.TransportDo53:
		return ImrClientTransports[ctDo53UDP]
	case core.TransportDo53TCP:
		return ImrClientTransports[ctDo53TCP]
	case core.TransportDoT:
		return ImrClientTransports[ctDoT]
	case core.TransportDoQ:
		return ImrClientTransports[ctDoQ]
	case core.TransportDoH:
		return ImrClientTransports[ctDoH]
	}
	return imrcore.TransportName(t)
}

// signalTokenName names a transport by its oots token (udp, tcp, dot, doq,
// doh), so that a signal reads as it is written and udp and tcp are told
// apart. A transport without one falls back to imrcore.TransportName.
func signalTokenName(t core.Transport) string {
	if name, ok := core.TransportToSignalToken[t]; ok {
		return name
	}
	return imrcore.TransportName(t)
}

// signalWeightsToTokens converts a received signal's weights to a map keyed
// by oots token (signalTokenName) for the stats row.
func signalWeightsToTokens(m map[core.Transport]uint8) map[string]uint8 {
	if len(m) == 0 {
		return nil
	}
	out := make(map[string]uint8, len(m))
	for t, w := range m {
		out[signalTokenName(t)] = w
	}
	return out
}

// transportTargetsToStrings is m keyed by oots token, as the row's Signal is;
// nil when empty.
func transportTargetsToStrings(m map[core.Transport]string) map[string]string {
	var out map[string]string
	for t, target := range m {
		name := signalTokenName(t)
		if name == "" || target == "" {
			continue
		}
		if out == nil {
			out = map[string]string{}
		}
		out[name] = target
	}
	return out
}

// transportPortsToStrings converts a transport-keyed port map to one keyed by
// oots token, as the row's Signal is, for the stats row. A zero port is
// omitted: it means the usual port.
func transportPortsToStrings(m map[core.Transport]uint16) map[string]uint16 {
	if len(m) == 0 {
		return nil
	}
	out := make(map[string]uint16, len(m))
	for t, p := range m {
		if p == 0 {
			continue
		}
		out[signalTokenName(t)] = p
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func zonesInclude(zones []string, zone string) bool {
	for _, z := range zones {
		if core.EqualNames(z, zone) {
			return true
		}
	}
	return false
}

func namesCover(names []string, name string) bool {
	for _, n := range names {
		if dns.IsSubDomain(n, name) {
			return true
		}
	}
	return false
}
