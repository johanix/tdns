/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package tdns

import (
	"net"
	"runtime"
	"sort"
	"strconv"
	"time"

	"github.com/johanix/tdns/v2/core"
)

// SummaryReport is the stats command summary: a small snapshot of how the
// daemon is doing. Query numbers are not in it; they come from queries.
//
// tdns-auth reports zones, zones in error, and records. tdns-imr reports
// uptime, the cache as RRset and record counts, loaded trust anchors,
// forwarding when any is configured, and the inbound and outbound
// transports. Both report memory.
type SummaryReport struct {
	// Memory is the bytes the Go runtime has obtained from the OS
	// (runtime.MemStats.Sys).
	Memory uint64 `json:"memory"`
	// Zones is how many zones this server holds. Absent on tdns-imr.
	Zones *int `json:"zones,omitempty"`
	// ZonesError is how many of those zones list-zones would show as
	// error. Absent on tdns-imr.
	ZonesError *int `json:"zones_error,omitempty"`
	// Records is the sum of the kept record counts of the published
	// versions. A zone whose count is unknown adds nothing. Absent on
	// tdns-imr.
	Records *int64 `json:"records,omitempty"`
	// Uptime is seconds since the daemon started. Absent on tdns-auth.
	Uptime *int64 `json:"uptime,omitempty"`
	// CacheRRsets and CacheRRs are how many RRsets the IMR cache holds,
	// and how many records those RRsets have. Absent on tdns-auth.
	CacheRRsets *int `json:"cache_rrsets,omitempty"`
	CacheRRs    *int `json:"cache_rrs,omitempty"`
	// TrustAnchors are the loaded trust-anchor keys. Absent on tdns-auth,
	// and on tdns-imr when none have been loaded.
	TrustAnchors []SummaryTrustAnchor `json:"trust_anchors,omitempty"`
	// Forward is the forwarding config. Absent when none is configured,
	// and on tdns-auth.
	Forward []SummaryForward `json:"forward,omitempty"`
	// Inbound is the listeners: address, port, and protocol. Absent on
	// tdns-auth.
	Inbound []SummaryListener `json:"inbound,omitempty"`
	// Outbound is the transports the resolver can use toward upstreams.
	// Absent on tdns-auth.
	Outbound []string `json:"outbound,omitempty"`
}

// SummaryTrustAnchor is one loaded trust-anchor key.
type SummaryTrustAnchor struct {
	Name      string `json:"name"`
	Algorithm string `json:"algorithm"`
	PublicKey string `json:"public_key"`
}

// SummaryForward is one forward zone and its upstreams, as configured.
type SummaryForward struct {
	Zone      string   `json:"zone"`
	Upstreams []string `json:"upstreams"`
}

// SummaryListener is one inbound listener.
type SummaryListener struct {
	Address  string `json:"address"`
	Port     uint16 `json:"port"`
	Protocol string `json:"protocol"`
}

// summaryReport is the summary of this daemon. The error is "" unless
// tdns-imr has no resolver yet.
func summaryReport(conf *Config) (SummaryReport, string) {
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	rep := SummaryReport{Memory: ms.Sys}

	if Globals.App.Type == AppTypeImr {
		imr := Globals.Imr()
		if imr == nil || imr.Cache == nil {
			return SummaryReport{}, "IMR engine not available"
		}
		uptime := int64(0)
		if !Globals.App.ServerBootTime.IsZero() {
			uptime = int64(time.Since(Globals.App.ServerBootTime).Seconds())
		}
		rep.Uptime = &uptime
		rrsets, rrs := imr.Cache.CacheCounts()
		rep.CacheRRsets = &rrsets
		rep.CacheRRs = &rrs
		for _, k := range imr.Cache.ActiveTrustAnchorKeys() {
			rep.TrustAnchors = append(rep.TrustAnchors, SummaryTrustAnchor{
				Name: k.Name, Algorithm: k.Algorithm, PublicKey: k.PublicKey,
			})
		}
		for _, fz := range imr.ForwardZoneList() {
			fwd := SummaryForward{Zone: fz.Zone}
			for _, up := range fz.Upstreams {
				fwd.Upstreams = append(fwd.Upstreams, up.Upstream)
			}
			rep.Forward = append(rep.Forward, fwd)
		}
		rep.Inbound = imrInbound(conf)
		rep.Outbound = imrOutbound(imr)
		return rep, ""
	}

	var zones, zonesError int
	var records int64
	for item := range Zones.IterBuffered() {
		zd := item.Val
		if zd == nil {
			continue
		}
		zones++
		if zoneProvisioning(zd) == "error" {
			zonesError++
		}
		if snap := zd.publishedSnapshot(); snap != nil && snap.records.known {
			records += snap.records.n
		}
	}
	rep.Zones = &zones
	rep.ZonesError = &zonesError
	rep.Records = &records
	return rep, ""
}

// imrInbound is the listeners the config asks for. do53 uses the port in
// each address. DoT, DoH and DoQ use listeners.ports, or 853, 443 and 853
// when that list is empty, which is what the listeners themselves do.
func imrInbound(conf *Config) []SummaryListener {
	if conf == nil {
		return nil
	}
	var out []SummaryListener
	if CaseFoldContains(conf.Listeners.Transports, "do53") {
		for _, addr := range conf.Listeners.Addresses {
			host, port, ok := splitListen(addr)
			if !ok {
				continue
			}
			out = append(out, SummaryListener{Address: host, Port: port, Protocol: "do53"})
		}
	}
	add := func(protocol string, ports []uint16, fallback uint16) {
		if !CaseFoldContains(conf.Listeners.Transports, protocol) {
			return
		}
		if len(ports) == 0 {
			ports = []uint16{fallback}
		}
		for _, addr := range conf.Listeners.Addresses {
			host, _, ok := splitListen(addr)
			if !ok {
				host = addr
			}
			for _, port := range ports {
				out = append(out, SummaryListener{Address: host, Port: port, Protocol: protocol})
			}
		}
	}
	add("dot", conf.Listeners.Ports.DoT, 853)
	add("doh", conf.Listeners.Ports.DoH, 443)
	add("doq", conf.Listeners.Ports.DoQ, 853)
	return out
}

func splitListen(addr string) (string, uint16, bool) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return "", 0, false
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil {
		return "", 0, false
	}
	return host, uint16(n), true
}

// imrOutbound is the transports the resolver has a client for.
func imrOutbound(imr *Imr) []string {
	if imr == nil || imr.Cache == nil {
		return nil
	}
	var out []string
	for t := range imr.Cache.DNSClient {
		if name := core.TransportToString[t]; name != "" {
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}
