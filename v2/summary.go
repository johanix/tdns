/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package tdns

import "runtime"

// SummaryReport is the stats command summary: a small snapshot of how the
// daemon is doing. Query numbers are not in it; they come from queries.
//
// tdns-auth reports zones, zones in error, and records. tdns-imr reports
// the cache instead. Both report memory.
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
	// CacheEntries, CacheSize and CacheLimit are the IMR cache: how many
	// entries it holds, the memory they are estimated to take, and the
	// most they may, in bytes. Absent on tdns-auth.
	CacheEntries *int   `json:"cache_entries,omitempty"`
	CacheSize    *int64 `json:"cache_size,omitempty"`
	CacheLimit   *int64 `json:"cache_limit,omitempty"`
}

// summaryReport is the summary of this daemon. The error is "" unless
// tdns-imr has no resolver yet.
func summaryReport() (SummaryReport, string) {
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	rep := SummaryReport{Memory: ms.Sys}

	if Globals.App.Type == AppTypeImr {
		imr := Globals.Imr()
		if imr == nil || imr.Cache == nil {
			return SummaryReport{}, "IMR engine not available"
		}
		entries, size, limit := imr.Cache.CacheUse()
		rep.CacheEntries = &entries
		rep.CacheSize = &size
		rep.CacheLimit = &limit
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
