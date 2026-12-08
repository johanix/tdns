/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package tdns

import "github.com/miekg/dns"

// tsigKeyZoneRefCount returns how many live zones (plus catalog groups) reference
// keyname. Used by config-key reconcile to withhold dropping referenced keys (§8).
func (conf *Config) tsigKeyZoneRefCount(keyname string) int {
	c := dns.CanonicalName(keyname)
	if c == "" || tsigNameIsReserved(keyname) {
		return 0
	}
	n := 0
	for item := range Zones.IterBuffered() {
		zd := item.Val
		if zd != nil && zoneDataReferencesTsigKey(zd, c) {
			n++
		}
	}
	if conf.Catalog != nil {
		for _, cg := range conf.Catalog.ConfigGroups {
			if cg != nil && dns.CanonicalName(cg.TsigKey) == c {
				n++
			}
		}
	}
	return n
}

func (conf *Config) tsigKeyReferencedByZone(keyname string) bool {
	return conf.tsigKeyZoneRefCount(keyname) > 0
}

// zoneDataReferencesTsigKey reports whether zd names cname in any of its
// key-bearing lists. A config reload and the refresh engine replace these
// lists under zd.mu, so it copies them under that lock and scans the copies.
// The caller must not hold zd.mu. The lock order is confMu, then the KeyDB
// transaction, then zd.mu: the reload and the keystore API reach here holding
// the first two, and no code that holds zd.mu takes either of them.
func zoneDataReferencesTsigKey(zd *ZoneData, cname string) bool {
	zd.mu.Lock()
	peers := [][]PeerConf{zd.PrimariesConf, zd.Upstreams, zd.Notify}
	acls := [][]AclEntry{zd.AllowNotify, zd.AllowNotifyOverride, zd.Downstreams}
	zd.mu.Unlock()
	for _, list := range peers {
		for _, p := range list {
			if dns.CanonicalName(p.Key) == cname {
				return true
			}
		}
	}
	for _, list := range acls {
		for _, e := range list {
			if dns.CanonicalName(e.Key) == cname {
				return true
			}
		}
	}
	return false
}
