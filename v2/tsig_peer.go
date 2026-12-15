/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package tdns

import (
	"fmt"
	"net/netip"

	"github.com/johanix/tdns/v2/xfr"
	"github.com/miekg/dns"
)

// tsigProvider returns a dns.TsigProvider backed by this server's TSIG key store.
// Set it on dns.Client / dns.Transfer (outbound) and dns.Server (inbound verify).
func (conf *Config) tsigProvider() dns.TsigProvider {
	store := conf.Internal.TsigKeyStore
	return xfr.HmacProvider{Lookup: func(name string) (string, string, bool) {
		d, ok := store.Get(name) // Get canonicalises the wire name
		if !ok {
			return "", "", false
		}
		return d.Algorithm, d.Secret, true
	}}
}

// SignForPeer prepares msg for TSIG signing under keyName and returns the
// provider to set on the dns.Client / dns.Transfer. keyName == NOKEY (or the
// empty string) is a no-op: it returns (nil, nil) and the caller signs nothing.
// An unknown key name is an error (it should have been caught at config
// validation). See xfr.SignForPeer.
func SignForPeer(msg *dns.Msg, keyName string, conf *Config) (dns.TsigProvider, error) {
	return xfr.SignForPeer(msg, keyName, conf)
}

// TsigForPeer makes Config, with ClientTLSConfigForPeer, an xfr.Security.
func (conf *Config) TsigForPeer(keyName string) (dns.TsigProvider, string, error) {
	return TsigMaterialForPeer(keyName, conf)
}

var _ xfr.Security = (*Config)(nil)

// TsigMaterialForPeer resolves the provider and algorithm for a peer key
// WITHOUT stamping a message, so config reads and message signing can happen at
// different times.
//
// That split matters for callers that must snapshot config up front but sign
// late. A multi-primary probe reads TSIG material for every upstream in one go
// (so a concurrent reload cannot hand different primaries material from
// different config generations), but the probes themselves are sequential and
// each may block until the request deadline. Stamping every message during the
// snapshot would leave the last message carrying a timestamp minutes old by the
// time it goes out, and the peer would reject it as BADTIME. Resolve early,
// stamp immediately before each exchange.
//
// Returns (nil, "", nil) for an unset key or NOKEY, matching SignForPeer.
func TsigMaterialForPeer(keyName string, conf *Config) (dns.TsigProvider, string, error) {
	if keyName == "" || keyName == NOKEY {
		return nil, "", nil
	}
	d, ok := conf.Internal.TsigKeyStore.Get(keyName)
	if !ok {
		return nil, "", fmt.Errorf("TSIG key %q not found in keys store", keyName)
	}
	return conf.tsigProvider(), d.Algorithm, nil
}

// allowNotifyACLLocked is the allow-notify the zone decides with: the list an
// API client gave the zone when it has one, else its AllowNotify (the
// template's, or the zone's own). The caller holds zd.mu.
func (zd *ZoneData) allowNotifyACLLocked() []AclEntry {
	if len(zd.AllowNotifyOverride) > 0 {
		return zd.AllowNotifyOverride
	}
	return zd.AllowNotify
}

// notifyKeyFor is the TSIG key name for a NOTIFY to target.
func (zd *ZoneData) notifyKeyFor(target string) string {
	return zd.NotifyKeyFor(target)
}

// allowNotifyDecision resolves the allow-notify ACL for an inbound NOTIFY's
// source IP. See xfr.AllowNotifyDecision.
func (zd *ZoneData) allowNotifyDecision(src netip.Addr) (allowed bool, approvedKeys []string) {
	zd.mu.Lock()
	acl := zd.allowNotifyACLLocked()
	upstreams := zd.Upstreams
	zd.mu.Unlock()
	return xfr.AllowNotifyDecision(acl, upstreams, src)
}
