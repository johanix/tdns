/*
 * Copyright (c) Johan Stenstam, johani@johani.org
 *
 * API owners: who may manage a zone or a key over the management API.
 * Design: docs/2026-11-23-tdns-api-ownership-design.md sections 4.1, 4.3,
 * 4.4 and 4.8. Owners are recorded and shown; nothing is refused because of
 * one yet.
 */
package tdns

import (
	"context"
	"errors"
	"fmt"
	"strings"

	core "github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
)

// The API owners (design 4.1). "API owner", not "owner", in everything an
// operator reads: a zone's owner is its registrant in the multi-provider
// work, and an owner name is a DNS name.
const (
	// ApiOwnerConfig: from the static config, managed by editing it.
	ApiOwnerConfig = "config"
	// ApiOwnerApi: created over the API by a caller with no name (the local
	// socket, a path inside the daemon); managed by operators.
	ApiOwnerApi = "api"
	// ApiOwnerCertPrefix, followed by an access-file client name: created
	// by, or handed to, that certificate client.
	ApiOwnerCertPrefix = "cert:"
	// ApiOwnerNoZone is the API owner column of a SIG(0) or DNSSEC key
	// whose zone is not served here (design 4.4).
	ApiOwnerNoZone = "-"
)

// ApiOwner is the API owner this caller records on what it creates. Only a
// certificate names its caller; the socket is "api".
func (id ApiIdentity) ApiOwner() string {
	if id.Via == ApiViaCertificate && id.Name != "" {
		return ApiOwnerCertPrefix + id.Name
	}
	return ApiOwnerApi
}

// CallerApiOwner is the API owner the caller of a management API request
// records: that of the identity the auth middleware put on ctx. A context
// without one is a path inside the daemon, which records "api".
func CallerApiOwner(ctx context.Context) string {
	if id, ok := ApiIdentityFrom(ctx); ok {
		return id.ApiOwner()
	}
	return ApiOwnerApi
}

// ApiOwnerClient returns the client name of a "cert:<name>" API owner.
func ApiOwnerClient(owner string) (string, bool) {
	return strings.CutPrefix(owner, ApiOwnerCertPrefix)
}

func checkCertApiOwner(owner string) error {
	name, _ := ApiOwnerClient(owner)
	if err := CheckAccessClientName(name); err != nil {
		return fmt.Errorf("API owner %q: %v", owner, err)
	}
	return nil
}

// readCertApiOwner checks a "cert:<name>" API owner read from a config
// file, the daemon's dynamic config or the operator's: only that it names
// a client, as ValidateAccessFile asks only for a name. A hand-written
// access file may hold a name `client add` would refuse ("batch client"),
// and that client records its owner like any other; reading it back as
// anything else would hand its zones to someone else. CheckAccessClientName
// is for names given now (setowner, client add).
func readCertApiOwner(owner string) error {
	if name, _ := ApiOwnerClient(owner); name == "" {
		return fmt.Errorf("API owner %q: the client name is empty", owner)
	}
	return nil
}

// StaticApiOwner is the API owner of a config-file zone whose api-owner: is
// v: "config" when unset. A zone there belongs to the config or to a
// certificate client the operator hands it to; "api" is what an operator's
// API call records, never a config-file setting.
func StaticApiOwner(v string) (string, error) {
	switch {
	case v == "" || v == ApiOwnerConfig:
		return ApiOwnerConfig, nil
	case strings.HasPrefix(v, ApiOwnerCertPrefix):
		if err := readCertApiOwner(v); err != nil {
			return "", fmt.Errorf("api-owner: %v", err)
		}
		return v, nil
	}
	return "", fmt.Errorf("api-owner: %q is not an API owner a config-file zone can have (config, the default, or cert:<name>)", v)
}

// CheckSettableApiOwner checks an API owner `zone setowner` may give a zone:
// "api", which hands it back to the operators, or "cert:<name>".
func CheckSettableApiOwner(v string) error {
	switch {
	case v == ApiOwnerApi:
		return nil
	case strings.HasPrefix(v, ApiOwnerCertPrefix):
		return checkCertApiOwner(v)
	}
	return fmt.Errorf("API owner %q: use api or cert:<name>", v)
}

// dynamicApiOwner is the API owner of an entry in the dynamic config: "api"
// when it has none (written before owners were recorded). A value the daemon
// would not have written is reported and read as "api", so that a damaged
// entry hands its zone to no certificate client.
func dynamicApiOwner(v string) (string, error) {
	switch {
	case v == "" || v == ApiOwnerApi:
		return ApiOwnerApi, nil
	case strings.HasPrefix(v, ApiOwnerCertPrefix):
		if err := readCertApiOwner(v); err != nil {
			return ApiOwnerApi, err
		}
		return v, nil
	}
	return ApiOwnerApi, fmt.Errorf("API owner %q: use api or cert:<name>", v)
}

// recordedApiOwner is the API owner the zone itself records: "" for a
// catalog member, which follows its catalog zone.
func (zd *ZoneData) recordedApiOwner() string {
	if p := zd.apiOwner.Load(); p != nil {
		return *p
	}
	return ""
}

func (zd *ZoneData) setApiOwner(owner string) {
	zd.apiOwner.Store(&owner)
}

// maxCatalogHops bounds the walk from a catalog member to the zone that
// records its owner. A member is not a catalog of its own, but a damaged
// dynamic config must not make the walk loop.
const maxCatalogHops = 4

// EffectiveApiOwner is who may manage the zone over the management API
// (design 4.3): the owner the zone records or, for a catalog member, its
// catalog zone's, looked up on every call so that a new owner of the catalog
// zone is its members' too. A member whose catalog zone is not served here
// is "api": operators manage it. A zone that records none is "config" when
// the config file defines it and "api" otherwise.
func (zd *ZoneData) EffectiveApiOwner() string {
	z := zd
	for range maxCatalogHops {
		// A member the config file has since taken over is the config's.
		if z.SourceCatalog == "" || z.fromStaticConfig.Load() {
			if o := z.recordedApiOwner(); o != "" {
				return o
			}
			if z.fromStaticConfig.Load() {
				return ApiOwnerConfig
			}
			return ApiOwnerApi
		}
		cat, ok := Zones.Get(z.SourceCatalog)
		if !ok || cat == nil {
			return ApiOwnerApi
		}
		z = cat
	}
	return ApiOwnerApi
}

// ZoneApiOwner is the effective API owner of the zone named name, and
// whether this server serves it. A SIG(0) or DNSSEC key belongs to its zone
// and has the zone's owner (design 4.4); a key whose zone is not served here
// has none, and is the admin's alone.
func ZoneApiOwner(name string) (string, bool) {
	zd, ok := Zones.Get(core.CanonicalizeName(dns.Fqdn(name)))
	if !ok || zd == nil {
		return "", false
	}
	return zd.EffectiveApiOwner(), true
}

// keystoreApiOwner is the API owner column of a SIG(0) or DNSSEC key row.
func keystoreApiOwner(zone string) string {
	if o, ok := ZoneApiOwner(zone); ok {
		return o
	}
	return ApiOwnerNoZone
}

// apiOwnerFixedBy says why `zone setowner` may not change zd's API owner,
// or "" when it may. Only a zone created over the API (zone add, catalog
// create) takes its owner from setowner: a config-file zone's is in its
// config, and a catalog member has its catalog zone's.
func (zd *ZoneData) apiOwnerFixedBy() string {
	name := zd.ZoneName
	switch {
	case zd.fromStaticConfig.Load():
		return fmt.Sprintf("zone %s: a config-file zone; set api-owner: in its config", name)
	case zd.SourceCatalog != "":
		return fmt.Sprintf("zone %s: a member of catalog zone %s, whose API owner it has", name, zd.SourceCatalog)
	case zd.Options[OptApiManagedZone], zd.Options[OptCatalogZone]:
		return ""
	}
	return fmt.Sprintf("zone %s: not created over the API; its API owner is fixed", name)
}

// SetZoneApiOwner is the `zone setowner` core (design 4.8): it hands a zone
// created over the API to a certificate client, or back to the operators
// ("api"). The new owner is in the dynamic config before it is in force or
// reported; a failed write leaves the zone as it was. The warnings are for
// the operator: an owner that no client of the running access file has,
// and a new owner the file in place has but that may not survive a crash
// (not synced).
func (conf *Config) SetZoneApiOwner(name, owner string) (msg string, warnings []string, err error) {
	name = core.CanonicalizeName(dns.Fqdn(name))
	if err := CheckSettableApiOwner(owner); err != nil {
		return "", nil, err
	}
	// As modify and delete hold it: both replace the zone's ZoneData, and an
	// owner set on the one being replaced would be lost.
	templateApplyMu.Lock()
	defer templateApplyMu.Unlock()
	zd, ok := Zones.Get(name)
	if !ok || zd == nil {
		return "", nil, fmt.Errorf("zone %s not found", name)
	}
	if why := zd.apiOwnerFixedBy(); why != "" {
		return "", nil, errors.New(why)
	}
	warnings = conf.apiOwnerClientWarnings(owner)
	old := zd.EffectiveApiOwner()
	// The owner the zone has is a no-op, unless a setowner left it in a
	// file that may not survive a crash: then it is written again, and the
	// operator learns whether it is on disk now.
	again := old == owner && apiOwnerNotSynced[name] == owner
	if old == owner && !again {
		return fmt.Sprintf("zone %s: API owner already %s", name, owner), warnings, nil
	}
	err = conf.persistApiOwner(zd, owner)
	notSynced := errors.Is(err, errDynamicConfigNotSynced)
	if err == nil || notSynced {
		// The new owner is in force, and a catalog zone's members have
		// it too: their updates checked for the old one go first.
		drainCatalogMemberUpdates(name)
	}
	switch {
	case notSynced:
		// In place, only not synced: the file names the new owner, so it
		// stands, as an add's or a modify's zone does.
		apiOwnerNotSynced[name] = owner
		lgApi.Error("zone setowner: the dynamic config names the new API owner, but may not survive a crash",
			"zone", name, "owner", owner, "error", err)
		warnings = append(warnings, "not synced to disk: a crash could bring back the old owner")
		err = nil
	case err == nil:
		delete(apiOwnerNotSynced, name)
	}
	switch {
	case err != nil && again:
		return "", nil, fmt.Errorf("zone %s: API owner %s, but not synced to disk: the dynamic config could not be written again: %w", name, owner, err)
	case err != nil:
		return "", nil, fmt.Errorf("zone %s: API owner unchanged: the dynamic config could not be written: %w", name, err)
	case again && notSynced:
		return fmt.Sprintf("zone %s: API owner already %s", name, owner), warnings, nil
	case again:
		lgApi.Info("zone API owner now synced to disk", "zone", name, "owner", owner)
		return fmt.Sprintf("zone %s: API owner already %s (now synced)", name, owner), warnings, nil
	}
	lgApi.Info("zone API owner changed", "zone", name, "from", old, "to", owner)
	return fmt.Sprintf("zone %s: API owner %s (was %s)", name, owner, old), warnings, nil
}

// apiOwnerNotSynced holds, by zone name, an API owner that zone setowner
// put in a dynamic config file it could not sync to disk
// (errDynamicConfigNotSynced). The same setowner again writes the file
// again instead of answering "already", until a write of its own is
// synced. A later write by anything else may have synced it already; the
// setowner then writes once more, which does no harm. Guarded by
// templateApplyMu, which setowner holds.
var apiOwnerNotSynced = map[string]string{}

// persistApiOwner writes the dynamic config with owner as zd's API owner,
// and gives zd that owner only once the new file is in place. The readers
// of a zone's owner hold no lock: an owner set before the write would be
// in force for them while it was written, and putting the old one back
// after a failed write could not take back what was done under it. A
// write that is in place but not synced (errDynamicConfigNotSynced) names
// the new owner, so zd gets it then too.
//
// All of it under dynamicConfigMutex, under which every writer of the
// dynamic config takes its snapshot of the zones: the new owner is
// nowhere another writer could see it until this write has put it on
// disk, and set before the lock is let go, so every later snapshot has it.
// The caller holds templateApplyMu, which is taken before
// dynamicConfigMutex; nothing done under dynamicConfigMutex takes it.
//
// And under zd.mu, which an application client's zone update holds from
// its last ownership check (appUpdateTargetRefusalLocked) until it is
// staged and published: an update the old owner was checked for is done
// before the new owner is in force, and one checked later is refused.
// A catalog zone's members hold their own zd.mu for theirs: setowner
// waits for those once this returns (drainCatalogMemberUpdates).
// zd.mu is taken before dynamicConfigMutex, as a catalog command's
// regenerateCatalogZone and its publisher's persist take them; nothing
// done under dynamicConfigMutex takes a zone's lock (the snapshot of the
// zones takes none).
func (conf *Config) persistApiOwner(zd *ZoneData, owner string) error {
	zd.mu.Lock()
	defer zd.mu.Unlock()
	dynamicConfigMutex.Lock()
	defer dynamicConfigMutex.Unlock()
	err := conf.addDynamicZoneToConfigLocked(zd, owner)
	if err == nil || errors.Is(err, errDynamicConfigNotSynced) {
		zd.setApiOwner(owner)
	}
	return err
}

// drainCatalogMemberUpdates waits for the members of the catalog zone
// name, which has just been given a new API owner, to finish what they
// hold zd.mu for: each served member's zd.mu is taken and given back in
// turn. A member takes its owner from its catalog zone, and an
// application's update of a member checks that owner under the member's
// zd.mu and publishes in the same hold (appUpdateTargetRefusalLocked):
// persistApiOwner takes only the catalog zone's zd.mu. So an update
// checked for the old owner has published once this returns, and one
// checked later is refused, as for a zone's own updates.
//
// The caller holds templateApplyMu, and no zone's zd.mu: one member's
// lock at a time, never two, and never with the catalog zone's.
func drainCatalogMemberUpdates(name string) {
	var members []*ZoneData
	for item := range Zones.IterBuffered() {
		zd := item.Val
		if zd != nil && zd.SourceCatalog != "" && !zd.fromStaticConfig.Load() && core.EqualNames(zd.SourceCatalog, name) {
			members = append(members, zd)
		}
	}
	for _, m := range members {
		// Empty on purpose: what it waits for is the update that holds it.
		m.mu.Lock()
		m.mu.Unlock()
	}
}

// apiOwnerClientWarnings warns when owner names a certificate client the
// running access file does not have. The owner is set anyway: a client may
// be enrolled after its zones are handed over. But a misspelt name hands
// the zone to nobody, and this is where the operator can see it.
func (conf *Config) apiOwnerClientWarnings(owner string) []string {
	name, ok := ApiOwnerClient(owner)
	if !ok {
		return nil
	}
	st := conf.Internal.ApiAccess.load()
	if st == nil || st.Missing || st.Err != nil {
		return nil
	}
	for _, c := range st.Clients {
		if c.Name == name {
			return nil
		}
	}
	return []string{fmt.Sprintf("the access file has no client %q", name)}
}

// inputApiOwner is a caller's API owner as an internal path passes it:
// empty is "api", as for a request with no identity.
func inputApiOwner(owner string) string {
	if owner == "" {
		return ApiOwnerApi
	}
	return owner
}
