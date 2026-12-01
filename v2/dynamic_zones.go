/*
 * Copyright (c) 2025 Johan Stenstam, johani@johani.org
 *
 * Dynamic zone persistence support for catalog zones and catalog member zones
 */

package tdns

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
	"gopkg.in/yaml.v3"

	core "github.com/johanix/tdns/v2/core"
)

// WriteDynamicZoneFile writes a zone file to the dynamic zones directory using atomic writes
// Returns the full path to the written file, or an error
func (zd *ZoneData) WriteDynamicZoneFile(zoneDirectory string) (string, error) {
	if zoneDirectory == "" {
		return "", fmt.Errorf("zone directory is required")
	}

	// Ensure zone directory exists
	if err := os.MkdirAll(zoneDirectory, 0755); err != nil {
		return "", fmt.Errorf("failed to create zone directory %s: %v", zoneDirectory, err)
	}

	// Generate zone file name: {zonedirectory}/{zone-name}.zone
	// Remove trailing dot from zone name for filename
	zoneFileName := fmt.Sprintf("%s.zone", strings.TrimSuffix(zd.ZoneName, "."))
	zoneFilePath := filepath.Join(zoneDirectory, zoneFileName)

	// Create temp file in the same directory for atomic write
	tempFile, err := os.CreateTemp(zoneDirectory, fmt.Sprintf(".%s.tmp", zoneFileName))
	if err != nil {
		return "", fmt.Errorf("failed to create temp file: %v", err)
	}
	tempFilePath := tempFile.Name()

	// Write zone data to temp file. The signals of the pass's it puts in the
	// file stay in the record until noteZoneFileWritten has followed it
	// (holdSignalsWritten).
	snap, release := zd.holdSignalsWritten()
	defer release()
	_, err = zd.writeSnapshotToFile(tempFile, snap)
	if err == nil && testHookZoneFileWriting != nil {
		testHookZoneFileWriting()
	}
	if err != nil {
		tempFile.Close()
		os.Remove(tempFilePath) // Clean up temp file on error
		return "", fmt.Errorf("failed to write zone data to temp file: %v", err)
	}

	// Sync the contents before the rename puts them in place, then close the
	// temp file (WriteZoneToFile flushes but doesn't close).
	if err := tempFile.Sync(); err != nil {
		tempFile.Close()
		os.Remove(tempFilePath)
		return "", fmt.Errorf("failed to sync temp file: %v", err)
	}
	if err := tempFile.Close(); err != nil {
		os.Remove(tempFilePath)
		return "", fmt.Errorf("failed to close temp file: %v", err)
	}

	// Atomic rename: temp file -> final file. What the record of the
	// transport signal pass keeps for the zone file follows it, in the order
	// of the renames (zoneFileMu), and only when it is the file the zone
	// loads: a zone whose Zonefile names another keeps loading that one,
	// which this write left as it was. The rename is on disk once the
	// directory is synced; until then a crash can bring back the file it
	// replaced, whose signal the record keeps too (noteZoneFileWritten), and
	// the write reports the failed sync (CodeRabbit on #1145).
	zd.zoneFileMu.Lock()
	// Nor a file for a zone that has left Zones (errZoneFileOfRemovedZone).
	if zd.removed.Load() {
		zd.zoneFileMu.Unlock()
		os.Remove(tempFilePath)
		return "", fmt.Errorf("writing %s: zone %s: %w", zoneFilePath, zd.ZoneName, errZoneFileOfRemovedZone)
	}
	if err := os.Rename(tempFilePath, zoneFilePath); err != nil {
		zd.zoneFileMu.Unlock()
		os.Remove(tempFilePath) // Clean up temp file on error
		return "", fmt.Errorf("failed to rename temp file to final file: %v", err)
	}
	if testHookZoneFileRenamed != nil {
		testHookZoneFileRenamed()
	}
	syncErr := syncZoneDirectory(zoneDirectory)
	if zd.loadsZoneFile(zoneFilePath) {
		zd.noteZoneFileWritten(snap, syncErr == nil)
	}
	zd.zoneFileMu.Unlock()
	if syncErr != nil {
		return zoneFilePath, fmt.Errorf("syncing %s after renaming %s into place: %v", zoneDirectory, zoneFilePath, syncErr)
	}

	lg.Info("wrote zone file", "zone", zd.ZoneName, "path", zoneFilePath)
	return zoneFilePath, nil
}

// syncZoneDirectory syncs dir, so that a rename into it is on disk.
func syncZoneDirectory(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	if err := d.Sync(); err != nil {
		d.Close()
		return err
	}
	return d.Close()
}

// loadsZoneFile reports whether the zone loads the file WriteDynamicZoneFile
// has just renamed into place at path (persistedZoneFilePath): zd.Zonefile
// when set names that very file, however the two paths name it (through a
// symlinked directory, say), and the path WriteDynamicZoneFile derives when
// Zonefile is not set. Called after the rename, under zoneFileMu, so the
// file at path is the one written (CodeRabbit on #1145).
func (zd *ZoneData) loadsZoneFile(path string) bool {
	if zd.Zonefile == "" {
		return true
	}
	loads, err := os.Stat(zd.Zonefile)
	if err != nil {
		return false
	}
	wrote, err := os.Stat(path)
	return err == nil && os.SameFile(loads, wrote)
}

// GetDynamicZoneFilePath returns the expected file path for a dynamic zone file
// This is useful for checking if a file exists before attempting to load it
func GetDynamicZoneFilePath(zoneName, zoneDirectory string) string {
	zoneFileName := fmt.Sprintf("%s.zone", strings.TrimSuffix(zoneName, "."))
	return filepath.Join(zoneDirectory, zoneFileName)
}

// ShouldPersistZone checks if a zone should be persisted based on configuration
// Returns true if the zone should be written to disk
func (conf *Config) ShouldPersistZone(zd *ZoneData) bool {
	// Check if dynamiczones is configured
	if conf.DynamicZones.ZoneDirectory == "" {
		return false
	}

	// A zone the config file defines is the config file's. Writing it into
	// the dynamic config as well would make it outlive its removal from the
	// config file: the next boot would load it back as a dynamic zone.
	if zd.fromStaticConfig.Load() {
		return false
	}

	// Check zone type and storage setting
	if zd.Options[OptCatalogZone] {
		// Catalog zone
		return conf.DynamicZones.CatalogZones.Storage == "persistent" && conf.DynamicZones.CatalogZones.Allowed
	}

	if zd.Options[OptAutomaticZone] {
		// Catalog member zone (auto-configured)
		return conf.DynamicZones.CatalogMembers.Storage == "persistent" && conf.DynamicZones.CatalogMembers.Allowed
	}

	if zd.Options[OptApiManagedZone] {
		// API-managed zone (zone add/delete/modify); the allowed: gate is
		// per zone type since the dynamic-primary extension
		return conf.DynamicZones.Dynamic.Storage == "persistent" && conf.DynamicZones.Dynamic.Allows(zd.ZoneType)
	}

	return false
}

// LoadDynamicZoneFiles loads dynamic zones from the dynamic config file on startup
// This should be called after ParseZones() but before engines start
// It loads zones that were persisted in previous runs
func (conf *Config) LoadDynamicZoneFiles(ctx context.Context) error {
	if conf.DynamicZones.ConfigFile == "" {
		return nil // No config file configured, nothing to load
	}

	// Check if config file exists
	if _, err := os.Stat(conf.DynamicZones.ConfigFile); os.IsNotExist(err) {
		lg.Debug("dynamic config file does not exist, skipping", "path", conf.DynamicZones.ConfigFile)
		return nil
	}

	lg.Info("loading dynamic zones from config file", "path", conf.DynamicZones.ConfigFile)

	// Load dynamic config file
	cf, err := conf.loadDynamicConfigFile()
	if err != nil {
		// The file exists but is unreadable (corrupt). Don't crash — but mark the
		// config broken so writeDynamicConfigFile refuses to overwrite it, and run
		// with config zones only until the operator repairs it and restarts.
		// (Error already logged in loadDynamicConfigFile.)
		dynamicConfigMutex.Lock()
		dynamicConfigBroken = true
		dynamicConfigMutex.Unlock()
		lg.Error("dynamic config unreadable: blocking dynamic-config writes until repaired and restarted (running with config zones only)", "path", conf.DynamicZones.ConfigFile)
		return nil
	}

	loadedCount := 0
	skippedCount := 0
	// needsRepersist triggers a single rewrite of the dynamic config after the
	// load. It is set when a legacy store token is normalized (in the loop) or
	// when the legacy keys: block is migrated out (just below). Because
	// writeDynamicConfigFile writes zones only, that one rewrite also strips the
	// migrated keys: block from the file.
	needsRepersist := false

	// One-shot migration: legacy dynamic-zones YAML keys: → TsigKeystore (§13).
	// On success, flag a re-persist so the now-migrated keys: block is dropped
	// from the file and the migration stops re-running on every start.
	if cf.Keys != nil && len(cf.Keys.Tsig) > 0 {
		if err := conf.migrateDynamicConfigTsigKeys(cf); err != nil {
			lg.Error("dynamic TSIG key migration failed; keys block retained for retry on next start", "err", err)
			return fmt.Errorf("dynamic TSIG key migration: %w", err)
		}
		needsRepersist = true
	}

	for i, zconf := range cf.Zones {
		zoneName := zconf.Name
		lg.Info("LoadDynamicZoneFiles: processing dynamic zone entry", "zone", zoneName, "entry", i+1, "of", len(cf.Zones))

		// Check if zone already exists (from main config or already loaded)
		if _, exists := Zones.Get(zoneName); exists {
			lg.Info("LoadDynamicZoneFiles: zone already present (e.g. static config); skipping dynamic entry", "zone", zoneName)
			skippedCount++
			continue
		}

		// Parse zone type
		var zoneType ZoneType
		switch strings.ToLower(zconf.Type) {
		case "primary":
			zoneType = Primary
		case "secondary":
			zoneType = Secondary
		default:
			lg.Warn("invalid zone type, skipping", "zone", zoneName, "type", zconf.Type)
			skippedCount++
			continue
		}

		// Parse zone store (tolerant: parseZoneStore also accepts the legacy
		// display tokens MapZone/XfrZone (and the deprecated "slice" alias) the
		// daemon used to persist).
		// If the on-disk token isn't already canonical, normalize it in the
		// parsed config and flag a one-shot re-persist after the load.
		zoneStore := parseZoneStore(zconf.Store)
		if raw := strings.TrimSpace(zconf.Store); raw != "" {
			if canonical := zoneStoreConfigToken(zoneStore); raw != canonical {
				lg.Info("normalizing legacy zone store token in dynamic config", "zone", zoneName, "from", raw, "to", canonical)
				cf.Zones[i].Store = canonical
				needsRepersist = true
			}
		}

		// Parse options
		options := make(map[ZoneOption]bool)
		for _, optStr := range zconf.OptionsStrs {
			if opt, ok := StringToZoneOption[optStr]; ok {
				options[opt] = true
			}
		}
		// Re-derive the internal markers from their persisted fields — they are
		// not serialized as options (B5a). Without this, a reloaded managed zone
		// loses its marker on restart and degrades to looking static (the latent
		// catalog bug this fix also closes).
		if zconf.SourceCatalog != "" {
			options[OptAutomaticZone] = true
		}
		if zconf.ApiManaged {
			options[OptApiManagedZone] = true
		}
		// The API owner the entry records. A catalog member records none:
		// it follows its catalog zone, whatever its entry says.
		apiOwner := ""
		if zconf.SourceCatalog == "" {
			var oerr error
			if apiOwner, oerr = dynamicApiOwner(zconf.ApiOwner); oerr != nil {
				lg.Error("dynamic zone: invalid api-owner, read as api", "zone", zoneName, "err", oerr)
			}
		}

		// Dynamic PRIMARY with a template: re-expand the template and
		// re-activate the update policy through the same shared helper the
		// add path uses (prepareDynamicPrimary) — persisted fields win over
		// the template by gap-fill, and the update policy is deliberately NOT
		// persisted (it re-derives from the template; one source of truth).
		// A hand-authored template-less primary entry keeps the generic path
		// below, unchanged. On error the zone is registered in ERROR state
		// (visible in zone list) rather than silently skipped — §5: missing/
		// broken template ⇒ ERROR state.
		if zoneType == Primary && zconf.Template != "" {
			spec, perr := conf.prepareDynamicPrimary(zconf, nil, false)
			if perr != nil {
				lg.Error("dynamic primary: config invalid, zone in error state", "zone", zoneName, "template", zconf.Template, "err", perr)
				zd := &ZoneData{
					ZoneName:      core.CanonicalizeName(zoneName),
					ZoneType:      Primary,
					ZoneStore:     MapZone,
					Zonefile:      zconf.Zonefile,
					Template:      zconf.Template,
					InlineTsigKey: zconf.InlineTsigKey,
					Logger:        log.Default(),
					Options:       options,
					Status:        ZoneStatusPending,
					Data:          core.NewNameMap[OwnerData](),
					KeyDB:         conf.Internal.KeyDB,
				}
				// An entry from before the template owned the outbound
				// settings keeps them, as persisted, until it can be
				// expanded: they are the only record of the key its
				// downstreams were bound to. The shell never loads, so it
				// serves and notifies nothing from them.
				if zconf.InlineTsigKey == "" && hasTemplateOwned(&zconf) {
					zd.Notify = zconf.Notify
					zd.AllowNotify = zconf.AllowNotify
					zd.Downstreams = zconf.Downstreams
					zd.DownstreamAuth = zconf.DownstreamAuth
					zd.keepPersistedOutbound = true
				}
				// Kept, so that the next rewrite of the dynamic config does
				// not lose it.
				zd.setApiOwner(apiOwner)
				// no-refresh-hooks: an error-state shell registered only to
				// carry the ConfigError. It never refreshes, so a hook would
				// have nothing to run on.
				Zones.Set(zoneName, zd)
				zd.SetError(ConfigError, "dynamic primary: %v", perr)
				skippedCount++
				continue
			}
			specOptions := spec.Options
			// Re-derive the internal marker (B5a) onto the freshly parsed set.
			if zconf.ApiManaged {
				specOptions[OptApiManagedZone] = true
			}
			// An entry written before the template owned the outbound
			// settings: rewrite it once in the current form (template name
			// and inline key, no outbound lists).
			if spec.LegacyEntry {
				lg.Info("dynamic primary: outbound settings now follow the template; re-persisting the entry without them", "zone", zoneName, "template", zconf.Template, "inline_key", spec.InlineTsigKey)
				clearTemplateOwned(&cf.Zones[i])
				cf.Zones[i].InlineTsigKey = spec.InlineTsigKey
				needsRepersist = true
			}
			retries, retryInterval := zoneNotifyRetrySettings(zoneName, &spec.Zconf)
			// As for static zones (ParseZones) and the generic path below: a
			// tls-dane downstream while DNSSEC validation is not enforced is
			// accepted, but logged loudly at every load. A primary zone has no
			// upstream primaries, so only its downstreams are checked.
			conf.daneDownstreamWarnings(lg, zoneName, spec.Zconf.DownstreamAuth, spec.Zconf.Downstreams)
			zr := ZoneRefresher{
				Name:             zoneName,
				Force:            true, // load from file on startup
				ZoneType:         Primary,
				ZoneStore:        MapZone,
				Zonefile:         spec.Zconf.Zonefile,
				Template:         zconf.Template,
				InlineTsigKey:    spec.InlineTsigKey,
				ApiOwner:         apiOwner,
				PublishCadence:   spec.PublishCadence,
				Notify:           spec.Zconf.Notify,
				AllowNotify:      spec.Zconf.AllowNotify,
				Downstreams:      spec.Zconf.Downstreams,
				DownstreamAuth:   spec.Zconf.DownstreamAuth,
				ConfigUpdate:     true, // config-bearing (persisted dynamic zone)
				Options:          specOptions,
				UpdatePolicy:     spec.Policy,
				UpdatePolicySet:  true,
				DelegationPolicy: spec.DelegationPolicy,
				DnssecPolicy:     spec.Zconf.DnssecPolicy,

				OutboundSoaSerial:   spec.Zconf.OutboundSoaSerial,
				TransferSrc:         spec.Zconf.TransferSrc,
				NotifyRetries:       retries,
				NotifyRetryInterval: retryInterval,
			}
			select {
			case conf.Internal.RefreshZoneCh <- zr:
				loadedCount++
				lg.Info("LoadDynamicZoneFiles: enqueued dynamic primary for refresh", "zone", zoneName, "template", zconf.Template, "zonefile", spec.Zconf.Zonefile)
			case <-ctx.Done():
				lg.Warn("LoadDynamicZoneFiles: context cancelled while enqueueing dynamic zone", "zone", zoneName)
				return ctx.Err()
			}
			continue
		}

		// Log what we're loading
		if options[OptCatalogZone] {
			lg.Debug("enqueuing catalog zone for refresh", "zone", zoneName, "type", zconf.Type)
		} else if options[OptAutomaticZone] {
			lg.Debug("enqueuing auto-configured zone for refresh", "zone", zoneName, "type", zconf.Type, "catalog", zconf.SourceCatalog)
		} else {
			lg.Debug("enqueuing zone for refresh", "zone", zoneName, "type", zconf.Type)
		}

		// Re-resolve the persisted as-written primaries (hostnames -> addresses)
		// on every load. Zero resolved is logged and still enqueued so the zone
		// is created and visible (it surfaces a refresh error rather than
		// silently vanishing); partial is logged and served from the rest.
		res := resolvePrimaries(ctx, conf.Internal.ImrEngine, zconf.Primaries)
		if zoneType == Secondary && len(res.Resolved) == 0 {
			lg.Error("dynamic zone: no primary resolved to an address (enqueuing anyway, will surface as refresh error)", "zone", zoneName, "unresolved", res.Unresolved)
		} else if len(res.Unresolved) > 0 || len(res.KeyCollisions) > 0 {
			lg.Warn("dynamic zone: some primaries unavailable, serving from the rest", "zone", zoneName, "unresolved", res.Unresolved, "key_collisions", res.KeyCollisions, "serving", len(res.Resolved))
		}

		// A template-driven secondary: the template owns the outbound
		// settings, so whatever the entry carries for them is replaced by
		// the expansion. A template that does not expand leaves the zone
		// without them (no transfers out, no NOTIFYs) and with a
		// TemplateWarning; the zone itself still loads and serves.
		var templateWarning string
		templated := zoneType == Secondary && zconf.Template != "" && zconf.ApiManaged
		var outbound templateOutbound
		if templated {
			if hasTemplateOwned(&zconf) {
				clearTemplateOwned(&cf.Zones[i])
				needsRepersist = true
			}
			out, terr := conf.prepareSecondaryTemplate(zoneName, zconf.Template, false, inboundKeys(zconf.Primaries, ""))
			if terr != nil {
				lg.Error("dynamic secondary: template did not expand; loading the zone without its outbound settings", "zone", zoneName, "template", zconf.Template, "err", terr)
				templateWarning = fmt.Sprintf("template %q: %v; loaded without the template's outbound settings (no transfers out, no NOTIFYs)", zconf.Template, terr)
			} else {
				outbound = out
			}
			zconf.Notify, zconf.AllowNotify = outbound.Notify, outbound.AllowNotify
			zconf.Downstreams, zconf.DownstreamAuth = outbound.Downstreams, outbound.DownstreamAuth
		}

		// Validate the persisted ACLs before installing them (ParseZones validates
		// the config path; this load path must too). A malformed prefix never
		// matches, so an unvalidated typo in a BLOCKED entry would be silently
		// skipped while a broader allow still grants access. Quarantine the zone.
		if err := ValidateACL(zconf.AllowNotify, conf.tsigKeyDefined); err != nil {
			lg.Error("dynamic zone: invalid allow-notify ACL, skipping zone", "zone", zoneName, "err", err)
			skippedCount++
			continue
		}
		if err := ValidateACL(zconf.Downstreams, conf.tsigKeyDefined); err != nil {
			lg.Error("dynamic zone: invalid downstreams ACL, skipping zone", "zone", zoneName, "err", err)
			skippedCount++
			continue
		}
		// The static config path validates the per-zone downstream-auth ladder
		// and normalizes each primary's XoT fields; the dynamic load path must
		// too, or a persisted "DoT"/malformed peer downgrades to plaintext and a
		// persisted downstream-auth: [tls-pkix] is dropped (fail-open).
		if err := validateDownstreamAuth(zconf.DownstreamAuth); err != nil {
			lg.Error("dynamic zone: invalid downstream-auth, skipping zone", "zone", zoneName, "err", err)
			skippedCount++
			continue
		}
		if err := validatePrimariesXoT(zconf.Primaries); err != nil {
			lg.Error("dynamic zone: invalid primary XoT config, skipping zone", "zone", zoneName, "err", err)
			skippedCount++
			continue
		}
		// As for static zones (ParseZones): DANE while DNSSEC validation is
		// not enforced is accepted, but logged loudly at every load.
		conf.danePrimaryWarnings(lg, zoneName, zconf.Primaries)
		conf.daneDownstreamWarnings(lg, zoneName, zconf.DownstreamAuth, zconf.Downstreams)

		dpol, derr := bindDelegationPolicy(&zconf)
		if derr != nil {
			lg.Error("dynamic zone: unknown delegationpolicy, skipping zone", "zone", zoneName, "err", derr)
			skippedCount++
			continue
		}

		// Create ZoneRefresher and enqueue to RefreshEngine (same as ParseZones does)
		retries, retryInterval := zoneNotifyRetrySettings(zoneName, &zconf)
		if templated {
			retries, retryInterval = outbound.NotifyRetries, outbound.NotifyRetryInterval
		}
		zr := ZoneRefresher{
			Name:             zoneName,
			Force:            true, // Force refresh on startup to load from disk
			ZoneType:         zoneType,
			PrimariesConf:    clonePeerConfs(zconf.Primaries),
			Primaries:        res.Resolved,
			ZoneStore:        zoneStore,
			Notify:           zconf.Notify,
			AllowNotify:      zconf.AllowNotify,
			Downstreams:      zconf.Downstreams,
			DownstreamAuth:   zconf.DownstreamAuth,
			ConfigUpdate:     true, // config-bearing (persisted dynamic zone)
			Zonefile:         zconf.Zonefile,
			Options:          options,
			DelegationPolicy: dpol,

			OutboundSoaSerial:   zconf.OutboundSoaSerial,
			TransferSrc:         zconf.TransferSrc,
			NotifyRetries:       retries,
			NotifyRetryInterval: retryInterval,

			Template:        zconf.Template,
			TemplateWarning: templateWarning,
			ApiOwner:        apiOwner,
			SourceCatalog:   zconf.SourceCatalog,
		}

		// Blocking send, exactly like the static-zone enqueue in ParseZones.
		// LoadDynamicZoneFiles runs after the RefreshEngine is started (see
		// StartAuth/StartAgent), so the engine drains the channel and this send
		// completes — a zone is never silently dropped. Only ctx cancellation
		// (shutdown) aborts the enqueue.
		select {
		case conf.Internal.RefreshZoneCh <- zr:
			loadedCount++
			lg.Info("LoadDynamicZoneFiles: enqueued dynamic zone for refresh", "zone", zoneName, "type", zoneType, "resolved_primaries", len(res.Resolved))
		case <-ctx.Done():
			lg.Warn("LoadDynamicZoneFiles: context cancelled while enqueueing dynamic zone", "zone", zoneName)
			return ctx.Err()
		}
	}

	lg.Info("dynamic zone loading complete", "loaded", loadedCount, "skipped", skippedCount)

	// Self-heal: if a legacy store token was normalized (e.g. a daemon-written
	// "MapZone") or the legacy keys: block was migrated out, rewrite the whole
	// dynamic config once, in canonical form. The warning never recurs, the
	// migrated keys: block is dropped, and the operator never has to hand-edit
	// the file. One write for the entire load, not one per zone.
	// writeDynamicConfigFile is mutex-guarded, atomic, and refuses to write a
	// config that was broken at startup. A failure here is non-fatal: the zones
	// loaded fine; only the on-disk normalization didn't happen this pass.
	if needsRepersist {
		if wrote, err := conf.repersistDynamicConfig(cf); err != nil {
			lg.Warn("could not re-persist dynamic config in canonical form; will retry on next load or zone change", "err", err)
		} else if wrote {
			lg.Info("re-persisted dynamic config in canonical form (normalized legacy store tokens and/or stripped migrated keys: block)")
		} else {
			lg.Info("dynamic config not re-persisted at load: a later write already put it in canonical form")
		}
	}
	return nil
}

// DynamicConfigFile represents the structure of the dynamic zones config file.
type DynamicConfigFile struct {
	Zones []ZoneConf `yaml:"zones"`
	// Keys is read for one-shot migration only (§13); new writes omit the block.
	Keys *KeyConf `yaml:"keys,omitempty"`
	// readAfterWrites is dynamicConfigWrites when the file was read
	// (loadDynamicConfigFile); repersistDynamicConfig compares it.
	readAfterWrites uint64
}

// repersistDynamicConfig writes cf, the dynamic config as the load read it
// (normalized, the legacy keys: block migrated out), back in canonical
// form, unless the file was written by anyone else since it was read. The
// API serves while the zones load, so a zone add, delete or setowner can
// write the file in between; writing cf would put back what that write
// replaced. A write from the live zones is canonical and has no keys:
// block, so skipping loses nothing. A write it makes itself moves cf's
// mark on, so the load's next rewrite of cf (normalization after the
// migration) still goes ahead. It reports whether it wrote.
func (conf *Config) repersistDynamicConfig(cf *DynamicConfigFile) (bool, error) {
	dynamicConfigMutex.Lock()
	defer dynamicConfigMutex.Unlock()
	if dynamicConfigWrites != cf.readAfterWrites {
		return false, nil
	}
	if err := conf.writeDynamicConfigFileLocked(cf.Zones); err != nil {
		if errors.Is(err, errDynamicConfigNotSynced) {
			// In place, only not synced: the load's own write, which
			// its later normalization may follow.
			cf.readAfterWrites = dynamicConfigWrites
		}
		return true, err
	}
	cf.readAfterWrites = dynamicConfigWrites
	return true, nil
}

var (
	// dynamicConfigMutex protects concurrent access to the dynamic config file
	// Used by both loadDynamicConfigFile() and writeDynamicConfigFile() to prevent
	// race conditions and ensure consistency between read/write operations
	dynamicConfigMutex sync.Mutex
	// dynamicConfigWrites counts the writes of the dynamic config file
	// (under dynamicConfigMutex), so that a write prepared from an earlier
	// read can tell that the file has moved on (repersistDynamicConfig).
	dynamicConfigWrites uint64
	// dynamicConfigBroken is set (under dynamicConfigMutex) when the dynamic config
	// file could not be parsed at startup. While set, writeDynamicConfigFile refuses
	// to write, so an unreadable file is never overwritten with the (incomplete)
	// in-memory state. Cleared only by a restart with a readable file.
	dynamicConfigBroken bool
)

// zoneDataToZoneConf converts a ZoneData to ZoneConf for serialization
func zoneDataToZoneConf(zd *ZoneData, zoneDirectory string) ZoneConf {
	// Zone file path: the zone's actual file when it has one (a template-
	// expanded primary's file may live outside zonedirectory:), else the
	// canonical <zonedirectory>/<zone>.zone derivation. For pre-existing
	// dynamic-zone classes the two coincide, so this is behavior-neutral.
	zoneFilePath := zd.Zonefile
	if zoneFilePath == "" {
		zoneFileName := fmt.Sprintf("%s.zone", strings.TrimSuffix(zd.ZoneName, "."))
		zoneFilePath = filepath.Join(zoneDirectory, zoneFileName)
	}

	// Convert options to strings. Serialize the AS-CONFIGURED set, not the
	// effective one: this file is REGENERATED from live state on every
	// successful refresh of a persistable dynamic zone, so writing the
	// post-normalization set would permanently delete the operator's
	// origination options from their own config — after which the warning
	// clears and the misconfiguration becomes invisible, silently "fixed" by
	// destroying the evidence.
	optionsStrs := make([]string, 0)
	for opt, enabled := range zd.asConfiguredOptions() {
		if enabled {
			if optStr, ok := ZoneOptionToString[opt]; ok {
				// Skip internal options that shouldn't be in config.
				// OptAutomaticZone is re-derived on reload from SourceCatalog;
				// OptApiManagedZone is re-derived from the ApiManaged bool — both
				// are internal markers, not config options.
				if opt != OptDirty && opt != OptFrozen && opt != OptAutomaticZone && opt != OptApiManagedZone {
					optionsStrs = append(optionsStrs, optStr)
				}
			}
		}
	}
	sort.Strings(optionsStrs) // Sort for consistent output

	// Determine store string: the CANONICAL config token (map/slice/xfr), not
	// the ZoneStoreToString display form ("MapZone") which the reader rejects.
	storeStr := zoneStoreConfigToken(zd.ZoneStore)

	// Determine type string
	typeStr := ZoneTypeToString[zd.ZoneType]
	if typeStr == "" {
		typeStr = "secondary" // Default
	}

	zconf := ZoneConf{
		Name:              zd.ZoneName,
		Zonefile:          zoneFilePath,
		Type:              typeStr,
		Store:             storeStr,
		OutboundSoaSerial: zd.OutboundSoaSerial,
		TransferSrc:       zd.TransferSrc,
		Primaries:         clonePeerConfs(zd.PrimariesConf),
		Notify:            zd.Notify,
		AllowNotify:       zd.AllowNotify,
		Downstreams:       zd.Downstreams,
		DownstreamAuth:    zd.DownstreamAuth,
		OptionsStrs:       optionsStrs,
		Template:          zd.Template,
		SourceCatalog:     zd.SourceCatalog,
		ApiManaged:        zd.Options[OptApiManagedZone],
		// The owner the zone records, not its effective one: a catalog
		// member records none, so that it follows its catalog zone.
		ApiOwner: zd.recordedApiOwner(),
		// Note: We don't serialize Frozen, Dirty, Error, ErrorType, ErrorMsg, RefreshCount
		// as these are runtime state, not configuration
	}
	if zd.DelegationPolicy != nil {
		zconf.DelegationPolicy = zd.DelegationPolicy.Name
	}

	// A template-driven API zone: the template owns the outbound settings,
	// so they are not persisted -- boot and reload re-expand them, which is
	// what lets a template change reach the zone. The inline key a primary's
	// keyless downstreams are bound to is persisted in their place. (An
	// error-state shell of an entry from before this rule keeps what it was
	// loaded with; see keepPersistedOutbound.)
	if zd.Template != "" && zd.Options[OptApiManagedZone] && !zd.keepPersistedOutbound {
		clearTemplateOwned(&zconf)
		zconf.InlineTsigKey = zd.InlineTsigKey
	}

	return zconf
}

// loadDynamicConfigFile loads the dynamic config file and returns the zone configs
// Thread-safe: protected by dynamicConfigMutex to prevent races with writeDynamicConfigFile
func (conf *Config) loadDynamicConfigFile() (*DynamicConfigFile, error) {
	if conf.DynamicZones.ConfigFile == "" {
		return nil, fmt.Errorf("dynamic config file path not configured")
	}

	// Acquire lock to prevent concurrent read/write operations
	// While atomic renames protect against partial reads, this ensures
	// consistency with write operations and prevents TOCTOU issues
	dynamicConfigMutex.Lock()
	defer dynamicConfigMutex.Unlock()

	// Check if file exists
	if _, err := os.Stat(conf.DynamicZones.ConfigFile); os.IsNotExist(err) {
		lg.Debug("dynamic config file does not exist, starting with empty config", "path", conf.DynamicZones.ConfigFile)
		return &DynamicConfigFile{readAfterWrites: dynamicConfigWrites}, nil
	}

	// Read file
	data, err := os.ReadFile(conf.DynamicZones.ConfigFile)
	if err != nil {
		return nil, fmt.Errorf("failed to read dynamic config file %s: %v", conf.DynamicZones.ConfigFile, err)
	}

	// Try to parse YAML. A corrupt file must NOT be treated as empty: doing so
	// makes startup forget every persisted zone/key, and the next dynamic write
	// would then overwrite the file with that empty state — permanent data loss.
	// Surface the error; the caller blocks dynamic-config writes until it's fixed.
	var configFile DynamicConfigFile
	if err := yaml.Unmarshal(data, &configFile); err != nil {
		lg.Error("dynamic config file is corrupt; refusing to treat it as empty", "path", conf.DynamicZones.ConfigFile, "err", err)
		return nil, fmt.Errorf("dynamic config file %s is corrupt: %w", conf.DynamicZones.ConfigFile, err)
	}

	lg.Info("loaded zones from dynamic config file", "count", len(configFile.Zones), "path", conf.DynamicZones.ConfigFile)
	configFile.readAfterWrites = dynamicConfigWrites
	return &configFile, nil
}

// writeDynamicConfigFile writes the dynamic config file with atomic writes.
func (conf *Config) writeDynamicConfigFile(zones []ZoneConf) error {
	dynamicConfigMutex.Lock()
	defer dynamicConfigMutex.Unlock()
	return conf.writeDynamicConfigFileLocked(zones)
}

// writeDynamicConfigFileLocked is writeDynamicConfigFile for a caller that
// holds dynamicConfigMutex.
func (conf *Config) writeDynamicConfigFileLocked(zones []ZoneConf) error {
	if conf.DynamicZones.ConfigFile == "" {
		return fmt.Errorf("dynamic config file path not configured")
	}

	// Refuse to write if the file was unreadable at startup: the in-memory state is
	// incomplete (it never loaded the persisted zones/keys), so writing now would
	// clobber the file. Operator must repair/remove it and restart.
	if dynamicConfigBroken {
		return fmt.Errorf("refusing to write dynamic config: %s was corrupt at startup; repair or remove it and restart (avoids clobbering persisted zones/keys)", conf.DynamicZones.ConfigFile)
	}

	// Create config file structure
	configFile := DynamicConfigFile{
		Zones: zones,
	}

	// Marshal to YAML
	data, err := yaml.Marshal(&configFile)
	if err != nil {
		return fmt.Errorf("failed to marshal dynamic config: %v", err)
	}

	// Add warning comment at the top
	warningComment := `# WARNING: This file is automatically maintained by tdns.
# Manual edits may be overwritten without warning when the server is running.
# Edits made while the server is stopped will be accepted, but may be overwritten
# on the next server operation that modifies this file.

`
	finalData := []byte(warningComment)
	finalData = append(finalData, data...)

	// Create temp file in same directory for atomic write
	configDir := filepath.Dir(conf.DynamicZones.ConfigFile)
	configFileName := filepath.Base(conf.DynamicZones.ConfigFile)
	tempFile, err := os.CreateTemp(configDir, fmt.Sprintf(".%s.tmp", configFileName))
	if err != nil {
		return fmt.Errorf("failed to create temp file: %v", err)
	}
	tempFilePath := tempFile.Name()

	// Write data to temp file
	_, err = tempFile.Write(finalData)
	if err != nil {
		tempFile.Close()
		os.Remove(tempFilePath)
		return fmt.Errorf("failed to write temp file: %v", err)
	}

	// Durable before the rename, and the rename durable before this returns:
	// a zone delete deletes the zone's keys once this succeeds, and a crash
	// that brought the old entry back would bring the zone back without them.
	if err := tempFile.Sync(); err != nil {
		tempFile.Close()
		os.Remove(tempFilePath)
		return fmt.Errorf("failed to sync temp file: %v", err)
	}

	// Close temp file before rename
	if err := tempFile.Close(); err != nil {
		os.Remove(tempFilePath)
		return fmt.Errorf("failed to close temp file: %v", err)
	}

	// Atomic rename: temp file -> final file
	if err := os.Rename(tempFilePath, conf.DynamicZones.ConfigFile); err != nil {
		os.Remove(tempFilePath)
		return fmt.Errorf("failed to rename temp file to final file: %v", err)
	}
	// From here on the new file is in place: a failure is not one of the
	// rewrite, only of its durability (errDynamicConfigNotSynced). The
	// rewrite counts as a write either way, so that the load's rewrite
	// never puts an older snapshot over it (repersistDynamicConfig).
	dynamicConfigWrites++
	if err := syncDynamicConfigDir(configDir); err != nil {
		return fmt.Errorf("%w: syncing %s after renaming %s into place: %v", errDynamicConfigNotSynced, configDir, conf.DynamicZones.ConfigFile, err)
	}

	lg.Info("wrote dynamic config file", "path", conf.DynamicZones.ConfigFile, "zones", len(zones))
	return nil
}

// errDynamicConfigNotSynced marks a failure of writeDynamicConfigFile that
// came after the new file was renamed into place: the rewrite has taken
// effect, and only whether it survives a crash is in doubt.
var errDynamicConfigNotSynced = errors.New("the new dynamic config file is in place, but could not be synced to disk")

// syncDynamicConfigDir syncs the dynamic config file's directory after the
// rename; a test replaces it to make the sync fail.
var syncDynamicConfigDir = syncZoneDirectory

// dynamicConfigRewriteFailed is what an add or a modify makes of err from
// its rewrite of the dynamic config: err when the rewrite did not take
// effect, and the add or modify is rolled back as before; nil when it did,
// and the add or modify stands. A rewrite that failed only to sync the
// directory after the rename (errDynamicConfigNotSynced) took effect: the
// file in place names the new zone and its TSIG key, and rolling them back
// would leave it naming a zone and a key that are gone. That failure is
// logged instead. Should a crash lose the rewrite, the zone is gone after
// the restart, as if the add or modify had failed, and an inline TSIG key
// it added stays in the keystore, unused.
//
// A delete does not use this: a crash before the sync could bring the old
// entry back, and the delete deletes the zone's keys only once the rewrite
// is durable (RemoveDynamicZone).
func dynamicConfigRewriteFailed(op, zone string, err error) error {
	if errors.Is(err, errDynamicConfigNotSynced) {
		lg.Error(op+": the dynamic config names the zone, but may not survive a crash", "zone", zone, "error", err)
		return nil
	}
	return err
}

// getDynamicZonesFromZonesMap collects all dynamic zones from the Zones map
func (conf *Config) getDynamicZonesFromZonesMap() []ZoneConf {
	var dynamicZones []ZoneConf

	for zoneName := range Zones.IterBuffered() {
		zd := zoneName.Val
		if zd == nil {
			continue
		}

		// Check if this zone should be persisted
		if !conf.ShouldPersistZone(zd) {
			continue
		}

		// Convert to ZoneConf
		zconf := zoneDataToZoneConf(zd, conf.DynamicZones.ZoneDirectory)
		dynamicZones = append(dynamicZones, zconf)
	}

	// Sort by zone name for consistent output
	sort.Slice(dynamicZones, func(i, j int) bool {
		return dynamicZones[i].Name < dynamicZones[j].Name
	})

	return dynamicZones
}

// WriteDynamicConfigFile writes the current dynamic zones to the config file
// This should be called whenever a dynamic zone is created, updated, or deleted
func (conf *Config) WriteDynamicConfigFile() error {
	if conf.DynamicZones.ConfigFile == "" {
		return nil // No config file configured, nothing to write
	}

	// The snapshot is taken under the lock the write holds, so a write can
	// never put back a snapshot older than one already written (a zone
	// setowner that persisted in between would be lost on disk, and a zone
	// delete that persisted in between, and then deleted the zone's keys,
	// would see the zone come back on restart without them). Collecting
	// it takes no zone lock.
	if testHookDynamicConfigWriteLocking != nil {
		testHookDynamicConfigWriteLocking()
	}
	dynamicConfigMutex.Lock()
	defer dynamicConfigMutex.Unlock()
	return conf.writeDynamicConfigFileLocked(conf.getDynamicZonesFromZonesMap())
}

// testHookDynamicConfigWriteLocking, when set, runs in WriteDynamicConfigFile
// just before it takes dynamicConfigMutex.
var testHookDynamicConfigWriteLocking func()

// AddDynamicZoneToConfig adds or updates a zone in the dynamic config file
func (conf *Config) AddDynamicZoneToConfig(zd *ZoneData) error {
	if conf.DynamicZones.ConfigFile == "" {
		return nil // No config file configured, nothing to do
	}

	if !conf.ShouldPersistZone(zd) {
		return nil // Zone should not be persisted
	}

	// Simply rewrite the entire file (simpler than trying to update individual entries)
	return conf.WriteDynamicConfigFile()
}

// addDynamicZoneToConfigLocked is AddDynamicZoneToConfig for a caller that
// holds dynamicConfigMutex: zone setowner (persistApiOwner), which writes zd
// with the API owner owner before zd has it. The snapshot is the zones as
// they are, with owner as zd's.
func (conf *Config) addDynamicZoneToConfigLocked(zd *ZoneData, owner string) error {
	if conf.DynamicZones.ConfigFile == "" {
		return nil // No config file configured, nothing to do
	}
	if !conf.ShouldPersistZone(zd) {
		return nil // Zone should not be persisted
	}
	zones := conf.getDynamicZonesFromZonesMap()
	for i := range zones {
		if zones[i].Name == zd.ZoneName {
			zones[i].ApiOwner = owner
		}
	}
	if testHookApiOwnerWriting != nil {
		testHookApiOwnerWriting(zd, zones)
	}
	return conf.writeDynamicConfigFileLocked(zones)
}

// testHookApiOwnerWriting, when set, runs in a zone setowner's write of the
// dynamic config, under dynamicConfigMutex, with the zones it writes.
var testHookApiOwnerWriting func(zd *ZoneData, zones []ZoneConf)

// RemoveDynamicZoneFromConfig removes a zone from the dynamic config file
func (conf *Config) RemoveDynamicZoneFromConfig(zoneName string) error {
	if conf.DynamicZones.ConfigFile == "" {
		return nil // No config file configured, nothing to do
	}

	// Simply rewrite the entire file (simpler than trying to remove individual entries)
	return conf.WriteDynamicConfigFile()
}

// CheckDynamicConfigFileIncluded checks whether the dynamic config file is
// pulled in via include: in the main config — and warns if it IS. Dynamic
// zones are loaded at startup by LoadDynamicZoneFiles (which re-derives the
// ApiManaged/SourceCatalog markers and, for template primaries, re-expands the
// template); including the file additionally routes them through ParseZones,
// which loses the markers, and the zones degrade to looking static. Returns
// true if included.
//
// The warning used to carry a second reason: that the include merge overrode
// list-valued keys, so a dynamic file carrying zones: clobbered the zones: of
// every other config file. That is no longer the whole story — an include can
// now ask to merge instead — but it does not make the situation better. A
// bare include still replaces, which is the old clobber; and one that asks to
// merge keeps both sets while still stripping the dynamic zones of their
// markers, which trades a loud failure for a quiet one. Either way the answer
// is the same: do not include this file.
//
// (Historical note: this check used to warn in the opposite direction, from
// before LoadDynamicZoneFiles owned the boot path.)
func (conf *Config) CheckDynamicConfigFileIncluded(includedFiles []string) bool {
	if conf.DynamicZones.ConfigFile == "" {
		return false // No config file configured, nothing to check
	}

	configFileAbs := filepath.Clean(conf.DynamicZones.ConfigFile)

	// Check if the config file is in the included files list
	for _, includedFile := range includedFiles {
		includedFileAbs := filepath.Clean(includedFile)
		if configFileAbs == includedFileAbs {
			lg.Warn("dynamiczones.configfile is listed in include:; remove it — dynamic zones load at startup on their own, and routing them through the include path drops their API-managed/catalog markers so they degrade to looking static. Merging the include does not help: it keeps both zone sets and still strips the markers", "path", conf.DynamicZones.ConfigFile)
			return true
		}
	}
	return false
}

// DynamicZoneInput carries the parameters for the shared add/modify cores. There
// is no Store field: dynamic zones are always MapZone (enforced in the cores).
type DynamicZoneInput struct {
	Name      string
	Type      ZoneType
	Primaries []PeerConf
	// Template names the operator-blessed config template the zone is
	// expanded from; the template must carry dynamiczones: true (gate 2). On
	// an API add with no template, dynamiczones.dynamic.default-template for
	// the zone type applies. A primary takes its whole configuration from it
	// and cannot be added without one; a secondary takes only the outbound
	// side (dynamic_template.go). On modify, empty keeps the zone's template.
	Template string
	// ClearTemplate (modify only) removes the zone's template, and with it
	// the outbound settings the template gave the zone.
	ClearTemplate bool
	Options       map[ZoneOption]bool
	// Inline TSIG key (API/CLI add/modify). When TsigName is set it is validated
	// and upserted into the keys: store, then applied to every keyless primary
	// (NOKEY/empty). The secret is persisted with the zone (the dynamic config
	// file's keys: block), so an API-created TSIG secondary survives a restart.
	// TsigAlgo defaults to hmac-sha256 when empty.
	TsigName   string
	TsigSecret string
	TsigAlgo   string
	// TransferSrc is the per-zone outbound-transfer source address. Optional;
	// empty inherits authengine.transfer-src. On modify, nil means "leave as is"
	// and a non-nil empty slice means "clear" -- the two are distinguishable
	// because the caller built this struct, so the distinction is honest here
	// in a way a JSON round-trip alone would not be.
	TransferSrc []string
	// ApiOwner is the caller's API owner (CallerApiOwner): the owner an
	// add gives the zone, and the owner of an inline TSIG key that an add
	// or a modify puts into the keystore. A modify never changes the zone's
	// owner; `zone setowner` does. Empty is "api".
	ApiOwner string
	// AppClient is the application client the request runs for
	// (AppClientOf), "" for every other caller. A modify then acts only on
	// the client's own zone, an add is refused while keys of an earlier
	// zone of the name remain, and a primary's TSIG key must be the
	// client's own or the inline one (api_app.go).
	AppClient string
}

// stageInlineTsigKey validates an inline TSIG key supplied with an add/modify
// request and points every keyless primary (NOKEY/empty) at it, WITHOUT touching
// the live key store. It returns the staged key to be committed only after the
// request fully succeeds (commitStagedTsigKey), so a rejected add/modify never
// installs or rotates a live key. Returns (nil, nil) when no inline key was given.
func (conf *Config) stageInlineTsigKey(in *DynamicZoneInput) (*TsigDetails, error) {
	if in.TsigName == "" {
		return nil, nil
	}
	algo := in.TsigAlgo
	if algo == "" {
		algo = "hmac-sha256"
	}
	if err := validateTsigKeySpec(in.TsigName, algo, in.TsigSecret); err != nil {
		return nil, err
	}
	if existing, ok := conf.Internal.TsigKeyStore.Get(in.TsigName); ok {
		if existing.Secret != in.TsigSecret ||
			dns.CanonicalName(existing.Algorithm) != dns.CanonicalName(algo) {
			return nil, fmt.Errorf("tsig key %q already exists with a different secret/algorithm (use keystore tsig add --force or a dual-key rotation)", in.TsigName)
		}
	}
	for i := range in.Primaries {
		if in.Primaries[i].Key == "" || in.Primaries[i].Key == NOKEY {
			in.Primaries[i].Key = in.TsigName
		}
	}
	return &TsigDetails{Name: in.TsigName, Algorithm: algo, Secret: in.TsigSecret}, nil
}

// commitStagedTsigKey adds a staged inline key via the keystore when absent, or
// no-ops when an identical key already exists. A differing secret/algorithm is
// rejected (create-if-absent; §7). Returns rollback to undo a newly inserted key.
// A new key gets owner, the caller's API owner; an identical existing key keeps
// the owner it has, so that a caller cannot take over a key by naming it.
func (conf *Config) commitStagedTsigKey(staged *TsigDetails, owner string) (rollback func(), err error) {
	if staged == nil {
		return func() {}, nil
	}
	if existing, ok := conf.Internal.TsigKeyStore.Get(staged.Name); ok {
		if existing.Secret != staged.Secret ||
			dns.CanonicalName(existing.Algorithm) != dns.CanonicalName(staged.Algorithm) {
			return func() {}, fmt.Errorf("tsig key %q already exists with a different secret/algorithm", staged.Name)
		}
		return func() {}, nil
	}
	kdb := conf.Internal.KeyDB
	if kdb == nil {
		conf.Internal.TsigKeyStore.Add(*staged)
		return func() { conf.Internal.TsigKeyStore.Delete(staged.Name) }, nil
	}
	resp, err := kdb.TsigKeyMgmt(conf, nil, KeystorePost{
		SubCommand:    "add",
		TsigKeyname:   staged.Name,
		TsigAlgorithm: staged.Algorithm,
		TsigSecret:    staged.Secret,
		Owner:         inputApiOwner(owner),
		Creator:       "inline-zone",
	})
	if err != nil {
		return func() {}, err
	}
	if err := ApplyTsigCacheDelta(conf.Internal.TsigKeyStore, kdb, resp.TsigCacheDelta); err != nil {
		return func() {}, err
	}
	if resp.TsigCacheDelta == nil {
		return func() {}, nil
	}
	return func() {
		delResp, delErr := kdb.TsigKeyMgmt(conf, nil, KeystorePost{
			SubCommand: "delete", TsigKeyname: staged.Name,
		})
		if delErr != nil {
			lg.Warn("inline TSIG rollback delete failed", "key", staged.Name, "err", delErr)
			return
		}
		_ = ApplyTsigCacheDelta(conf.Internal.TsigKeyStore, kdb, delResp.TsigCacheDelta)
	}, nil
}

// ProvisionDynamicZone is the shared *add* core, called by both the catalog
// auto-configure path and the new zone-add API/CLI. It registers + persists +
// enqueues a refresh, then returns immediately — it does NOT wait for the AXFR
// (the caller polls ZoneConf.Provisioning for state). fromAPI gates the
// dynamiczones.dynamic.allowed check and the OptApiManagedZone marker: the
// catalog path has its own members config and is not API-managed.
func (conf *Config) ProvisionDynamicZone(ctx context.Context, in DynamicZoneInput, fromAPI bool) (string, error) {
	name := dns.Fqdn(in.Name)

	// API/CLI callers are gated by dynamiczones.dynamic.allowed — a list of
	// zone types since the dynamic-primary extension (defaults to deny-all).
	// The catalog path is gated by its own members config, not this.
	if fromAPI && !conf.DynamicZones.Dynamic.Allows(in.Type) {
		return "", fmt.Errorf("dynamic %s zone provisioning via API is not allowed (add %q to dynamiczones.dynamic.allowed)",
			ZoneTypeToString[in.Type], ZoneTypeToString[in.Type])
	}

	// The operator's default template for the zone type, when the request
	// names none. Resolved here and persisted with the zone, so a later
	// change of the default does not move zones added under the old one.
	if fromAPI && in.Template == "" {
		in.Template = conf.DynamicZones.Dynamic.DefaultTemplateFor(in.Type)
	}

	// The API creates secondary zones (transfer-provisioned) and primary
	// zones (template-provisioned; a template is REQUIRED for primaries —
	// the operator curates the policy space, the API caller picks a point
	// in it). Anything else is rejected.
	switch in.Type {
	case Secondary:
	case Primary:
		if fromAPI && in.Template == "" {
			return "", fmt.Errorf("zone add for a primary zone requires a template (operator-blessed with dynamiczones: true; or set dynamiczones.dynamic.default-template.primary)")
		}
	default:
		return "", fmt.Errorf("zone add supports primary and secondary zones only (got %s)", ZoneTypeToString[in.Type])
	}

	// Same check the config file gets. Without it the API is the one way in
	// that could still land an unusable value, and the failure would be the
	// silent one transfer-src exists to prevent: transfers going out unbound
	// from a zone whose config says otherwise.
	if err := ValidateTransferSrc(fmt.Sprintf("zone %s: transfer-src", name), in.TransferSrc); err != nil {
		return "", err
	}

	if _, err := dns.IsDomainName(name); !err {
		return "", fmt.Errorf("invalid zone name %q", in.Name)
	}
	// dns.IsDomainName is deliberately liberal (DNS is 8-bit) and accepts
	// path separators. Zone names feed file paths — the template's %s-pattern
	// zonefile and the <zonedirectory>/<zone>.zone derivation — so a name
	// like "evil/zone" would create and later delete files in a caller-chosen
	// subdirectory. Reject explicitly, for both zone types.
	if strings.ContainsAny(name, `/\`) {
		return "", fmt.Errorf("invalid zone name %q (path separators are not allowed)", in.Name)
	}
	if _, exists := Zones.Get(name); exists {
		return "", fmt.Errorf("zone %s already exists", name)
	}

	// Primary zones take the template-constrained path (dynamic_primary.go).
	if in.Type == Primary {
		return conf.provisionDynamicPrimary(ctx, in, fromAPI)
	}

	// Before the check that the keys exist, so that an application client
	// gets one answer for a key it does not own and for one that is not
	// there at all; and before staging compares an inline key's secret
	// with an existing key's (inlineTsigKeyOf).
	if err := conf.appTsigKeyRefusal(in.AppClient, name, in.Primaries, inlineTsigKeyOf(&in)); err != nil {
		return "", err
	}

	// Stage an inline TSIG key (tsig_name/secret/algo) and apply it to keyless
	// primaries. Staging only validates + rewrites; the key is committed to the
	// live store later (after persistence), so a rejected add installs nothing.
	staged, serr := conf.stageInlineTsigKey(&in)
	if serr != nil {
		return "", fmt.Errorf("zone %s: %w", name, serr)
	}

	// Validate every primary's key: NOKEY (no TSIG), a name defined in the keys:
	// store, or the staged inline key. An unknown name is rejected.
	if in.Type == Secondary {
		if len(in.Primaries) == 0 {
			return "", fmt.Errorf("secondary zone %s requires at least one primary", name)
		}
		// Validate EVERY entry (not just the first), matching ParseZones — a
		// later empty/keyless entry must not be persisted as an invalid upstream.
		for _, p := range in.Primaries {
			if p.Addr == "" {
				return "", fmt.Errorf("secondary zone %s has a primary with no address", name)
			}
			if p.Key == "" {
				return "", fmt.Errorf("secondary zone %s primary %q has no key (use NOKEY for no TSIG)", name, p.Addr)
			}
			if !conf.tsigKeyAcceptable(p.Key, staged) {
				return "", fmt.Errorf("unknown primary key %q (define it in keys.tsig or keystore tsig, or use NOKEY for no TSIG)", p.Key)
			}
		}
		// Normalize + validate each primary's XoT fields (the static path's
		// per-primary validatePeerXoT) so an API primary with transport "DoT"
		// or a malformed pin/ca-file is rejected here, not silently downgraded
		// to plaintext at transfer time.
		if err := validatePrimariesXoT(in.Primaries); err != nil {
			return "", fmt.Errorf("zone %s: %v", name, err)
		}
	}

	options := in.Options
	if options == nil {
		options = map[ZoneOption]bool{}
	}
	if fromAPI {
		options[OptApiManagedZone] = true
	}
	// Normalize here, at the option-finalization site, rather than relying on
	// the RefreshEngine merge that happens later: the zone is registered and
	// persisted below, so without this it would be live (and written to the
	// dynamic config) carrying origination options it may not act on, with no
	// ConfigWarning, until the async refresh caught up.
	normOptions, normSerial, suppressedOptions, normMsg := normalizeOptionsForRole(
		Globals.App.Type, in.Type, options, "")
	options = normOptions
	_ = normSerial // no per-zone serial mode on the API add path (no knob)

	// Resolve hostname primaries to addresses via the IMR at add time (not only
	// on the next restart). Zero resolved on a secondary -> reject the add.
	res := resolvePrimaries(ctx, conf.Internal.ImrEngine, in.Primaries)
	if in.Type == Secondary && len(res.Resolved) == 0 {
		return "", fmt.Errorf("zone %s: no primary resolved to an address (unresolved: %v)", name, res.Unresolved)
	}
	primariesConf := clonePeerConfs(in.Primaries)
	upstreams := res.Resolved

	// A template gives the zone its outbound settings: downstreams, NOTIFY
	// targets and the rest (dynamic_template.go). Nothing else comes from
	// it, so the primaries, key and options above stay the caller's. From
	// the expansion until the zone is in Zones, templateApplyMu keeps a
	// reload's re-expansion from landing in between.
	if testHookAddLocking != nil {
		testHookAddLocking()
	}
	templateApplyMu.Lock()
	defer templateApplyMu.Unlock()
	if err := conf.appAddRefusal(in.AppClient, name); err != nil {
		return "", err
	}
	// Again under the lock: another application's add may have
	// registered the inline key since the check above (appTsigKeyRefusal).
	if err := conf.appTsigKeyRefusal(in.AppClient, name, in.Primaries, staged); err != nil {
		return "", err
	}
	var outbound templateOutbound
	if in.Template != "" {
		stagedName := ""
		if staged != nil {
			stagedName = staged.Name
		}
		out, terr := conf.prepareSecondaryTemplate(name, in.Template, fromAPI, inboundKeys(in.Primaries, stagedName))
		if terr != nil {
			return "", fmt.Errorf("zone %s: %w", name, terr)
		}
		outbound = out
	}

	// Store is always map for dynamic zones — single chokepoint for the map-only
	// rule (also covers the catalog re-point).
	zd := &ZoneData{
		ZoneName:      core.CanonicalizeName(name),
		ZoneType:      in.Type,
		ZoneStore:     MapZone,
		PrimariesConf: primariesConf,
		Upstreams:     upstreams,
		Logger:        log.Default(),
		Options:       options,
		Status:        ZoneStatusPending,
		Data:          core.NewNameMap[OwnerData](),
		KeyDB:         conf.Internal.KeyDB,
		// Set HERE, not only on the ZoneRefresher below. AddDynamicZoneToConfig
		// persists from the live Zones map, and it runs before the refresh is
		// processed -- so without this the zone is written to the dynamic config
		// file with no transfer-src, and a restart in that window loses the
		// setting silently. The modify path already carries it onto its newZd
		// for the same reason.
		TransferSrc: in.TransferSrc,
		Template:    in.Template,

		SuppressedOptions: suppressedOptions,
	}
	// Before Zones.Set and the persist below, which writes it.
	zd.setApiOwner(inputApiOwner(in.ApiOwner))
	zd.setOutboundLocked(outbound) // zd is still private to this goroutine

	// A persisted copy is adopted at the first bind
	// (adoptPersistedCopyAtFirstBind): one that this add did not write is
	// refused to an application client (appZoneFileRefusal).
	if err := appZoneFileRefusal(in.AppClient, name, zd.persistedZoneFilePath(conf)); err != nil {
		return "", err
	}

	// Commit the staged inline key just before registration/persistence (so the
	// persisted keys: block includes it), then register and persist. On persist
	// failure, roll back BOTH the registration and the key so a failed add leaves
	// no live-but-unpersisted zone and no orphaned live key.
	rollbackKey, cerr := conf.commitStagedTsigKey(staged, in.ApiOwner)
	if cerr != nil {
		return "", fmt.Errorf("zone %s: %w", name, cerr)
	}
	// Before Zones.Set, while the zone is still private to this goroutine:
	// an API-created zone is entitled to the same hooks as a configured one
	// (#500).
	zd.registerStandardRefreshHooks(conf.Internal.DelegationSyncQ)
	// And to the delegation sync setup a configured zone gets at first load
	// (#1151). This zone first loads through an ordinary refresh.
	zd.registerZoneSyncSetup(conf.Internal.DelegationSyncQ)

	Zones.Set(name, zd)
	if err := dynamicConfigRewriteFailed("zone add", name, conf.AddDynamicZoneToConfig(zd)); err != nil {
		zd.stopPublisher()
		zd.leaveZones(name)
		rollbackKey()
		return "", fmt.Errorf("failed to persist dynamic zone %s: %w", name, err)
	}

	// The normalization warning only now that the zone is registered and
	// persisted: SetError registers a zone that is not in Zones yet
	// (republishLocked), and one set before a refusal above, or before a
	// failed key commit, left a zone that was never persisted or served,
	// and whose name a retry found taken.
	if normMsg != "" {
		lg.Warn("zone option normalization", "zone", name, "detail", normMsg)
		zd.SetError(ConfigWarning, "%s", normMsg)
	}

	// Partial resolution: the zone is served from the addresses that resolved,
	// with a visibility-only ConfigWarning naming the rest.
	if len(res.Unresolved) > 0 || len(res.KeyCollisions) > 0 {
		zd.SetError(ConfigWarning, "serving from %d resolved upstream(s) of %d configured primaries (unresolved: %v, key-collisions: %v)", len(res.Resolved), len(in.Primaries), res.Unresolved, res.KeyCollisions)
	}

	// Enqueue the initial transfer — fire-and-forget (no Wait, no Response). If
	// enqueue fails (channel full / context cancelled), the zone is registered
	// and persisted but no refresh is scheduled — it would be stuck in pending
	// with no AXFR. Surface that rather than reporting success; the zone is
	// reachable via list-dynamic and the operator can retry modify/delete.
	zr := ZoneRefresher{
		Name:          name,
		ZoneType:      in.Type,
		PrimariesConf: primariesConf,
		Primaries:     upstreams,
		ZoneStore:     MapZone,
		Options:       options,
		TransferSrc:   in.TransferSrc,
		Template:      in.Template,
	}
	if err := conf.enqueueRefresh(ctx, zr); err != nil {
		return "", fmt.Errorf("zone %s registered but failed to schedule initial transfer: %w", name, err)
	}

	if in.Template != "" {
		return fmt.Sprintf("zone %s provisioning (outbound settings from template %s); poll list-dynamic for state", name, in.Template), nil
	}
	return fmt.Sprintf("zone %s provisioning; poll list-dynamic for state", name), nil
}

// enqueueRefresh sends a ZoneRefresher to the refresh engine, returning an error
// if the send cannot complete (context cancelled or the channel stays full past
// the timeout) instead of silently dropping the request.
func (conf *Config) enqueueRefresh(ctx context.Context, zr ZoneRefresher) error {
	select {
	case conf.Internal.RefreshZoneCh <- zr:
		return nil
	case <-ctx.Done():
		return fmt.Errorf("context cancelled while enqueuing refresh for %s: %w", zr.Name, ctx.Err())
	case <-time.After(5 * time.Second):
		return fmt.Errorf("timeout enqueuing refresh for %s (refresh channel full)", zr.Name)
	}
}

// testHookSignalRecordTaken, when set, runs in RemoveDynamicZone once the
// KeyDB's record of what the transport signal pass stored has been taken,
// while the zone is still served. A test runs a release there, in the
// window a real one can run in.
var testHookSignalRecordTaken func()

// testHookRemovalLocking, when set, runs in RemoveDynamicZone right before it
// takes templateApplyMu. Tests only.
var testHookRemovalLocking func()

// testHookAddLocking, when set, runs in a zone add (ProvisionDynamicZone,
// provisionDynamicPrimary) after its first check of an application's TSIG
// keys and right before it takes templateApplyMu. Tests only.
var testHookAddLocking func()

// testHookLeaveZonesLocking, when set, runs in leaveZones under zd.mu, right
// before it takes zoneFileMu. Tests only.
var testHookLeaveZonesLocking func()

// leaveZones takes zd out of Zones for good (zd.removed): a refresh or
// anything else that still holds zd and changes its errors later must not
// put it back (republishLocked). Under zd.mu, which republishLocked holds
// from reading the flag to its Zones.Set: an error change made before this
// is undone by the removal, and one made after sees the flag. The caller
// must not hold zd.mu; Zones takes no ZoneData's lock.
//
// And under zoneFileMu, which a write of the zone's file holds from reading
// the flag to its rename (errZoneFileOfRemovedZone): a write that renames
// after this sees the flag, so a delete that removes the file after this
// does not see it come back. Lock order: zd.mu, then zoneFileMu, as
// noteZoneFileAdopted takes them; nothing under zoneFileMu takes zd.mu.
func (zd *ZoneData) leaveZones(name string) {
	zd.mu.Lock()
	defer zd.mu.Unlock()
	if testHookLeaveZonesLocking != nil {
		testHookLeaveZonesLocking()
	}
	zd.zoneFileMu.Lock()
	defer zd.zoneFileMu.Unlock()
	Zones.Remove(name)
	zd.removed.Store(true)
}

// errZoneFileOfRemovedZone: a ZoneData that has left Zones for good
// (zd.removed), deleted or replaced, writes no zone file. Its path is the
// file of the zone served under its name now, or of none: a write that
// renamed after a delete would put back the file the delete removed, which
// a later add of the name then loads, and one after a re-add or a modify
// would put the old zone's content over the new zone's file. Checked under
// zoneFileMu, under which the mark is made (leaveZones, swapZoneData), so a
// write that passed the check has renamed before the mark.
var errZoneFileOfRemovedZone = errors.New("the zone was deleted or replaced; its zone file is left alone")

// swapZoneData puts in in Zones under name in place of out, and marks out
// as gone (zd.removed) and in as not. ModifyDynamicZone swaps its
// replacement in, and the old ZoneData back in when the rewrite of the
// dynamic config fails. A refresh that captured out sets or clears an
// error when it ends, and must not put out back over in: it would then
// outlive a delete of in (republishLocked).
//
// Each mark is made under that ZoneData's zd.mu, which republishLocked
// holds from reading the mark to its Zones.Set. out's is made with in
// already in Zones, so a republish of out made before is overwritten here
// and one made after sees the mark. The two locks are never held together.
// The caller must hold neither. out's mark is made under its zoneFileMu
// too, as leaveZones makes it: in's file is the one out would write.
func swapZoneData(name string, out, in *ZoneData) {
	in.mu.Lock()
	in.removed.Store(false)
	in.mu.Unlock()

	out.mu.Lock()
	defer out.mu.Unlock()
	out.zoneFileMu.Lock()
	defer out.zoneFileMu.Unlock()
	// no-refresh-hooks: in carries its hooks already, registered on a
	// replacement before the swap, or on the ZoneData put back.
	Zones.Set(name, in)
	out.removed.Store(true)
}

// RemoveDynamicZone is the shared *delete* core. It refuses to delete a static
// or catalog-managed zone (guard on OptApiManagedZone), bumps the zone's
// generation counter so any in-flight refresh self-aborts at its pre-persist
// guard (B5b), removes it from the live map and the persisted config, and
// best-effort removes the persisted zone file.
//
// The name is canonicalised first: the KeyDB rows and the zone file are kept
// under the zone's canonical name, and a delete given the name in another
// case would leave them behind.
//
// It holds templateApplyMu for the whole removal, as an add holds it until
// the zone is in Zones: an add of the same name waits until the removal is
// done, so the removal cannot drop records of the zone that add creates. The
// record of what the transport-signal pass stored goes first, before
// anything else is removed, and after the zone's own pass is retired, so
// that no pass of the zone records anything after it. When the KeyDB cannot
// drop it, nothing is removed and the delete fails: a zone created later
// under the same name would take records that match the old record for the
// pass's own (CodeRabbit on #1118). When the dynamic config cannot be
// rewritten afterwards, the zone comes back on restart, from a zone file
// that can hold the signal the pass stored, so the record is put back: the
// pass would take that signal for the operator's without it.
//
// The zone's DNSSEC and SIG(0) keys go last, unless keepKeys is set
// (removeZoneKeys): only once the zone is out of the dynamic config, since a
// zone that comes back on restart needs them, and still under
// templateApplyMu, so an add of the same name cannot mint keys that this
// delete then takes. A failure there leaves the zone deleted and is
// reported in the returned ZoneRemoval, not as an error. So is a rewrite
// that took effect but could not be synced to disk (NotSynced): the keys
// are then kept, since a crash could still bring the zone back.
func (conf *Config) RemoveDynamicZone(name string, keepKeys bool) (*ZoneRemoval, error) {
	return conf.RemoveDynamicZoneFor("", name, keepKeys)
}

// RemoveDynamicZoneFor is RemoveDynamicZone for the application client app
// ("" for any other caller): the zone it resolves, under the same lock as
// the removal, must be the client's own (appZoneRefusal), and the keys go
// with it.
func (conf *Config) RemoveDynamicZoneFor(app, name string, keepKeys bool) (*ZoneRemoval, error) {
	name = core.CanonicalizeName(dns.Fqdn(name))
	if app != "" && keepKeys {
		return nil, errKeepKeysForApp
	}
	if testHookRemovalLocking != nil {
		testHookRemovalLocking()
	}
	templateApplyMu.Lock()
	defer templateApplyMu.Unlock()
	zd, exists := Zones.Get(name)
	if err := appZoneRefusal(app, name, zd); err != nil {
		return nil, err
	}
	if !exists {
		return nil, fmt.Errorf("zone %s not found", name)
	}
	if !zd.Options[OptApiManagedZone] {
		return nil, fmt.Errorf("zone %s is not API-managed and cannot be deleted here", name)
	}

	// No SIG(0) rollover of the zone runs during the delete, and none starts
	// (beginZoneDelete). A rollover running now refuses the delete before
	// anything is touched, with --keep-keys too: once it has a new key it
	// cannot be undone until the parent has answered, and taking the keys
	// meanwhile could leave the parent trusting a key whose private half is
	// gone. It is not waited for, as its UPDATEs can take network timeouts.
	// The claim is never waited for, so it has no place in the lock order:
	// it is taken under templateApplyMu, before zd.mu and the rollover lock,
	// and held until the delete returns. Claimed in the keystore a rollover
	// of the zone claims it in, the ZoneData's (conf's for a dynamic zone).
	claimKDB := zd.KeyDB
	if claimKDB == nil {
		claimKDB = conf.Internal.KeyDB
	}
	if claimKDB != nil {
		release, err := claimKDB.beginZoneDelete(name)
		if err != nil {
			return nil, err
		}
		defer release()
	}

	// The zone's pass, if one is running, finishes before this (it holds
	// zd.mu throughout), and one that starts later does nothing.
	zd.mu.Lock()
	zd.signalPassRetired = true
	zd.mu.Unlock()
	var signalRecord []TransportSignalStoredRow
	if conf.Internal.KeyDB != nil {
		var err error
		if signalRecord, err = conf.Internal.KeyDB.TakeTransportSignalStored(name); err != nil {
			zd.mu.Lock()
			zd.signalPassRetired = false
			zd.mu.Unlock()
			return nil, fmt.Errorf("zone %s not deleted: the KeyDB could not drop the record of what the transport signal pass stored, which a zone added later under this name would inherit; nothing was removed, run the delete again: %w", name, err)
		}
	}
	if testHookSignalRecordTaken != nil {
		testHookSignalRecordTaken()
	}

	// Withdraw anything published at an RFC 9615 signal name on this zone's
	// behalf (WithdrawSignalPublicationsForZone). Before Zones.Remove, not
	// because the ledger needs the zone -- it is keyed by name -- but because
	// the zone can be its own TARGET: an at-ns bootstrap for an in-bailiwick
	// nameserver puts the _sig0key inside this very zone, and the withdrawal
	// resolves the target through the registry. After the removal there would
	// be no target to write to.
	WithdrawSignalPublicationsForZone(conf.Internal.KeyDB, name)

	stopZonePublisher(name)
	zd.leaveZones(name)
	// Bump generation AFTER removing from the map so any refresh goroutine that
	// snapshotted the old generation fails the pre-persist guard (B5b) and does
	// not resurrect the files we are about to remove.
	zd.generation.Add(1)

	// Persist the removal. RemoveDynamicZoneFromConfig rewrites the whole file
	// from the live Zones map, so it MUST run after Zones.Remove (otherwise the
	// zone would be re-written back in). If the rewrite fails, surface it: the
	// zone is gone from memory but the stale config entry would resurrect it on
	// restart — that's a failed delete, not a success.
	if err := conf.RemoveDynamicZoneFromConfig(name); err != nil {
		rerr := conf.Internal.KeyDB.RestoreTransportSignalStored(name, signalRecord)
		// The rewrite took effect, and only a crash before its sync could
		// bring the old file back (errDynamicConfigNotSynced). The zone is
		// out of Zones and out of the file, so a retry finds no zone to
		// delete: it is reported as a removal, with how to finish once the
		// disk is fine. Kept until the removal is on disk, as for a failed
		// rewrite, is what the zone a crash brings back needs: its keys, its
		// zone file, and the record of what the transport signal pass stored
		// in that file. The record describes that file and nothing else, so
		// it stays with it: a later add of the name that loads the file as
		// it is needs it as much, and one that writes a new file finds only
		// the signals the pass would store there itself.
		//
		// The refresh confirmation is not kept: it goes as on the synced
		// path (dropZoneRefreshState). A zone a crash brings back then has
		// no stamp, which is the ordinary no-record case: its expire budget
		// restarts from the load (restoreRefreshStateAtFirstBind), as after
		// an upgrade. Kept, the stamp would pass to a later add of the name
		// that loads the kept zone file: the serial matches, and a stamp
		// past expire takes that zone dark from its first bind.
		if errors.Is(err, errDynamicConfigNotSynced) {
			conf.dropZoneRefreshState(name)
			// The file in place no longer names the zone, so the signal-name
			// orphan sweep must stop counting it as configured, as below.
			confMu.RLock()
			staticZoneNames := conf.staticZoneNames()
			confMu.RUnlock()
			conf.refreshConfiguredZoneNames(staticZoneNames)
			lg.Error("zone delete: the zone is out of the dynamic config, but the removal is not on disk; its keys were kept",
				"zone", name, "error", err)
			r := &ZoneRemoval{Zone: name, KeepKeys: keepKeys, NotSynced: err.Error(), forApp: app != ""}
			// The zone files kept, which the report says to remove with
			// the keys: one left behind is loaded by a later add of the
			// name.
			for _, f := range conf.dynamicZoneFiles(name, zd) {
				if _, serr := os.Lstat(f); !os.IsNotExist(serr) {
					r.ZoneFiles = append(r.ZoneFiles, f)
				}
			}
			if rerr != nil {
				r.NotSynced += "; the record of the transport signals its zone file holds could not be put back either: " + rerr.Error()
			}
			return r, nil
		}
		if rerr != nil {
			return nil, fmt.Errorf("zone %s removed from memory but failed to update dynamic config (will reappear on restart): %w; the record of what the transport signal pass stored could not be put back either, so after the restart the pass takes a signal it stored in the zone file for the operator's: %v", name, err, rerr)
		}
		return nil, fmt.Errorf("zone %s removed from memory but failed to update dynamic config (will reappear on restart): %w", name, err)
	}
	// The zone has now left the dynamic config file, so the signal-name orphan
	// sweep must stop counting it as configured -- otherwise a withdrawal that
	// deferred above (target zone not loaded) would never be finished by the
	// sweep. Read the static names under confMu; the rebuild itself reads the
	// dynamic config file and takes no config lock.
	confMu.RLock()
	staticZoneNames := conf.staticZoneNames()
	confMu.RUnlock()
	conf.refreshConfiguredZoneNames(staticZoneNames)

	// Best-effort remove the persisted zone files. One that stays is
	// reported (ZoneFiles): a later add of the name loads it, and an
	// application's add of the name is refused for it. An unlink is on
	// disk once the file's directory is synced: until then a crash can
	// bring the file back, which the dynamic config synced above no longer
	// names, and a later add of the name loads it. A file whose directory
	// could not be synced is reported (ZoneFilesNotSynced).
	var kept, removed []string
	for _, zoneFilePath := range conf.dynamicZoneFiles(name, zd) {
		if err := os.Remove(zoneFilePath); err != nil {
			if !os.IsNotExist(err) {
				lg.Warn("RemoveDynamicZone: failed to remove zone file", "zone", name, "path", zoneFilePath, "error", err)
				kept = append(kept, zoneFilePath)
			}
			continue
		}
		removed = append(removed, zoneFilePath)
	}
	notSynced := syncRemovedZoneFiles(name, removed)
	conf.dropZoneRefreshState(name)

	r := conf.removeZoneKeys(name, keepKeys)
	r.ZoneFiles = kept
	r.ZoneFilesNotSynced = notSynced
	r.forApp = app != ""
	return r, nil
}

// syncRemovedZoneFiles syncs the directory of each zone file a delete of
// zone removed, once per directory, so that the unlink is on disk, and
// returns the files whose directory could not be synced.
func syncRemovedZoneFiles(zone string, files []string) []string {
	errs := map[string]error{}
	var notSynced []string
	for _, f := range files {
		dir := filepath.Dir(f)
		err, done := errs[dir]
		if !done {
			err = syncRemovedZoneFileDir(dir)
			errs[dir] = err
			if err != nil {
				lg.Error("zone delete: a zone file is removed, but the removal is not on disk",
					"zone", zone, "dir", dir, "error", err)
			}
		}
		if err != nil {
			notSynced = append(notSynced, f)
		}
	}
	return notSynced
}

// syncRemovedZoneFileDir syncs a removed zone file's directory; a test
// replaces it to make the sync fail.
var syncRemovedZoneFileDir = syncZoneDirectory

// dropZoneRefreshState drops a deleted zone's refresh confirmation. Not
// housekeeping: a stamp that outlives its zone is inherited by the next zone
// created under the same name, and an already-past-expire one would take
// that zone dark from its first bind -- worse than the no-stamp case, which
// starts a fresh budget.
//
// Scoped to this table on purpose. ZoneFileState and ZoneDelta rows also
// outlive their zones today; that is pre-existing, harmless (the digest
// verdict rejects a stale row rather than replaying its journal onto an
// unrelated base), and sweeping them is its own change.
func (conf *Config) dropZoneRefreshState(name string) {
	if conf.Internal.KeyDB == nil {
		return
	}
	if err := conf.Internal.KeyDB.DeleteZoneRefreshState(name); err != nil {
		lg.Warn("RemoveDynamicZone: failed to remove refresh state", "zone", name, "error", err)
	}
}

// dynamicZoneFiles are the zone files a delete of zd removes: the persisted
// one under zonedirectory:, and the zone's actual file when it differs (a
// template-expanded primary's file lives at the template's pattern path).
// An API-managed zone is disposable by construction.
func (conf *Config) dynamicZoneFiles(name string, zd *ZoneData) []string {
	var files []string
	if conf.DynamicZones.ZoneDirectory != "" {
		files = append(files, filepath.Join(conf.DynamicZones.ZoneDirectory, name+"zone"))
	}
	if zd.Zonefile != "" && (len(files) == 0 || files[0] != zd.Zonefile) {
		files = append(files, zd.Zonefile)
	}
	return files
}

// ModifyDynamicZone is the shared *modify* core. Implemented as
// stale-old + build-new + replace (NOT in-place mutation) so the modify/refresh
// data race is gone by construction: the refresh reads the old zd.Upstreams
// without a lock, so the changed params live on a fresh ZoneData and the old one
// is only ever read by its now-doomed refresh. Scope: primary addr/key and
// options; store is fixed at map; rename is out of scope (= delete+add).
// resolveTransferSrcUpdate decides a modified zone's transfer-src from the
// stored value and what the request carried.
//
// nil means the caller said nothing: keep what the zone has. A non-nil slice
// REPLACES, including a non-nil empty one, which clears the per-zone value so
// the zone falls back to authengine.transfer-src. Collapsing those two into
// "empty means unchanged" would make a per-zone setting impossible to remove
// without deleting and re-adding the zone -- which for a secondary means
// dropping and re-pulling it.
func resolveTransferSrcUpdate(old, in []string) []string {
	if in == nil {
		return old
	}
	return in
}

func (conf *Config) ModifyDynamicZone(ctx context.Context, in DynamicZoneInput) (string, error) {
	name := dns.Fqdn(in.Name)
	// From reading the zone until its replacement is in Zones: two modifies
	// of one zone would otherwise both start from the same old ZoneData, and
	// the second would undo the first (its template, say). The same lock
	// orders a reload's template re-expansion against this (templateApplyMu).
	// Nothing called below takes it again.
	templateApplyMu.Lock()
	defer templateApplyMu.Unlock()
	oldZd, exists := Zones.Get(name)
	if err := appZoneRefusal(in.AppClient, name, oldZd); err != nil {
		return "", err
	}
	if !exists {
		return "", fmt.Errorf("zone %s not found", name)
	}
	if !oldZd.Options[OptApiManagedZone] {
		return "", fmt.Errorf("zone %s is not API-managed and cannot be modified here", name)
	}
	// v1: modify is secondary-only. Modify-for-primary has murky semantics
	// (re-expansion clobbers policy-legitimate drift; partial application is a
	// new merge concept) and every concrete use has a cleaner home.
	if oldZd.ZoneType == Primary {
		return "", fmt.Errorf("zone %s is a primary; modify is not supported for primary zones (content via DNS UPDATE, keys via the keystore API, config via delete + re-add)", name)
	}
	// Validated before anything is staged, so a bad value cannot leave the zone
	// half-modified.
	if err := ValidateTransferSrc(fmt.Sprintf("zone %s: transfer-src", name), in.TransferSrc); err != nil {
		return "", err
	}
	// Before staging compares an inline key's secret (inlineTsigKeyOf).
	if err := conf.appTsigKeyRefusal(in.AppClient, name, in.Primaries, inlineTsigKeyOf(&in)); err != nil {
		return "", err
	}
	// Stage an inline TSIG key (validate + rewrite keyless primaries) without
	// mutating the live store. The key is committed only after the modify succeeds.
	staged, serr := conf.stageInlineTsigKey(&in)
	if serr != nil {
		return "", fmt.Errorf("zone %s: %w", name, serr)
	}
	// When primaries are supplied they REPLACE the set, so every entry must be
	// complete (empty in.Primaries means "keep the old set" and skips this).
	for _, p := range in.Primaries {
		if p.Addr == "" {
			return "", fmt.Errorf("zone %s: a modified primary has no address", name)
		}
		if !conf.tsigKeyAcceptable(p.Key, staged) {
			return "", fmt.Errorf("zone %s primary %q has unknown key %q (define it in keys.tsig or keystore tsig, or use NOKEY)", name, p.Addr, p.Key)
		}
	}
	if err := validatePrimariesXoT(in.Primaries); err != nil {
		return "", fmt.Errorf("zone %s: %v", name, err)
	}

	// Resolve any new primaries up front, before mutating state, so a
	// zero-resolution modify is rejected cleanly with no side effects. When no
	// new primaries are supplied, carry the old as-written + resolved forward.
	primariesConf := oldZd.PrimariesConf
	upstreams := oldZd.Upstreams
	var modRes PrimaryResolveResult
	if len(in.Primaries) > 0 {
		modRes = resolvePrimaries(ctx, conf.Internal.ImrEngine, in.Primaries)
		if len(modRes.Resolved) == 0 {
			return "", fmt.Errorf("zone %s: no primary resolved to an address (unresolved: %v)", name, modRes.Unresolved)
		}
		primariesConf = clonePeerConfs(in.Primaries)
		upstreams = modRes.Resolved
	}

	// The template: kept unless the request names a new one or clears it.
	// Expanded before anything is mutated, so a refused template leaves the
	// zone as it was (templateApplyMu is held from the top). A newly named
	// template is gated like an add's; one the zone already has is gated like
	// at boot, and if it no longer expands the zone keeps its outbound
	// settings with a TemplateWarning rather than having an unrelated modify
	// (a key, a primary) refused over it.
	if in.ClearTemplate && in.Template != "" {
		return "", fmt.Errorf("zone %s: set a template or clear it, not both", name)
	}
	oldZd.mu.Lock()
	template := oldZd.Template
	oldZd.mu.Unlock()
	switch {
	case in.ClearTemplate:
		template = ""
	case in.Template != "":
		template = in.Template
	}
	var outbound templateOutbound
	templateWarning := ""
	if template != "" {
		stagedName := ""
		if staged != nil {
			stagedName = staged.Name
		}
		out, terr := conf.prepareSecondaryTemplate(name, template, in.Template != "", inboundKeys(primariesConf, stagedName))
		switch {
		case terr == nil:
			outbound = out
		case in.Template != "":
			return "", fmt.Errorf("zone %s: %w", name, terr)
		default:
			templateWarning = fmt.Sprintf("template %q: %v; keeping the zone's previous outbound settings", template, terr)
		}
	}

	// (1) Bump the old generation so any in-flight refresh on the captured
	// pointer self-aborts at its pre-persist guard (B5b).
	oldZd.generation.Add(1)

	// (2) Build a fresh ZoneData carrying the changed params; (3) replace.
	options := in.Options
	if options == nil {
		// Carry the old options forward into a FRESH map — newZd must not share a
		// mutable map with oldZd, or the B5 replace-not-mutate strategy breaks
		// (an in-flight refresh on oldZd and later updates on newZd would race on
		// one map guarded by two different mutexes).
		//
		// Carry the AS-CONFIGURED set, not the effective one. Copying only
		// oldZd.Options would hand the normalizer a set that has already been
		// stripped: it would find nothing to strip, return an empty suppressed
		// set, and that empty set would then overwrite the carried-forward
		// record — permanently deleting the operator's origination options from
		// the persisted config on the next rewrite. Re-normalizing the
		// as-configured set instead reproduces the same suppressed record.
		src := oldZd.asConfiguredOptions()
		options = make(map[ZoneOption]bool, len(src))
		for k, v := range src {
			options[k] = v
		}
	} else {
		options[OptApiManagedZone] = true
	}
	// Carry forward the notify list and the allow-notify / downstreams ACLs from
	// the old zone (copied under its lock into fresh slices — newZd must not share
	// mutable state with oldZd). Otherwise a TSIG-only modify, which doesn't supply
	// these, would erase persisted NOTIFY/transfer authorization policy.
	//
	// With a template the outbound settings are the template's (expanded
	// above); clearing the template clears them, since they were its.
	oldZd.mu.Lock()
	notify := append([]PeerConf(nil), oldZd.Notify...)
	allowNotify := append([]AclEntry(nil), oldZd.AllowNotify...)
	downstreams := append([]AclEntry(nil), oldZd.Downstreams...)
	downstreamAuth := append([]string(nil), oldZd.DownstreamAuth...)
	notifyRetries, notifyRetryInterval := oldZd.notifyRetries, oldZd.notifyRetryInterval
	switch {
	case template != "" && templateWarning == "":
		notify, allowNotify, downstreams, downstreamAuth = outbound.Notify, outbound.AllowNotify, outbound.Downstreams, outbound.DownstreamAuth
		notifyRetries, notifyRetryInterval = outbound.NotifyRetries, outbound.NotifyRetryInterval
	case in.ClearTemplate && oldZd.Template != "":
		notify, allowNotify, downstreams, downstreamAuth = nil, nil, nil, nil
		notifyRetries, notifyRetryInterval = nil, 0
	}
	// Same reason as the ACLs above: modify does not carry an outbound serial
	// mode (there is deliberately no API knob for it), so without this a
	// TSIG-only modify would silently reset a zone that has one to the global
	// default.
	outboundSoaSerial := oldZd.OutboundSoaSerial
	// transfer-src, unlike the outbound serial mode above, DOES have an API
	// knob, so modify has to be able to change it -- otherwise a zone whose
	// source address is wrong can only be corrected by delete + re-add, which
	// for a secondary means dropping and re-pulling the zone.
	//
	// nil and empty are deliberately different here: nil means the caller said
	// nothing and the current value is kept, empty means "clear it" and the
	// zone falls back to the global default. A caller that cannot express that
	// distinction should send nil.
	transferSrc := resolveTransferSrcUpdate(oldZd.TransferSrc, in.TransferSrc)
	// Carry the suppressed-options record across the replacement too, so the
	// as-configured view survives a modify and the operator's origination
	// options are not dropped from the persisted config by the next rewrite.
	suppressedOptions := oldZd.SuppressedOptions
	// A zone withheld stays so: its replacement has no copy yet, and the first
	// publish of one would go Ready on what the withholding kept back.
	withheld := oldZd.withheld
	oldZd.mu.Unlock()

	// Normalize the SUBMITTED options, not just the carried-forward ones.
	// Without this, `zone modify --options allow-updates` on a secondary would
	// install them live and persist them with a STALE SuppressedOptions record
	// and no ConfigWarning — re-enabling exactly what the normalizer exists to
	// strip. Recomputing here also means the suppressed set describes the
	// options actually submitted rather than whatever the previous incarnation
	// of this zone happened to carry.
	normOptions, normSerial, normSuppressed, normMsg := normalizeOptionsForRole(
		Globals.App.Type, oldZd.ZoneType, options, outboundSoaSerial)
	options = normOptions
	outboundSoaSerial = normSerial
	suppressedOptions = normSuppressed

	newZd := &ZoneData{
		ZoneName:       core.CanonicalizeName(name),
		ZoneType:       oldZd.ZoneType,
		ZoneStore:      MapZone,
		PrimariesConf:  primariesConf,
		Upstreams:      upstreams,
		Notify:         notify,
		AllowNotify:    allowNotify,
		Downstreams:    downstreams,
		DownstreamAuth: downstreamAuth,
		Logger:         log.Default(),
		Options:        options,
		Status:         ZoneStatusPending,
		Data:           core.NewNameMap[OwnerData](),
		KeyDB:          conf.Internal.KeyDB,

		OutboundSoaSerial: outboundSoaSerial,
		TransferSrc:       transferSrc,
		SuppressedOptions: suppressedOptions,
		withheld:          withheld,
		Template:          template,

		notifyRetries:       notifyRetries,
		notifyRetryInterval: notifyRetryInterval,
	}
	// The zone keeps its owner across a modify, whoever modifies it.
	newZd.apiOwner.Store(oldZd.apiOwner.Load())
	// Commit the staged inline key just before persistence so the rewritten file
	// includes it; roll it back if persistence fails.
	rollbackKey, cerr := conf.commitStagedTsigKey(staged, in.ApiOwner)
	if cerr != nil {
		return "", fmt.Errorf("zone %s: %w", name, cerr)
	}
	if normMsg != "" {
		lg.Warn("zone option normalization", "zone", name, "detail", normMsg)
		newZd.SetError(ConfigWarning, "%s", normMsg)
	}
	// The replacement carries its predecessor's config across field by field
	// but starts with EMPTY OnZone*Refresh slices, so without this a modify
	// silently strips the hooks from a zone that had them -- and modify is
	// what a reconciling caller runs routinely (#500).
	newZd.registerStandardRefreshHooks(conf.Internal.DelegationSyncQ)
	// The delegation sync setup too, for the options the zone has now, as a
	// reload does for a static zone (#1151).
	newZd.registerZoneSyncSetup(conf.Internal.DelegationSyncQ)

	// The replacement in, and oldZd marked as replaced: the refresh that
	// still holds it must not put it back when it ends (swapZoneData).
	swapZoneData(name, oldZd, newZd)

	// (4) Overwrite the persisted entry. AddDynamicZoneToConfig rewrites the
	// whole file from the live Zones map, so it MUST run after the swap (so the
	// rewrite includes the new params). On failure, fully revert the in-memory
	// modification: roll back the staged key AND restore the old zone, so the live
	// zone can't be left referencing a rolled-back key (a partially-applied modify).
	// A rewrite that took effect but was not synced stands, as the file in
	// place names newZd (dynamicConfigRewriteFailed).
	if err := dynamicConfigRewriteFailed("zone modify", name, conf.AddDynamicZoneToConfig(newZd)); err != nil {
		// Restore the old zone BEFORE rolling back the staged key: rollbackKey
		// deletes via the keystore, which refuses a referenced key, and newZd
		// (live until this swap) may reference the newly-staged key — otherwise
		// the key is left orphaned. Mirrors the add path's ordering. newZd is
		// marked as gone, as oldZd was.
		swapZoneData(name, newZd, oldZd)
		// Its delegation sync setup may have been passed over while newZd was
		// in Zones (#1151).
		oldZd.resumeOwedZoneSyncSetup()
		rollbackKey()
		return "", fmt.Errorf("zone %s failed to persist; rolled back the in-memory modification: %w", name, err)
	}
	// Partial resolution of the new primaries: served from what resolved, with
	// a visibility-only ConfigWarning naming the rest.
	if len(modRes.Unresolved) > 0 || len(modRes.KeyCollisions) > 0 {
		newZd.SetError(ConfigWarning, "serving from %d resolved upstream(s) of %d configured primaries (unresolved: %v, key-collisions: %v)", len(modRes.Resolved), len(in.Primaries), modRes.Unresolved, modRes.KeyCollisions)
	}
	if templateWarning != "" {
		lg.Warn("dynamic secondary: template did not expand on modify; keeping the zone's outbound settings", "zone", name, "detail", templateWarning)
		newZd.SetError(TemplateWarning, "%s", templateWarning)
	}
	// (5) Force a re-pull from the new upstream.
	zr := ZoneRefresher{
		Name:          name,
		ZoneType:      newZd.ZoneType,
		PrimariesConf: primariesConf,
		Primaries:     upstreams,
		ZoneStore:     MapZone,
		Options:       options,
		Force:         true,

		OutboundSoaSerial: outboundSoaSerial,
		TransferSrc:       transferSrc,
	}
	if err := conf.enqueueRefresh(ctx, zr); err != nil {
		return "", fmt.Errorf("zone %s modified but failed to schedule refresh: %w", name, err)
	}

	return fmt.Sprintf("zone %s modified; poll list-dynamic for state", name), nil
}
