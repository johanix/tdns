/*
 * Copyright (c) 2024 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package tdns

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	core "github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
)

// APICatalog handles catalog zone management operations
func APICatalog(app *AppDetails) func(w http.ResponseWriter, r *http.Request) {
	return func(w http.ResponseWriter, r *http.Request) {
		var data CatalogPost

		resp := CatalogResponse{
			Time: time.Now(),
		}

		if r.Body == http.NoBody {
			resp.Error = true
			resp.ErrorMsg = "Error: missing request body"
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			json.NewEncoder(w).Encode(resp)
			return
		}

		err := json.NewDecoder(r.Body).Decode(&data)
		if err != nil {
			resp.Error = true
			resp.ErrorMsg = fmt.Sprintf("Error decoding JSON: %v", err)
			lgApi.Warn("catalog JSON decode error", "err", err)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			json.NewEncoder(w).Encode(resp)
			return
		}

		lgApi.Debug("received /catalog request", "cmd", data.Command, "catalog", data.CatalogZone, "zone", data.Zone, "group", data.Group)

		// The check and the command under one hold of templateApplyMu,
		// which zone setowner, add, modify and delete hold too: the zones an
		// application client was checked for stay its own, and served,
		// until its command is done, and no other catalog command, a catalog
		// create or delete included, runs in between. Every caller takes it,
		// so that an operator's catalog delete or create cannot come between
		// an application's check and its change either. The reply is
		// written once it is released.
		forbidden, err := func() (forbidden bool, err error) {
			templateApplyMu.Lock()
			defer templateApplyMu.Unlock()
			if refusal := catalogAppRefusal(AppClientOf(r.Context()), data); refusal != nil {
				return true, refusal
			}

			switch data.Command {
			case "create":
				err = handleCatalogCreate(data.CatalogZone, CallerApiOwner(r.Context()), &resp)

			case "delete":
				err = handleCatalogDelete(data.CatalogZone, &resp)

			case "zone-add":
				err = handleCatalogZoneAdd(data.CatalogZone, data.Zone, data.Groups, &resp)

			case "zone-delete":
				err = handleCatalogZoneDelete(data.CatalogZone, data.Zone, &resp)

			case "zone-list":
				err = handleCatalogZoneList(data.CatalogZone, &resp)

			case "group-add":
				err = handleCatalogGroupAdd(data.CatalogZone, data.Group, &resp)

			case "group-delete":
				err = handleCatalogGroupDelete(data.CatalogZone, data.Group, &resp)

			case "group-list":
				err = handleCatalogGroupList(data.CatalogZone, &resp)

			case "zone-group-add":
				err = handleCatalogZoneGroupAdd(data.CatalogZone, data.Zone, data.Group, &resp)

			case "zone-group-delete":
				err = handleCatalogZoneGroupDelete(data.CatalogZone, data.Zone, data.Group, &resp)

			case "notify-add":
				err = handleCatalogNotifyAdd(data.CatalogZone, data.Address, &resp)

			case "notify-remove":
				err = handleCatalogNotifyRemove(data.CatalogZone, data.Address, &resp)

			case "notify-list":
				err = handleCatalogNotifyList(data.CatalogZone, &resp)

			default:
				resp.Error = true
				resp.ErrorMsg = fmt.Sprintf("Unknown command: %s", data.Command)
				lgApi.Warn("unknown catalog command", "cmd", data.Command)
			}
			return false, err
		}()
		if forbidden {
			resp.Error = true
			resp.ErrorMsg = err.Error()
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			json.NewEncoder(w).Encode(resp)
			return
		}

		if err != nil && !resp.Error {
			resp.Error = true
			resp.ErrorMsg = err.Error()
		}

		w.Header().Set("Content-Type", "application/json")
		if resp.Error {
			w.WriteHeader(http.StatusBadRequest)
		} else {
			w.WriteHeader(http.StatusOK)
		}
		json.NewEncoder(w).Encode(resp)
	}
}

// catalogAppRefusal is why the application client app may not run the
// catalog command in data, or nil when it may (app "" is no application
// client). The zones are named as the catalog handlers name them
// (dns.Fqdn) and looked up as they look them up. An empty name is left to
// the handler, which refuses it before it does anything.
func catalogAppRefusal(app string, data CatalogPost) error {
	if app == "" {
		return nil
	}
	own := func(name string) error {
		if name == "" {
			return nil
		}
		return appZoneRefusalByName(app, dns.Fqdn(name))
	}
	switch ApiAppScopeOf("/api/v1/catalog", data.Command, "") {
	case AppNewZone:
		// catalog create: the new catalog zone records the caller as its
		// owner. Checked as an application's zone add is, under
		// templateApplyMu, where a delete removes a zone's keys: a name
		// whose earlier zone left keys (zone delete --keep-keys) is
		// refused, as the new zone would inherit them by its name, and so
		// is one whose earlier catalog zone left members, which would
		// follow the new zone's owner (catalogMembersLeft). So is one
		// whose zone file is there already (appZoneFileRefusal): the
		// create writes the new zone's over it, and the file may be an
		// earlier zone's whose delete could not remove it. An
		// empty name, and one that exists, are left to the handler, which
		// refuses them as before.
		if data.CatalogZone == "" {
			return nil
		}
		name := dns.Fqdn(data.CatalogZone)
		if _, exists := Zones.Get(name); exists {
			return nil
		}
		if err := Conf.appAddRefusal(app, name); err != nil {
			return err
		}
		return appZoneFileRefusal(app, name, catalogZoneFilePath(&Conf, name))
	case AppOwnCatalog:
		if err := own(data.CatalogZone); err != nil {
			return err
		}
		// A config-file catalog zone handed to the application is still
		// not deleted over the API, as zone delete deletes no
		// config-file zone (design 4.3).
		if strings.EqualFold(strings.TrimSpace(data.Command), "delete") {
			if zd, ok := Zones.Get(dns.Fqdn(data.CatalogZone)); ok && zd.fromStaticConfig.Load() {
				return fmt.Errorf("catalog zone %s is a config-file zone and cannot be deleted over the API", dns.Fqdn(data.CatalogZone))
			}
		}
		return nil
	case AppMemberAndCatalog:
		if err := own(data.Zone); err != nil {
			return err
		}
		return own(data.CatalogZone)
	}
	return appRefusal(fmt.Sprintf("catalog %s: not available to application clients", data.Command), "")
}

// catalogZoneFilePath is the zone file that handleCatalogCreate writes for
// a new catalog zone name, or "" when it writes none: the path
// persistedZoneFilePath gives the zone it creates, which has no Zonefile.
func catalogZoneFilePath(conf *Config, name string) string {
	zd := &ZoneData{ZoneName: core.CanonicalizeName(name), Options: map[ZoneOption]bool{OptCatalogZone: true}}
	return zd.persistedZoneFilePath(conf)
}

// handleCatalogCreate creates a catalog zone over the API, recording apiOwner,
// the caller's API owner, as the zone's: its members follow it.
func handleCatalogCreate(catalogZoneName, apiOwner string, resp *CatalogResponse) error {
	if catalogZoneName == "" {
		return fmt.Errorf("catalog zone name is required")
	}

	// Validate zone name before using in RR construction
	if err := validateDNSName(catalogZoneName); err != nil {
		return fmt.Errorf("invalid catalog zone name: %v", err)
	}

	// Ensure zone name is FQDN
	catalogZoneName = dns.Fqdn(catalogZoneName)

	// Check if catalog zone already exists in Zones
	if _, exists := Zones.Get(catalogZoneName); exists {
		return fmt.Errorf("zone %s already exists", catalogZoneName)
	}

	// Everything that can fail without a zone comes first. Between the held
	// creation and the commit there is then no exit but the commit's own, which
	// cleans up: a return in that stretch would leave a registered zone holding
	// a transaction nobody commits, which fails closed at the hold's limit.
	//
	// Version TXT record: version.{catalog} IN TXT "2" (RFC 9432 requirement)
	versionOwner := fmt.Sprintf("version.%s", catalogZoneName)
	versionTxtStr := fmt.Sprintf("%s 0 IN TXT \"2\"", versionOwner)
	versionTxt, err := dns.NewRR(versionTxtStr)
	if err != nil {
		return fmt.Errorf("failed to create version TXT record: %v", err)
	}
	rrset := core.RRset{
		Name:   versionOwner,
		RRtype: dns.TypeTXT,
		Class:  dns.ClassINET,
		RRs:    []dns.RR{versionTxt},
	}

	// The catalog's first content is a transaction: created held, it is not
	// visible as SOA and NS before its version record is there. This creator
	// stages in-process, so it commits in-process (and could not do otherwise:
	// its key store has no update queue).
	kdb := &KeyDB{} // Empty KeyDB for catalog zones
	zd, txid, err := kdb.CreateAutoZoneHeld(catalogZoneName, []string{}, nil)
	if err != nil {
		return fmt.Errorf("failed to create catalog zone: %v", err)
	}

	// Mark it as a catalog zone
	zd.Options[OptCatalogZone] = true
	zd.setApiOwner(inputApiOwner(apiOwner))

	zd.mu.Lock()
	zd.ensureWorkingSet()
	zd.stageRRsetLocked(versionOwner, rrset)
	zd.mu.Unlock()
	// The first snapshot: SOA, NS and the version record together. A catalog
	// does not sign, so there is nothing for it to wait for.
	if err := zd.CommitTx(txid); err != nil {
		stopZonePublisher(catalogZoneName)
		Zones.Remove(catalogZoneName)
		return fmt.Errorf("failed to publish catalog zone %s: %v", catalogZoneName, err)
	}

	// The membership is made once the catalog exists, so a create that fails
	// leaves none behind. The other catalog handlers make it on demand; one
	// they made before this create is kept as it is.
	_ = GetOrCreateCatalogMembership(catalogZoneName)

	// no-refresh-hooks: republishes the zone CreateAutoZoneHeld already registered.
	Zones.Set(catalogZoneName, zd)

	// Write zone file if persistence is enabled
	if Conf.ShouldPersistZone(zd) {
		_, err = zd.WriteDynamicZoneFile(Conf.DynamicZones.ZoneDirectory)
		if err != nil {
			lgApi.Warn("failed to write catalog zone file", "zone", catalogZoneName, "err", err)
			// Don't fail the operation, just log the warning
		}

		// Write dynamic config file
		if err := Conf.AddDynamicZoneToConfig(zd); err != nil {
			lgApi.Warn("failed to update dynamic config file", "zone", catalogZoneName, "err", err)
			// Don't fail the operation, just log the warning
		}
	}

	resp.Msg = fmt.Sprintf("Catalog zone %s created successfully", catalogZoneName)
	lgApi.Info("created catalog zone", "zone", catalogZoneName)
	return nil
}

func handleCatalogDelete(catalogZoneName string, resp *CatalogResponse) error {
	if catalogZoneName == "" {
		return fmt.Errorf("catalog zone name is required")
	}

	// Ensure zone name is FQDN
	catalogZoneName = dns.Fqdn(catalogZoneName)

	// Check if catalog zone exists
	zd, exists := Zones.Get(catalogZoneName)
	if !exists {
		return fmt.Errorf("catalog zone %s not found", catalogZoneName)
	}

	// Verify it's actually a catalog zone
	if !zd.Options[OptCatalogZone] {
		return fmt.Errorf("zone %s is not a catalog zone", catalogZoneName)
	}

	lgApi.Info("deleting catalog zone", "zone", catalogZoneName)

	// Remove the catalog zone from Zones map
	stopZonePublisher(catalogZoneName)
	Zones.Remove(catalogZoneName)

	// Remove catalog membership (it's a regular map, needs mutex)
	catalogMembershipMutex.Lock()
	delete(catalogMemberships, catalogZoneName)
	catalogMembershipMutex.Unlock()

	// Remove from dynamic config if persisted
	if Conf.ShouldPersistZone(zd) {
		if err := Conf.RemoveDynamicZoneFromConfig(catalogZoneName); err != nil {
			lgApi.Warn("failed to remove catalog zone from dynamic config", "zone", catalogZoneName, "err", err)
			// Don't fail the operation, just log warning
		}

		// Delete zone file if it exists
		if Conf.DynamicZones.ZoneDirectory != "" {
			zoneFilePath := GetDynamicZoneFilePath(catalogZoneName, Conf.DynamicZones.ZoneDirectory)
			if err := os.Remove(zoneFilePath); err != nil && !os.IsNotExist(err) {
				lgApi.Warn("failed to delete zone file", "path", zoneFilePath, "err", err)
			} else if err == nil {
				lgApi.Info("deleted zone file", "path", zoneFilePath)
			}
		}
	}

	resp.Msg = fmt.Sprintf("Catalog zone %s deleted successfully", catalogZoneName)
	lgApi.Info("deleted catalog zone", "zone", catalogZoneName)
	return nil
}

func handleCatalogZoneAdd(catalogZoneName, zoneName string, groups []string, resp *CatalogResponse) error {
	if catalogZoneName == "" || zoneName == "" {
		return fmt.Errorf("catalog zone name and member zone name are required")
	}

	// Validate zone names before using in RR construction
	if err := validateDNSName(catalogZoneName); err != nil {
		return fmt.Errorf("invalid catalog zone name: %v", err)
	}
	if err := validateDNSName(zoneName); err != nil {
		return fmt.Errorf("invalid member zone name: %v", err)
	}

	catalogZoneName = dns.Fqdn(catalogZoneName)
	zoneName = dns.Fqdn(zoneName)

	cm := GetOrCreateCatalogMembership(catalogZoneName)

	// Add the member zone
	err := cm.AddMemberZone(zoneName)
	if err != nil {
		return err
	}

	// If groups were specified, add them to the zone atomically before regenerating
	var failedGroups []string
	if len(groups) > 0 {
		for _, group := range groups {
			group = strings.TrimSpace(group)
			if group == "" {
				continue
			}

			// Add the group to the zone
			err = cm.AddZoneGroup(zoneName, group)
			if err != nil {
				lgApi.Warn("failed to add group to zone", "group", group, "zone", zoneName, "err", err)
				failedGroups = append(failedGroups, group)
			} else {
				lgApi.Info("added group to zone in catalog", "group", group, "zone", zoneName, "catalog", catalogZoneName)
			}
		}
	}

	// Regenerate catalog zone PTR records (only once, after all groups are added)
	err = regenerateCatalogZone(catalogZoneName)
	if err != nil {
		return fmt.Errorf("failed to regenerate catalog zone: %v", err)
	}

	// Build response message
	if len(failedGroups) > 0 {
		resp.Msg = fmt.Sprintf("Zone %s added to catalog %s; failed to add groups: %s", zoneName, catalogZoneName, strings.Join(failedGroups, ", "))
		return fmt.Errorf("failed to add groups: %s", strings.Join(failedGroups, ", "))
	} else if len(groups) > 0 {
		resp.Msg = fmt.Sprintf("Zone %s added to catalog %s with groups: %s", zoneName, catalogZoneName, strings.Join(groups, ", "))
		lgApi.Info("added zone to catalog with groups", "zone", zoneName, "catalog", catalogZoneName, "groups", groups)
	} else {
		resp.Msg = fmt.Sprintf("Zone %s added to catalog %s", zoneName, catalogZoneName)
		lgApi.Info("added zone to catalog", "zone", zoneName, "catalog", catalogZoneName)
	}

	return nil
}

func handleCatalogZoneDelete(catalogZoneName, zoneName string, resp *CatalogResponse) error {
	if catalogZoneName == "" || zoneName == "" {
		return fmt.Errorf("catalog zone name and member zone name are required")
	}

	catalogZoneName = dns.Fqdn(catalogZoneName)
	zoneName = dns.Fqdn(zoneName)

	cm := GetOrCreateCatalogMembership(catalogZoneName)
	err := cm.RemoveMemberZone(zoneName)
	if err != nil {
		return err
	}

	// Regenerate catalog zone PTR records
	err = regenerateCatalogZone(catalogZoneName)
	if err != nil {
		return fmt.Errorf("failed to regenerate catalog zone: %v", err)
	}

	// Check if the member zone should be removed (if it's a catalog member and catalog has auto-delete enabled).
	// A member the config file has since taken over keeps OptAutomaticZone
	// and SourceCatalog, but is the config file's: it stays served, as no
	// config-file zone is deleted over the API (design 4.3), and only its
	// entry goes. Else the catalog zone's owner, an application included,
	// would delete a zone of API owner config.
	zd, exists := Zones.Get(zoneName)
	if exists && zd.Options[OptAutomaticZone] && zd.SourceCatalog == catalogZoneName && !zd.fromStaticConfig.Load() {
		// Check if catalog zone has auto-delete enabled
		catalogZd, catalogExists := Zones.Get(catalogZoneName)
		if catalogExists && catalogZd.Options[OptCatalogMemberAutoDelete] {
			lgApi.Info("auto-removing zone from catalog", "zone", zoneName, "catalog", catalogZoneName)

			// Remove from Zones map
			stopZonePublisher(zoneName)
			Zones.Remove(zoneName)

			// Remove from dynamic config file
			if Conf.ShouldPersistZone(zd) {
				if err := Conf.RemoveDynamicZoneFromConfig(zoneName); err != nil {
					lgApi.Warn("failed to remove zone from dynamic config", "zone", zoneName, "err", err)
					// Don't fail the operation, just log the warning
				}

				// Optionally delete zone file (if persistence is enabled)
				if Conf.DynamicZones.ZoneDirectory != "" {
					zoneFilePath := GetDynamicZoneFilePath(zoneName, Conf.DynamicZones.ZoneDirectory)
					if err := os.Remove(zoneFilePath); err != nil && !os.IsNotExist(err) {
						lgApi.Warn("failed to delete zone file", "path", zoneFilePath, "err", err)
						// Don't fail the operation, just log the warning
					} else if err == nil {
						lgApi.Info("deleted zone file", "path", zoneFilePath)
					}
				}
			}
		} else {
			lgApi.Info("zone remains configured after catalog removal", "zone", zoneName, "catalog", catalogZoneName)
		}
	}

	resp.Msg = fmt.Sprintf("Zone %s removed from catalog %s", zoneName, catalogZoneName)
	return nil
}

func handleCatalogZoneList(catalogZoneName string, resp *CatalogResponse) error {
	if catalogZoneName == "" {
		return fmt.Errorf("catalog zone name is required")
	}

	catalogZoneName = dns.Fqdn(catalogZoneName)

	cm := GetOrCreateCatalogMembership(catalogZoneName)
	resp.Zones = cm.GetMemberZones()
	return nil
}

func handleCatalogGroupAdd(catalogZoneName, group string, resp *CatalogResponse) error {
	if catalogZoneName == "" || group == "" {
		return fmt.Errorf("catalog zone name and group name are required")
	}

	catalogZoneName = dns.Fqdn(catalogZoneName)

	cm := GetOrCreateCatalogMembership(catalogZoneName)
	err := cm.AddGroup(group)
	if err != nil {
		return err
	}

	resp.Msg = fmt.Sprintf("Group %s added to catalog %s", group, catalogZoneName)
	return nil
}

func handleCatalogGroupDelete(catalogZoneName, group string, resp *CatalogResponse) error {
	if catalogZoneName == "" || group == "" {
		return fmt.Errorf("catalog zone name and group name are required")
	}

	catalogZoneName = dns.Fqdn(catalogZoneName)

	cm := GetOrCreateCatalogMembership(catalogZoneName)
	err := cm.RemoveGroup(group)
	if err != nil {
		return err
	}

	resp.Msg = fmt.Sprintf("Group %s removed from catalog %s", group, catalogZoneName)
	return nil
}

func handleCatalogGroupList(catalogZoneName string, resp *CatalogResponse) error {
	if catalogZoneName == "" {
		return fmt.Errorf("catalog zone name is required")
	}

	catalogZoneName = dns.Fqdn(catalogZoneName)

	cm := GetOrCreateCatalogMembership(catalogZoneName)
	resp.Groups = cm.GetGroups()
	return nil
}

func handleCatalogZoneGroupAdd(catalogZoneName, zoneName, group string, resp *CatalogResponse) error {
	if catalogZoneName == "" || zoneName == "" || group == "" {
		return fmt.Errorf("catalog zone name, member zone name, and group name are required")
	}

	catalogZoneName = dns.Fqdn(catalogZoneName)
	zoneName = dns.Fqdn(zoneName)

	cm := GetOrCreateCatalogMembership(catalogZoneName)
	err := cm.AddZoneGroup(zoneName, group)
	if err != nil {
		return err
	}

	// Regenerate catalog zone PTR records
	err = regenerateCatalogZone(catalogZoneName)
	if err != nil {
		return fmt.Errorf("failed to regenerate catalog zone: %v", err)
	}

	resp.Msg = fmt.Sprintf("Group %s added to zone %s in catalog %s", group, zoneName, catalogZoneName)
	return nil
}

func handleCatalogZoneGroupDelete(catalogZoneName, zoneName, group string, resp *CatalogResponse) error {
	if catalogZoneName == "" || zoneName == "" || group == "" {
		return fmt.Errorf("catalog zone name, member zone name, and group name are required")
	}

	catalogZoneName = dns.Fqdn(catalogZoneName)
	zoneName = dns.Fqdn(zoneName)

	cm := GetOrCreateCatalogMembership(catalogZoneName)
	err := cm.RemoveZoneGroup(zoneName, group)
	if err != nil {
		return err
	}

	// Regenerate catalog zone PTR records
	err = regenerateCatalogZone(catalogZoneName)
	if err != nil {
		return fmt.Errorf("failed to regenerate catalog zone: %v", err)
	}

	resp.Msg = fmt.Sprintf("Group %s removed from zone %s in catalog %s", group, zoneName, catalogZoneName)
	return nil
}

// regenerateCatalogZone rebuilds the catalog zone PTR records from membership data
func regenerateCatalogZone(catalogZoneName string) error {
	zd, exists := Zones.Get(catalogZoneName)
	if !exists {
		return fmt.Errorf("catalog zone %s not found", catalogZoneName)
	}

	// Origination gate (Fix C). This rewrites the catalog zone's own PTR/TXT
	// records and publishes, so it is authoring — and a tdns-auth secondary of
	// a catalog zone must mirror the catalog verbatim, exactly like any other
	// secondary. Gating here rather than at the four handlers that call it
	// (add/delete zone, add/delete group) covers every entry point, including
	// any added later.
	//
	// This does NOT touch catalog CONSUMPTION: auto-create/auto-delete of
	// MEMBER zones acts on other zones, never on the catalog zone, and is the
	// entire point of RFC 9432 — a secondary that could not consume a catalog
	// would make the feature pointless. Those options stay enabled (§4).
	if msg := zoneOriginationRefusal(zd, "catalog zone authoring"); msg != "" {
		return fmt.Errorf("%s", msg)
	}

	cm := GetOrCreateCatalogMembership(catalogZoneName)

	zd.mu.Lock()
	defer zd.mu.Unlock()
	zd.ensureWorkingSet()

	// Remove all existing zone records (*.zones.{catalog} and group.*.zones.{catalog})
	zoneSuffix := fmt.Sprintf(".zones.%s", catalogZoneName)
	for name := range zd.workingSet {
		if strings.HasSuffix(name, zoneSuffix) {
			zd.stageOwnerDeleteLocked(name)
		}
	}

	// Generate PTR and TXT records for each member zone. The write lock, not
	// a read lock: the publish bookkeeping below (publishedEdits) is updated
	// under it.
	cm.mu.Lock()
	defer cm.mu.Unlock()
	carries := cm.edits // the member changes this regeneration carries

	for _, member := range cm.MemberZones {
		ownerName := fmt.Sprintf("%s.zones.%s", member.Hash, catalogZoneName)

		// PTR record: zone name
		ptrStr := fmt.Sprintf("%s 0 IN PTR %s", ownerName, member.ZoneName)
		ptr, err := dns.NewRR(ptrStr)
		if err != nil {
			lgApi.Error("error creating PTR for zone", "zone", member.ZoneName, "err", err)
			continue
		}

		ptrRRset := core.RRset{
			Name:   ownerName,
			RRtype: dns.TypePTR,
			Class:  dns.ClassINET,
			RRs:    []dns.RR{ptr},
		}
		zd.stageRRsetLocked(ownerName, ptrRRset)

		// TXT record for groups: group.{uniqueid}.zones.{catalog} with all groups
		if len(member.Groups) > 0 {
			groupOwnerName := fmt.Sprintf("group.%s.zones.%s", member.Hash, catalogZoneName)

			txtStrings := make([]string, len(member.Groups))
			copy(txtStrings, member.Groups)

			txtRR := &dns.TXT{
				Hdr: dns.RR_Header{
					Name:   groupOwnerName,
					Rrtype: dns.TypeTXT,
					Class:  dns.ClassINET,
					Ttl:    0,
				},
				Txt: txtStrings,
			}

			txtRRset := core.RRset{
				Name:   groupOwnerName,
				RRtype: dns.TypeTXT,
				Class:  dns.ClassINET,
				RRs:    []dns.RR{txtRR},
			}
			zd.stageRRsetLocked(groupOwnerName, txtRRset)
		}
	}

	// The gate: an idle catalog publishes here, a busy one at the next
	// cadence. The zone file and the dynamic config follow the publish that
	// carries the change, so the file is never ahead of what is served: here
	// when the publish was here, else registered for the publisher, which runs
	// them outside zd.mu once that publish has installed its snapshot.
	outcome := zd.publishOrQueueLocked(zd.generation.Load(), false)
	dropped := outcome == publishRefused && zd.workingSet == nil

	// Record what the published content now reflects, for
	// rebuildCatalogMembership: here when the publish was here (or the change
	// was dropped, so that the next rebuild makes the list match the zone
	// again), else once the publish that carries the change has landed.
	if outcome == publishedHere || dropped {
		if carries > cm.publishedEdits {
			cm.publishedEdits = carries
		}
	} else {
		zd.afterPublish = append(zd.afterPublish, func() {
			cm.mu.Lock()
			if carries > cm.publishedEdits {
				cm.publishedEdits = carries
			}
			cm.mu.Unlock()
		})
	}

	switch {
	case dropped:
		// Refused and dropped (the journal, a zone no longer live): nothing
		// will carry the change, so nothing follows it.
	case zd.fromStaticConfig.Load() && zd.Zonefile != "":
		// A catalog the config file defines: its zone file is where its
		// content lives, so the change goes there, as `zone write` would put
		// it. A copy under dynamiczones.zonedirectory was never read back,
		// and a restart or a zone reload served the catalog from its own file
		// without the change. WriteZone takes zd.mu, so it runs once this
		// function has released it (published here), or after the publish
		// that carries the change (the publisher runs afterPublish outside
		// zd.mu).
		if outcome == publishedHere {
			go writeBackCatalogZone(zd)
		} else {
			zd.afterPublish = append(zd.afterPublish, func() { writeBackCatalogZone(zd) })
		}
	case Conf.ShouldPersistZone(zd):
		persist := func() {
			if _, err := zd.WriteDynamicZoneFile(Conf.DynamicZones.ZoneDirectory); err != nil {
				lgApi.Warn("failed to write catalog zone file", "zone", catalogZoneName, "err", err)
				// Don't fail the operation, just log the warning
			}
			if err := Conf.AddDynamicZoneToConfig(zd); err != nil {
				lgApi.Warn("failed to update dynamic config file", "zone", catalogZoneName, "err", err)
				// Don't fail the operation, just log the warning
			}
		}
		if outcome == publishedHere {
			persist()
		} else {
			// Queued, held, or refused with the change kept staged: the
			// file and the config follow the publish that carries it.
			zd.afterPublish = append(zd.afterPublish, func() {
				zd.mu.Lock()
				defer zd.mu.Unlock()
				persist()
			})
		}
	}

	lgApi.Info("regenerated catalog zone", "zone", catalogZoneName, "members", len(cm.MemberZones))
	return nil
}

// writeBackCatalogZone writes a configured catalog's published content to its
// own zone file. Must be called without zd.mu held.
//
// One write-back at a time per zone (zd.catalogWriteMu): two in flight could
// otherwise finish out of order, the one holding the older snapshot renaming
// its file last and leaving the file a serial behind the zone. With the lock,
// each write takes its snapshot inside the critical section, so the file ends
// at the newest snapshot any of them saw.
func writeBackCatalogZone(zd *ZoneData) {
	zd.catalogWriteMu.Lock()
	defer zd.catalogWriteMu.Unlock()
	if msg, err := zd.WriteZone(true, true); err != nil {
		lgApi.Warn("failed to write the catalog back to its zone file", "zone", zd.ZoneName, "file", zd.Zonefile, "err", err)
	} else {
		lgApi.Info("wrote the catalog back to its zone file", "zone", zd.ZoneName, "file", zd.Zonefile, "detail", msg)
	}
}

// handleCatalogNotifyAdd adds a notify address to a catalog zone
func handleCatalogNotifyAdd(catalogZoneName, address string, resp *CatalogResponse) error {
	if catalogZoneName == "" {
		return fmt.Errorf("catalog zone name is required")
	}
	if address == "" {
		return fmt.Errorf("notify address is required")
	}

	catalogZoneName = dns.Fqdn(catalogZoneName)

	// Get the catalog zone
	zd, exists := Zones.Get(catalogZoneName)
	if !exists {
		return fmt.Errorf("catalog zone %s not found", catalogZoneName)
	}

	// Validate that it's a catalog zone
	if !zd.Options[OptCatalogZone] {
		return fmt.Errorf("zone %s is not a catalog zone", catalogZoneName)
	}

	// Validate address format (IP:port)
	if err := validateNotifyAddress(address); err != nil {
		return fmt.Errorf("invalid notify address format: %v", err)
	}

	// Check if address already exists and add if not (protected by mutex)
	zd.mu.Lock()
	for _, p := range zd.Notify {
		if p.Addr == address {
			zd.mu.Unlock()
			return fmt.Errorf("notify address %s already exists for catalog zone %s", address, catalogZoneName)
		}
	}

	// Add the address
	zd.Notify = append(zd.Notify, PeerConf{Addr: address, Key: NOKEY})
	zd.mu.Unlock()

	// Update dynamic config file if persistence is enabled
	if Conf.ShouldPersistZone(zd) {
		if err := Conf.AddDynamicZoneToConfig(zd); err != nil {
			lgApi.Warn("failed to update dynamic config after adding notify address", "err", err)
			// Don't fail the operation, just log the warning
		}
	}

	resp.Msg = fmt.Sprintf("Notify address %s added to catalog zone %s", address, catalogZoneName)
	lgApi.Info("added notify address to catalog zone", "address", address, "catalog", catalogZoneName)
	return nil
}

// handleCatalogNotifyRemove removes a notify address from a catalog zone
func handleCatalogNotifyRemove(catalogZoneName, address string, resp *CatalogResponse) error {
	if catalogZoneName == "" {
		return fmt.Errorf("catalog zone name is required")
	}
	if address == "" {
		return fmt.Errorf("notify address is required")
	}

	catalogZoneName = dns.Fqdn(catalogZoneName)

	// Get the catalog zone
	zd, exists := Zones.Get(catalogZoneName)
	if !exists {
		return fmt.Errorf("catalog zone %s not found", catalogZoneName)
	}

	// Validate that it's a catalog zone
	if !zd.Options[OptCatalogZone] {
		return fmt.Errorf("zone %s is not a catalog zone", catalogZoneName)
	}

	// Find and remove the address (protected by mutex)
	zd.mu.Lock()
	found := false
	newNotify := make([]PeerConf, 0, len(zd.Notify))
	for _, p := range zd.Notify {
		if p.Addr == address {
			found = true
			continue // Skip this address
		}
		newNotify = append(newNotify, p)
	}

	if !found {
		zd.mu.Unlock()
		return fmt.Errorf("notify address %s not found for catalog zone %s", address, catalogZoneName)
	}

	zd.Notify = newNotify
	zd.mu.Unlock()

	// Update dynamic config file if persistence is enabled
	if Conf.ShouldPersistZone(zd) {
		if err := Conf.AddDynamicZoneToConfig(zd); err != nil {
			lgApi.Warn("failed to update dynamic config after removing notify address", "err", err)
			// Don't fail the operation, just log the warning
		}
	}

	resp.Msg = fmt.Sprintf("Notify address %s removed from catalog zone %s", address, catalogZoneName)
	lgApi.Info("removed notify address from catalog zone", "address", address, "catalog", catalogZoneName)
	return nil
}

// handleCatalogNotifyList lists all notify addresses for a catalog zone
func handleCatalogNotifyList(catalogZoneName string, resp *CatalogResponse) error {
	if catalogZoneName == "" {
		return fmt.Errorf("catalog zone name is required")
	}

	catalogZoneName = dns.Fqdn(catalogZoneName)

	// Get the catalog zone
	zd, exists := Zones.Get(catalogZoneName)
	if !exists {
		return fmt.Errorf("catalog zone %s not found", catalogZoneName)
	}

	// Validate that it's a catalog zone
	if !zd.Options[OptCatalogZone] {
		return fmt.Errorf("zone %s is not a catalog zone", catalogZoneName)
	}

	// Return a copy of the notify addresses (protected by mutex)
	zd.mu.Lock()
	resp.NotifyAddresses = peerAddrs(zd.Notify)
	zd.mu.Unlock()

	return nil
}

// validateDNSName validates that a string is a safe DNS name for use in RR construction.
// It prevents format string injection and ensures the name only contains valid DNS characters.
func validateDNSName(name string) error {
	if name == "" {
		return fmt.Errorf("name cannot be empty")
	}
	// Reject format specifiers that could be exploited in fmt.Sprintf
	if strings.ContainsAny(name, "%\n\r\t \"\\") {
		return fmt.Errorf("name contains invalid characters")
	}
	// Validate as a DNS name using IsDomainName
	if _, ok := dns.IsDomainName(name); !ok {
		return fmt.Errorf("name is not a valid DNS domain name")
	}
	return nil
}

// validateNotifyAddress validates that an address is in IP:port format
func validateNotifyAddress(address string) error {
	if address == "" {
		return fmt.Errorf("address cannot be empty")
	}

	// Split host and port using net.SplitHostPort (handles IPv4, IPv6, and bracketed IPv6)
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return fmt.Errorf("invalid address format (expected IP:port or [IPv6]:port): %w", err)
	}

	// Validate IP address
	if net.ParseIP(host) == nil {
		return fmt.Errorf("invalid IP address: %s", host)
	}

	// Validate port (must be numeric and in valid range)
	portNum := 0
	if _, err := fmt.Sscanf(port, "%d", &portNum); err != nil {
		return fmt.Errorf("invalid port: %s", port)
	}
	if portNum < 1 || portNum > 65535 {
		return fmt.Errorf("port must be between 1 and 65535, got: %d", portNum)
	}

	return nil
}
