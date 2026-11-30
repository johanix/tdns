/*
 * Copyright (c) 2026 Johan Stenstam, johani@johani.org
 *
 * Templates for API zones of both types: the template owns a zone's
 * outbound settings (docs/2026-11-12-dynamic-zone-templates.md).
 *
 * An API zone names a template (or gets the operator's default for its type).
 * For a secondary the template supplies only the outbound side: who may
 * transfer the zone from this server, how they must authenticate, who is told
 * of a change, who may tell us, and the NOTIFY resend settings. Its
 * primaries, TSIG key, options and transfer source stay the caller's. For a
 * primary the template supplies the whole configuration
 * (dynamic_primary.go), and the outbound side follows the same rules as here.
 *
 * The outbound settings are never persisted for such a zone. They are
 * expanded from the template when the zone is added, at every boot and on
 * every config reload, so a change to the template -- a downstream added or
 * removed -- reaches every zone stamped from it.
 */

package tdns

import (
	"fmt"
	"reflect"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
)

// templateApplyMu orders the installs of template expansions on live zones.
// A reload's re-expansion (ReapplyDynamicZoneTemplates) holds it for its whole
// run, an add holds it from its expansion until the zone is in Zones, and a
// modify from reading the zone until its replacement is in Zones (which also
// keeps two modifies of one zone from undoing each other). Without it an expansion made before a reload rebuilt the template map
// could be installed after the reload's own, and the zone would keep a
// downstream the operator had just removed until the next reload. Taken with
// no other lock held; confMu (the template lookup) and zd.mu are taken inside
// it, never the other way round.
//
// A zone delete and `zone setowner` hold it too, so it also keeps a zone's
// API owner, and the zone in Zones, as they are: an application client's
// rollover write (resolveRolloverWriteRequest) and keystore command
// (APIkeystore, until its transaction has ended), and every catalog
// command (APICatalog), hold it from the ownership check to the change.
// A zone reload (reloadZoneConfig) holds it, with confMu inside it, while
// it parses the zones, which sets the API owner of every config-file zone
// and adds, takes over and drops config-file zones. Taken inside it
// besides: the rollover lock, dynamicConfigMutex, the catalog locks
// (catalogMembershipMutex, a membership's mu) and a KeyDB transaction (a
// keystore command's, a zone delete's key removal).
var templateApplyMu sync.Mutex

// templateOutbound is the outbound half of a zone's configuration, the part
// a dynamic zone's template owns.
type templateOutbound struct {
	Notify              []PeerConf
	AllowNotify         []AclEntry
	Downstreams         []AclEntry
	DownstreamAuth      []string
	NotifyRetries       *int
	NotifyRetryInterval time.Duration
}

// outboundFromConf takes the outbound settings of an expanded, validated zone
// config, in the form the ZoneData holds them.
func outboundFromConf(zname string, zc *ZoneConf) templateOutbound {
	retries, interval := zoneNotifyRetrySettings(zname, zc)
	return templateOutbound{
		Notify:              normalizePeerAddrs(zc.Notify),
		AllowNotify:         zc.AllowNotify,
		Downstreams:         zc.Downstreams,
		DownstreamAuth:      zc.DownstreamAuth,
		NotifyRetries:       retries,
		NotifyRetryInterval: interval,
	}
}

// clearTemplateOwned drops the fields a template owns from a zone config, so
// an expansion takes them from the template whatever the entry carried
// (ExpandTemplate fills only what the zone left unset).
func clearTemplateOwned(zc *ZoneConf) {
	zc.Notify = nil
	zc.AllowNotify = nil
	zc.Downstreams = nil
	zc.DownstreamAuth = nil
	zc.NotifyRetries = nil
	zc.NotifyRetryInterval = ""
}

// hasTemplateOwned reports whether a zone config carries any field a template
// owns.
func hasTemplateOwned(zc *ZoneConf) bool {
	return len(zc.Notify) > 0 || len(zc.AllowNotify) > 0 || len(zc.Downstreams) > 0 ||
		len(zc.DownstreamAuth) > 0 || zc.NotifyRetries != nil || zc.NotifyRetryInterval != ""
}

// outboundLocked reads a zone's current outbound settings. The caller holds
// zd.mu.
func (zd *ZoneData) outboundLocked() templateOutbound {
	return templateOutbound{
		Notify:              zd.Notify,
		AllowNotify:         zd.AllowNotify,
		Downstreams:         zd.Downstreams,
		DownstreamAuth:      zd.DownstreamAuth,
		NotifyRetries:       zd.notifyRetries,
		NotifyRetryInterval: zd.notifyRetryInterval,
	}
}

// setOutboundLocked installs outbound settings on a zone, replacing all of
// them (an empty list clears: no downstreams means no transfers out). The
// caller holds zd.mu. The transfer and NOTIFY paths read these fields per
// request, so the new settings apply from the next one.
func (zd *ZoneData) setOutboundLocked(out templateOutbound) {
	zd.Notify = out.Notify
	zd.AllowNotify = out.AllowNotify
	zd.Downstreams = out.Downstreams
	zd.DownstreamAuth = out.DownstreamAuth
	zd.notifyRetries = out.NotifyRetries
	zd.notifyRetryInterval = out.NotifyRetryInterval
}

// dynamicTemplateGate is what a template must be to drive a dynamic zone of
// type zt. fromAPI enforces the blessing (dynamiczones: true): a new add or
// an explicit template change needs it, a zone that already has the template
// keeps loading if the blessing is withdrawn (the caller warns), the way
// dynamiczones.dynamic.allowed gates new adds but not persisted zones.
//
// A primary's template may leave its type unset; a secondary's must say
// type: secondary. Most of a template is meaningless for an API secondary
// (only the outbound side is used), so the type is how the operator says the
// template is meant for one.
func dynamicTemplateGate(name string, tmpl *ZoneConf, zt ZoneType, fromAPI bool) error {
	if fromAPI && !tmpl.DynamicZones {
		return fmt.Errorf("template %q is not blessed for dynamic zones (set dynamiczones: true on the template)", name)
	}
	tt := strings.ToLower(strings.TrimSpace(tmpl.Type))
	switch zt {
	case Primary:
		if tt != "" && tt != "primary" {
			return fmt.Errorf("template %q is type %s, not primary", name, tmpl.Type)
		}
	case Secondary:
		if tt == "" {
			return fmt.Errorf("template %q has no type; a template for dynamic secondaries must say type: secondary", name)
		}
		if tt != "secondary" {
			return fmt.Errorf("template %q is type %s, not secondary", name, tmpl.Type)
		}
	default:
		return fmt.Errorf("templates drive primary and secondary zones only (got %s)", ZoneTypeToString[zt])
	}
	return nil
}

// validateTemplateOutbound runs the per-list checks ParseZones applies to a
// static zone over the outbound lists of an expanded dynamic zone. keyOK
// decides which TSIG key names are acceptable.
func (conf *Config) validateTemplateOutbound(expanded *ZoneConf, keyOK func(string) bool) error {
	if err := validateDownstreamAuth(expanded.DownstreamAuth); err != nil {
		return fmt.Errorf("downstream-auth: %v", err)
	}
	crossCheckDownstreamAuth(expanded.Name, expanded.DownstreamAuth, expanded.Downstreams, conf.Internal.ImrEngine != nil)
	for _, n := range expanded.Notify {
		if n.Legacy != "" {
			return fmt.Errorf("notify now requires {addr, key} (got bare string %q)", n.Legacy)
		}
		if n.Transport != "" || n.TLSAuth != "" || n.TLSName != "" || len(n.Pins) > 0 || n.CAFile != "" {
			return fmt.Errorf("notify %s: transport/tls-* not supported for notify targets", n.Addr)
		}
		if n.Key != "" && n.Key != NOKEY && !keyOK(n.Key) {
			return fmt.Errorf("notify %s references unknown key %q", n.Addr, n.Key)
		}
	}
	if err := ValidateACL(expanded.AllowNotify, keyOK); err != nil {
		return fmt.Errorf("allow-notify: %v", err)
	}
	if err := ValidateACL(expanded.Downstreams, keyOK); err != nil {
		return fmt.Errorf("downstreams: %v", err)
	}
	return nil
}

// inboundKeys returns the TSIG key names a secondary's primaries use, plus a
// staged inline key ("" for none): the keys that authenticate where the zone
// comes from.
func inboundKeys(primaries []PeerConf, staged string) []string {
	var keys []string
	for _, p := range primaries {
		if p.Key != "" && !tsigNameIsReserved(p.Key) {
			keys = append(keys, p.Key)
		}
	}
	if staged != "" {
		keys = append(keys, staged)
	}
	return keys
}

// refuseInboundKeyInTemplate refuses an expanded template that names one of
// the zone's own inbound keys. Such a key authenticates the zone's primaries
// (typically the zone owner's key, given with the add), and the template is
// shared by every zone stamped from it: naming it in the template's
// downstreams would let its holder transfer every such zone. A key the
// operator declares in keys.tsig is the operator's own and is exempt: one
// operator key may well serve both directions.
func (conf *Config) refuseInboundKeyInTemplate(template string, zc *ZoneConf, inbound []string) error {
	if len(inbound) == 0 {
		return nil
	}
	own := map[string]string{}
	confMu.RLock()
	for _, k := range inbound {
		if !conf.tsigKeyDeclaredInConfig(k) {
			own[tsigKeyKey(k)] = k
		}
	}
	confMu.RUnlock()
	check := func(list, key string) error {
		if k, hit := own[tsigKeyKey(key)]; hit && key != "" {
			return fmt.Errorf("template %q names the zone's own inbound TSIG key %q in %s; that key authenticates the zone's primaries, and a template is shared by every zone stamped from it", template, k, list)
		}
		return nil
	}
	for _, n := range zc.Notify {
		if err := check("notify", n.Key); err != nil {
			return err
		}
	}
	for _, e := range zc.Downstreams {
		if err := check("downstreams", e.Key); err != nil {
			return err
		}
	}
	for _, e := range zc.AllowNotify {
		if err := check("allow-notify", e.Key); err != nil {
			return err
		}
	}
	return nil
}

// prepareSecondaryTemplate expands template for the API secondary zname and
// returns the outbound settings it gives the zone. Nothing else is taken from
// the template: the zone's primaries, TSIG key, options and transfer source
// are the caller's, so a template cannot redirect where a zone comes from.
//
// inbound holds the zone's own inbound keys (inboundKeys): the template may
// not name them (refuseInboundKeyInTemplate). Every key the template names
// must be in the keystore.
func (conf *Config) prepareSecondaryTemplate(zname, template string, fromAPI bool, inbound []string) (templateOutbound, error) {
	zname = dns.Fqdn(zname)
	tmpl, ok := lookupZoneTemplate(template)
	if !ok {
		return templateOutbound{}, fmt.Errorf("template %q does not exist", template)
	}
	if err := dynamicTemplateGate(template, &tmpl, Secondary, fromAPI); err != nil {
		return templateOutbound{}, err
	}
	if !fromAPI && !tmpl.DynamicZones {
		lg.Warn("dynamic secondary: template no longer blessed for dynamic zones; using it anyway (blessing gates new adds)", "zone", zname, "template", template)
	}
	// A conflicted template (downstreams: plus provide-xfr: etc.) would hand
	// the zone the surviving broad list -- same quarantine rule as ParseZones.
	// Under confMu: a reload replaces the conflict map.
	confMu.RLock()
	conflict := zoneOrTemplateAliasConflict(conf.Internal.XfrAliasConflicts, zname, template)
	confMu.RUnlock()
	if conflict != "" {
		return templateOutbound{}, fmt.Errorf("conflicting transfer-list spellings: %s", conflict)
	}

	zc := ZoneConf{
		Name:                zname,
		Type:                "secondary",
		Notify:              clonePeerConfs(tmpl.Notify),
		AllowNotify:         append([]AclEntry(nil), tmpl.AllowNotify...),
		Downstreams:         append([]AclEntry(nil), tmpl.Downstreams...),
		DownstreamAuth:      append([]string(nil), tmpl.DownstreamAuth...),
		NotifyRetryInterval: tmpl.NotifyRetryInterval,
	}
	if tmpl.NotifyRetries != nil {
		v := *tmpl.NotifyRetries
		zc.NotifyRetries = &v
	}
	if err := conf.expandPeerRefs(&zc, conf.Internal.BrokenPeers); err != nil {
		return templateOutbound{}, fmt.Errorf("peers: %v", err)
	}
	if err := conf.refuseInboundKeyInTemplate(template, &zc, inbound); err != nil {
		return templateOutbound{}, err
	}
	if err := conf.validateTemplateOutbound(&zc, conf.tsigKeyDefined); err != nil {
		return templateOutbound{}, err
	}
	return outboundFromConf(zname, &zc), nil
}

// expandTemplateOutbound re-expands the template of a live template-driven
// API zone and returns the outbound settings it gives the zone now. For a
// primary it runs the whole primary expansion (prepareDynamicPrimary), so a
// template that no longer validates is reported here too; only the outbound
// side of the result is used.
func (conf *Config) expandTemplateOutbound(zname string, zt ZoneType, template, zonefile, inlineKey string, primaries []PeerConf) (templateOutbound, error) {
	switch zt {
	case Secondary:
		return conf.prepareSecondaryTemplate(zname, template, false, inboundKeys(primaries, ""))
	case Primary:
		spec, err := conf.prepareDynamicPrimary(ZoneConf{
			Name:          zname,
			Template:      template,
			Zonefile:      zonefile,
			InlineTsigKey: inlineKey,
		}, nil, false)
		if err != nil {
			return templateOutbound{}, err
		}
		return outboundFromConf(dns.Fqdn(zname), &spec.Zconf), nil
	default:
		return templateOutbound{}, fmt.Errorf("zone type %s takes no template", ZoneTypeToString[zt])
	}
}

// legacyInlineTsigKey recovers the inline key of a dynamic primary persisted
// before the template owned the outbound settings. Such an entry carries the
// downstreams as they were materialized at add time, with every keyless
// (""/NOKEY) entry of the template bound to the inline key. So the inline key
// is the key that the persisted entries use for the prefixes the template
// leaves keyless.
//
// No keyless template prefix, or none of them keyed in the entry: no inline
// key. More than one key: the template changed since and the key cannot be
// told; the caller refuses the zone rather than guess, because a lost
// binding would open the zone to keyless transfers.
func legacyInlineTsigKey(templateDownstreams, persisted []AclEntry) (string, error) {
	keyless := map[string]bool{}
	inTemplate := map[string]bool{}
	for _, e := range templateDownstreams {
		p := strings.TrimSpace(e.Prefix)
		inTemplate[p] = true
		if e.Key == "" || e.Key == NOKEY {
			keyless[p] = true
		}
	}
	found := map[string]string{} // canonical key -> key as written
	covered := map[string]bool{} // keyless template prefixes the entry has an entry for
	noKeyEvidence := false       // the entry left a keyless template prefix keyless
	var dropped []string         // keyed persisted prefixes the template no longer has
	for _, e := range persisted {
		p := strings.TrimSpace(e.Prefix)
		keyed := e.Key != "" && !tsigNameIsReserved(e.Key)
		if !inTemplate[p] && keyed {
			dropped = append(dropped, p)
		}
		if !keyless[p] {
			continue
		}
		covered[p] = true
		if !keyed {
			if e.Key == "" || e.Key == NOKEY {
				noKeyEvidence = true
			}
			continue
		}
		found[tsigKeyKey(e.Key)] = e.Key
	}
	switch len(found) {
	case 0:
		// Nothing bound on the prefixes the template leaves keyless. That
		// proves there was no inline key only if the entry shows one of them
		// keyless, or there is no keyed entry the template has dropped.
		// Otherwise the inline key may have sat on a prefix the template no
		// longer has, and the template's new keyless prefixes would be left
		// open to keyless transfers.
		if noKeyEvidence || len(dropped) == 0 {
			return "", nil
		}
		for p := range keyless {
			if !covered[p] {
				return "", fmt.Errorf("cannot tell whether this zone was added with an inline TSIG key: the persisted downstreams bind %v, which the template no longer has, and the template's keyless %s has no persisted entry; "+
					"set inline-tsig-key on the zone's entry in the dynamic config, or delete and re-add the zone", dropped, p)
			}
		}
		return "", nil
	case 1:
		for _, k := range found {
			return k, nil
		}
	}
	keys := make([]string, 0, len(found))
	for _, k := range found {
		keys = append(keys, k)
	}
	return "", fmt.Errorf("cannot tell which inline TSIG key this zone was added with (the persisted downstreams bind the template's keyless entries to %v); "+
		"set inline-tsig-key on the zone's entry in the dynamic config, or delete and re-add the zone", keys)
}

// outboundEqual compares two outbound settings, an empty list equal to an
// absent one.
func outboundEqual(a, b templateOutbound) bool {
	norm := func(o templateOutbound) templateOutbound {
		if len(o.Notify) == 0 {
			o.Notify = nil
		}
		if len(o.AllowNotify) == 0 {
			o.AllowNotify = nil
		}
		if len(o.Downstreams) == 0 {
			o.Downstreams = nil
		}
		if len(o.DownstreamAuth) == 0 {
			o.DownstreamAuth = nil
		}
		return o
	}
	return reflect.DeepEqual(norm(a), norm(b))
}

// reapplyResult counts what ReapplyDynamicZoneTemplates did.
type reapplyResult struct {
	Zones, Changed, Failed int
}

func (r reapplyResult) summary() string {
	if r.Zones == 0 {
		return ""
	}
	return fmt.Sprintf(" Template-driven dynamic zones: %d re-expanded (%d changed, %d failed).", r.Zones, r.Changed, r.Failed)
}

// ReapplyDynamicZoneTemplates re-expands the template of every
// template-driven API zone and installs the outbound settings it now gives
// on the live zone. Called once a reload has rebuilt the template map, so an
// edited template reaches the zones stamped from it without a restart.
//
// A zone whose template no longer expands keeps the outbound settings it
// had and carries a TemplateWarning until an expansion succeeds: a reload
// with a broken template must not cut a live zone off from its downstreams.
// (At boot there is nothing to keep, so such a zone loads without them.)
//
// Must be called WITHOUT confMu held: the template lookup takes it.
func (conf *Config) ReapplyDynamicZoneTemplates() reapplyResult {
	templateApplyMu.Lock()
	defer templateApplyMu.Unlock()
	var res reapplyResult
	for item := range Zones.IterBuffered() {
		zd := item.Val
		if zd == nil {
			continue
		}
		zd.mu.Lock()
		apiManaged := zd.Options[OptApiManagedZone]
		template, zt, zonefile, inlineKey := zd.Template, zd.ZoneType, zd.Zonefile, zd.InlineTsigKey
		primaries := clonePeerConfs(zd.PrimariesConf)
		legacyShell := zd.keepPersistedOutbound
		zd.mu.Unlock()
		// An error-state shell of an entry from before the template owned the
		// outbound settings keeps its persisted lists, the only record of its
		// inline key; an expansion here would replace them with the
		// template's unbound ones. It is only ever loaded at boot.
		if !apiManaged || template == "" || legacyShell {
			continue
		}
		res.Zones++
		out, err := conf.expandTemplateOutbound(item.Key, zt, template, zonefile, inlineKey, primaries)
		zd.mu.Lock()
		if cur, live := Zones.Get(item.Key); !live || cur != zd {
			// Deleted or replaced while we expanded: the replacement got
			// its settings from its own expansion.
			zd.mu.Unlock()
			res.Zones--
			continue
		}
		if err != nil {
			res.Failed++
			lg.Error("dynamic zone: template did not expand on reload; keeping the zone's outbound settings", "zone", item.Key, "template", template, "err", err)
			zd.setErrorLocked(TemplateWarning, "template %q: %v; keeping the zone's previous outbound settings", template, err)
			zd.mu.Unlock()
			continue
		}
		if !outboundEqual(zd.outboundLocked(), out) {
			res.Changed++
			lg.Info("dynamic zone: outbound settings follow the template", "zone", item.Key, "template", template,
				"notify", peerAddrs(out.Notify), "downstreams", len(out.Downstreams))
		}
		zd.setOutboundLocked(out)
		if _, had := zd.Errors[TemplateWarning]; had {
			zd.clearErrorLocked(TemplateWarning)
		}
		zd.mu.Unlock()
	}
	return res
}
