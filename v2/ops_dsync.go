/*
 * Copyright (c) Johan Stenstam, johani@johani.org
 */
package tdns

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	imrcore "github.com/johanix/tdns/v2/imr"

	core "github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
)

// publishedDsyncRRs returns a COPY of the DSYNC records already published at an
// owner, and is the only thing that should read them.
//
// Copy, not alias. The published RRset's backing array usually has spare
// capacity -- a zone-file load sizes slices generously -- so appending onto it
// writes a synthesized DSYNC record straight into the live RRset, visible to
// queries, with no serial bump and no journal entry. That failure is invisible
// until a zone happens to have the capacity.
//
// An owner can also exist without a DSYNC RRset -- _dsync.<zone> may carry a
// TXT and nothing else -- and an owner with no RRtypes at all is a dereference
// away from taking the process down. Neither is a reason to fail publication:
// both mean "nothing published yet", which is the case the caller exists to fix.
//
// Extracted so the tests exercise this rather than restating it. They used to
// re-implement the guard inline, which meant they would have gone on passing if
// the production path regressed to an unsafe dereference.
func publishedDsyncRRs(owner *OwnerData) []dns.RR {
	if owner == nil || owner.RRtypes == nil {
		return nil
	}
	existing, ok := owner.RRtypes.Get(core.TypeDSYNC)
	if !ok {
		return nil
	}
	return append(make([]dns.RR, 0, len(existing.RRs)), existing.RRs...)
}

// publishedDsyncSchemes reports which DSYNC schemes an existing RRset already
// carries, so PublishDsyncRRs can leave those alone and synthesize only the
// rest. Anything that is not a DSYNC record is ignored rather than treated as
// an error: the caller's job is to add what is missing, not to police what the
// operator put there.
func publishedDsyncSchemes(rrs []dns.RR) map[core.DsyncScheme]bool {
	out := map[core.DsyncScheme]bool{}
	for _, rr := range rrs {
		prr, ok := rr.(*dns.PrivateRR)
		if !ok {
			continue
		}
		if d, ok := prr.Data.(*core.DSYNC); ok {
			out[d.Scheme] = true
		}
	}
	return out
}

// DsyncPublication is what a childsync zone still has to get published for
// its DSYNC service to be discoverable and usable: the delta between what the
// configuration asks for and what the zone serves. It is what PublishDsyncRRs
// sends to this server's own zone, and what a childsync-proxy hands to the
// parent primary it fronts instead (docs/2026-09-08-childsync-proxy.md §5.2).
type DsyncPublication struct {
	// DsyncRRs is the _dsync.<zone> RRset to publish -- the records already
	// there plus one per (type, scheme) for every configured scheme that has
	// none -- and, for the API scheme, the URI and TXT at its target. Sent
	// whole, and only when something in it is new: re-adding a published
	// record is a no-op in the zone, and this is how the RRset has always
	// been sent. Empty when every configured scheme is already published.
	DsyncRRs []dns.RR
	// SVCBRRs are the bootstrap SVCB reconcile actions at the UPDATE target,
	// derived from the bound delegation policy: adds and deletes.
	SVCBRRs []dns.RR
	// AddressRRs are the A/AAAA records at the targets of the schemes being
	// published that the zone does not already carry.
	AddressRRs []dns.RR
	// Synthesized counts the DSYNC records this build made for schemes not
	// yet published; Published counts the ones the zone already has. Their
	// combination is what separates "nothing to do" from "nothing
	// configured", which PublishDsyncRRs reports differently.
	Synthesized, Published int
}

// Actions is the update, in the order PublishDsyncRRs has always sent it:
// the DSYNC RRset with the API service description, the SVCB reconcile, then
// the addresses.
func (p *DsyncPublication) Actions() []dns.RR {
	out := make([]dns.RR, 0, len(p.DsyncRRs)+len(p.SVCBRRs)+len(p.AddressRRs))
	out = append(out, p.DsyncRRs...)
	out = append(out, p.SVCBRRs...)
	out = append(out, p.AddressRRs...)
	return out
}

// Empty reports that the served zone already carries the whole advertisement.
func (p *DsyncPublication) Empty() bool {
	return len(p.DsyncRRs) == 0 && len(p.SVCBRRs) == 0 && len(p.AddressRRs) == 0
}

// rootDsyncOwnerNotice says once per process where a root zone's DSYNC now is.
var rootDsyncOwnerNotice sync.Once

// legacyRootDsyncOwner is where builds before #757 put the root's DSYNC RRset.
const legacyRootDsyncOwner = "_dsync.root."

// Every RR added to the DSYNC RRset below goes through core.RRset.Add, which
// refuses a duplicate, rather than through a plain append.
//
// This function is re-run: SetupZoneSync calls it, and the management API
// exposes it directly. With a plain append, each run added another identical
// copy of every record it publishes, so a zone accumulated duplicate DSYNC,
// URI, TXT and SVCB records at its _dsync owner -- observed while testing the
// DSYNC API scheme. The address-RR paths in this file already guarded; these
// did not.

// BuildDsyncPublication computes what this zone still has to publish for its
// DSYNC service, and publishes nothing. It reads the served zone and the
// childsync configuration; a re-run against a zone that carries the result
// builds an empty publication, which is what makes it safe to run on every
// refresh.
func (zd *ZoneData) BuildDsyncPublication() (*DsyncPublication, error) {
	lg.Debug("BuildDsyncPublication", "zone", zd.ZoneName)
	if dns.Fqdn(zd.ZoneName) == "." {
		rootDsyncOwnerNotice.Do(func() {
			lg.Info("the root's DSYNC RRset is published at _dsync. (RFC 9859), no longer at _dsync.root.;"+
				" a child on an older build looks for it at the old name and finds nothing",
				"zone", zd.ZoneName)
		})
		// A DSYNC RRset still at the old name is left alone: it may be the
		// operator's, and one in the zone file would come back at the next
		// load. But while it is served, a child on an older build still acts
		// on it, so say so every time.
		if old, err := zd.GetOwner(legacyRootDsyncOwner); err == nil {
			if rrs := publishedDsyncRRs(old); len(rrs) > 0 {
				lg.Warn("the root zone serves a DSYNC RRset at "+legacyRootDsyncOwner+", the name builds before #757 used;"+
					" the root's DSYNC is at _dsync. and the old RRset should be removed",
					"zone", zd.ZoneName, "owner", legacyRootDsyncOwner, "records", len(rrs))
			}
		}
	}
	rrset := core.RRset{
		Name: zd.ZoneName,
	}

	// An existing DSYNC record is the operator's and is never rewritten -- but
	// the guard is PER SCHEME, not all-or-nothing.
	//
	// All-or-nothing meant that adding a scheme to a zone which already
	// published DSYNC records did nothing whatsoever, silently: no record, no
	// error, no warning. The documented remedy was to unpublish the RRset and
	// republish it, which also threw away the operator's own records and, until
	// recently, could not run at all because the delete it built did not parse.
	//
	// So: whatever is already published stays exactly as it is, and only
	// schemes with no DSYNC record of their own are synthesized.
	owner, err := zd.GetOwner(imrcore.DsyncOwnerName(zd.ZoneName))
	if err != nil {
		return nil, fmt.Errorf("BuildDsyncPublication: error fetching _dsync owner for zone %s: %v", zd.ZoneName, err)
	}
	if owner != nil {
		// Copy, do not alias. The published RRset's backing array usually has
		// spare capacity -- zone-file load sizes slices generously -- so an
		// append onto it below would write a synthesized DSYNC record straight
		// into the live RRset, visible to queries, with no serial bump and no
		// journal entry. The bug is invisible until a zone happens to have the
		// capacity, which makes it exactly the kind that survives testing.
		rrset.RRs = publishedDsyncRRs(owner)
	}
	publishedSchemes := publishedDsyncSchemes(rrset.RRs)
	alreadyPublished := len(rrset.RRs)

	ttl := 7200
	addr_rrs := []dns.RR{}
	synthesized := 0

	MaybeAddAddressRR := func(target, addr string) error {
		var addrstr string
		var addr_rr dns.RR
		var err error
		if strings.Contains(addr, ":") {
			addrstr = fmt.Sprintf("%s %d IN AAAA %s", target, ttl, addr)
			addr_rr, err = dns.NewRR(addrstr)
		} else {
			addrstr = fmt.Sprintf("%s %d IN A %s", target, ttl, addr)
			addr_rr, err = dns.NewRR(addrstr)
		}
		if err != nil {
			lg.Error("failed to create address RR", "rr", addrstr, "err", err)
			return err
		}
		for _, existing_rr := range addr_rrs {
			if dns.IsDuplicate(existing_rr, addr_rr) {
				return nil // Duplicate found, do not add
			}
		}
		addr_rrs = append(addr_rrs, addr_rr)
		return nil
	}

	dsc := ChildSyncConfig()
	lg.Debug("defined DSYNC schemes", "zone", zd.ZoneName, "schemes", dsc.Schemes)

	for _, scheme := range dsc.Schemes {
		lg.Debug("checking DSYNC scheme", "zone", zd.ZoneName, "scheme", scheme)
		if sv, known := core.StringToScheme[strings.ToUpper(scheme)]; known && publishedSchemes[sv] {
			lg.Debug("DSYNC scheme already published, leaving it alone",
				"zone", zd.ZoneName, "scheme", scheme)
			continue
		}
		switch s := strings.ToUpper(scheme); s {
		case "NOTIFY":
			target := expandDsyncTemplate(dsc.Notify.Target, zd.ZoneName)
			if _, ok := dns.IsDomainName(target); !ok {
				return nil, fmt.Errorf("zone %s: invalid DSYNC notify target: %s", zd.ZoneName, target)
			}

			port := dsc.Notify.Port
			if port == 0 {
				return nil, fmt.Errorf("zone %s: no notify port found, config broken", zd.ZoneName)
			}

			notifyTypes := dsc.Notify.Types
			if len(notifyTypes) == 0 {
				return nil, fmt.Errorf("zone %s: no notify types found, config broken", zd.ZoneName)
			}
			for _, t := range notifyTypes {
				foo := fmt.Sprintf("%s %d IN DSYNC %s %s %d %s", imrcore.DsyncOwnerName(zd.ZoneName), ttl, t, s, port, target)
				dsyncrr, err := dns.NewRR(foo)
				if err != nil {
					lg.Error("failed to create DSYNC RR", "rr", foo, "err", err)
					return nil, err
				}
				rrset.Add(dsyncrr)
				synthesized++
			}

			notifyAddresses := dsc.Notify.Addresses
			if len(notifyAddresses) == 0 {
				return nil, fmt.Errorf("zone %s: no notify addresses found, config broken", zd.ZoneName)
			}
			for _, addr := range notifyAddresses {
				if err := MaybeAddAddressRR(target, addr); err != nil {
					return nil, err
				}
			}

		case "UPDATE":
			target := expandDsyncTemplate(dsc.Update.Target, zd.ZoneName)
			if _, ok := dns.IsDomainName(target); !ok {
				return nil, fmt.Errorf("zone %s: invalid DSYNC update target: %s", zd.ZoneName, target)
			}

			port := dsc.Update.Port
			if port == 0 {
				return nil, fmt.Errorf("zone %s: no update port found, config broken", zd.ZoneName)
			}

			updateTypes := dsc.Update.Types
			if len(updateTypes) == 0 {
				return nil, fmt.Errorf("zone %s: no update types found, config broken", zd.ZoneName)
			}
			for _, t := range updateTypes {
				foo := fmt.Sprintf("%s %d IN DSYNC %s %s %d %s", imrcore.DsyncOwnerName(zd.ZoneName), ttl, t, s, port, target)
				dsyncrr, err := dns.NewRR(foo)
				if err != nil {
					lg.Error("failed to create DSYNC RR", "rr", foo, "err", err)
					return nil, err
				}
				rrset.Add(dsyncrr)
				synthesized++
			}

			updateAddresses := dsc.Update.Addresses
			if len(updateAddresses) == 0 {
				return nil, fmt.Errorf("zone %s: no update addresses found, config broken", zd.ZoneName)
			}
			for _, addr := range updateAddresses {
				if err := MaybeAddAddressRR(target, addr); err != nil {
					return nil, err
				}
			}

		case "API":
			// Unlike NOTIFY and UPDATE, the target is not a host that
			// receives DNS: it is where the service description lives. The
			// DSYNC record points at it, and the URI and TXT published there
			// say what the endpoint is and what dialect it speaks.
			//
			// All three go into the same UpdateRequest below, and that is
			// load bearing rather than tidiness: a child that resolved the
			// DSYNC record but not yet the URI cannot do anything except
			// fail. One update, one serial bump, all three visible together.
			apiconf := dsc.Api.WithDefaults()
			if err := apiconf.Validate(); err != nil {
				return nil, fmt.Errorf("zone %s: %v", zd.ZoneName, err)
			}

			target := expandDsyncTemplate(apiconf.Target, zd.ZoneName)
			if _, ok := dns.IsDomainName(target); !ok {
				return nil, fmt.Errorf("zone %s: invalid DSYNC api target: %s", zd.ZoneName, target)
			}

			for _, t := range apiconf.Types {
				foo := fmt.Sprintf("%s %d IN DSYNC %s %s %d %s", imrcore.DsyncOwnerName(zd.ZoneName), ttl, t, s, apiconf.Port, target)
				dsyncrr, err := dns.NewRR(foo)
				if err != nil {
					lg.Error("failed to create DSYNC RR", "rr", foo, "err", err)
					return nil, err
				}
				rrset.Add(dsyncrr)
				synthesized++
			}

			uriRR, err := dsyncApiUriRR(target, apiconf, uint32(ttl))
			if err != nil {
				return nil, fmt.Errorf("zone %s: %v", zd.ZoneName, err)
			}
			txtRR := dsyncApiTxtRR(target, apiconf, uint32(ttl))
			rrset.Add(uriRR)
			rrset.Add(txtRR)
			lg.Info("added DSYNC API service description", "zone", zd.ZoneName,
				"target", target, "uri", uriRR.Target, "dialect", apiconf.Dialect)

			// Optional for this scheme: the URI's authority resolves by
			// ordinary means, and is often a name this zone does not serve.
			for _, addr := range apiconf.Addresses {
				if err := MaybeAddAddressRR(target, addr); err != nil {
					return nil, err
				}
			}

		default:
			lg.Warn("unknown DSYNC scheme, ignoring", "scheme", scheme)
			continue
		}
	}

	pub := &DsyncPublication{
		SVCBRRs:     zd.bootstrapSVCBActions(uint32(ttl)),
		Synthesized: synthesized,
		Published:   alreadyPublished,
	}
	// The RRset is sent only when something in it is new. With every
	// configured scheme already published there is nothing to say about
	// DSYNC, however many records the zone carries.
	if synthesized > 0 {
		pub.DsyncRRs = rrset.RRs
	}

	for _, addr_rr := range addr_rrs {
		new_addr := false
		owner, err := zd.GetOwner(addr_rr.Header().Name)
		if err != nil {
			return nil, fmt.Errorf("error fetching owner for address %s: %v", addr_rr.Header().Name, err)
		}

		if owner == nil {
			owner = &OwnerData{
				Name:    addr_rr.Header().Name,
				RRtypes: NewRRTypeStore(),
			}
		}

		rrtype := addr_rr.Header().Rrtype
		if _, exists := owner.RRtypes.Get(rrtype); !exists {
			new_addr = true
		} else {
			duplicate := false
			for _, existing_rr := range owner.RRtypes.GetOnlyRRSet(rrtype).RRs {
				if dns.IsDuplicate(existing_rr, addr_rr) {
					duplicate = true
					break
				}
			}
			if !duplicate {
				new_addr = true
			}
		}
		if new_addr {
			pub.AddressRRs = append(pub.AddressRRs, addr_rr)
		}
	}

	return pub, nil
}

// PublishDsyncRRs builds the publication and installs it in this server's own
// copy of the zone through a ZONE-UPDATE. The build is BuildDsyncPublication;
// this is the tdns-auth half, where the zone this server serves is the zone
// to publish into.
func (zd *ZoneData) PublishDsyncRRs(ctx context.Context) error {
	lg.Debug("PublishDsyncRRs", "zone", zd.ZoneName)
	pub, err := zd.BuildDsyncPublication()
	if err != nil {
		return err
	}

	if pub.Synthesized == 0 {
		// Every configured scheme is already published. SVCB still has to
		// be reconciled independently: a policy edit must update the
		// advertisement even when the DSYNC RRset did not change.
		if pub.Published == 0 && len(pub.SVCBRRs) == 0 {
			return fmt.Errorf("no DSYNC RRs added for zone %s", zd.ZoneName)
		}
		if pub.Published > 0 && len(pub.SVCBRRs) == 0 {
			lg.Debug("every configured DSYNC scheme is already published and bootstrap SVCB matches, nothing to do",
				"zone", zd.ZoneName, "records", pub.Published)
			return nil
		}
	}

	ur := UpdateRequest{
		Cmd:            "ZONE-UPDATE",
		ZoneName:       zd.ZoneName,
		Description:    fmt.Sprintf("Publish DSYNC RRs for zone %s", zd.ZoneName),
		Actions:        pub.Actions(),
		InternalUpdate: true,
	}

	// ctx as well as the timer: UpdateQ is unbuffered, so a stopped updater
	// leaves this parked for the full timeout, and an operator-invoked publish
	// should not outlive the request (or hold up shutdown) waiting for a queue
	// nothing is reading.
	select {
	case zd.KeyDB.UpdateQ <- ur:
	case <-ctx.Done():
		return fmt.Errorf("PublishDsyncRRs: %w while sending update for zone %s", ctx.Err(), zd.ZoneName)
	case <-time.After(5 * time.Second):
		return fmt.Errorf("PublishDsyncRRs: timeout sending update for zone %s", zd.ZoneName)
	}

	return nil
}

// expandDsyncTemplate fills {ZONENAME} in a target template. A target is any
// name the operator picks, not one RFC 9859 fixes, so the root keeps its
// "root" spelling here: "{ZONENAME}" as "" would make "updates.{ZONENAME}"
// the TLD updates. and "dsync-api.{ZONENAME}" the broken "dsync-api..".
func expandDsyncTemplate(tpl, zonename string) string {
	if tpl == "" {
		return ""
	}
	label := zonename
	if dns.Fqdn(zonename) == "." {
		label = "root"
	}
	return dns.Fqdn(strings.Replace(tpl, "{ZONENAME}", label, 1))
}

// DsyncUpdateTargetName computes the DSYNC UPDATE target name for a parent zone
// from the global config. Returns empty string if not configured.
func DsyncUpdateTargetName(zonename string) string {
	return expandDsyncTemplate(ChildSyncConfig().Update.Target, zonename)
}

func dsyncUpdateTargetIsZoneApex(zone, target string) bool {
	return target != "" && dns.CanonicalName(dns.Fqdn(target)) == dns.CanonicalName(dns.Fqdn(zone))
}

// newBootstrapSVCB is the SVCB record the UPDATE Receiver publishes at the
// DSYNC target (draft-ietf-dnsop-delegation-mgmt-via-ddns-03 §"Publishing
// Supported Bootstrap Methods"): the bootstrap methods it supports, and the
// encrypted transports it also takes UPDATEs over. Its SvcParams are in key
// order, the order they go on the wire, so that the record prints as it is
// packed; the `bootstrap` key, 65282, is last.
func newBootstrapSVCB(target string, methods []string, tr updateReceiverTransports, ttl uint32) (*dns.SVCB, error) {
	data, err := encodeBootstrapMethods(methods)
	if err != nil {
		return nil, err
	}
	// ServiceMode -- SvcPriority non-zero -- with TargetName ".", as the
	// draft requires. In AliasMode a TargetName of "." says the service does
	// not exist (RFC 9460 §2.5.1), and recipients MUST ignore any SvcParams
	// that are present (§2.4.2). In ServiceMode a TargetName of "." denotes
	// the owner name itself (§2.5.2), which is the intended meaning.
	//
	// It is also the difference between parseable and not. BIND 9.18
	// refuses an AliasMode SVCB carrying SvcParams outright -- "extra input
	// data" -- so a zone publishing one fails AXFR for those clients, and the
	// failure names the whole message rather than the record.
	svcb := imrcore.SVCBRecord{
		Priority: 1,
		Alpn:     tr.Alpn,
		Port:     tr.Port,
		DoHPath:  tr.DoHPath,
	}.RR(target, ttl)
	svcb.Value = append(svcb.Value, &dns.SVCBLocal{
		KeyCode: dns.SVCBKey(SvcbBootstrapKey),
		Data:    data,
	})
	return svcb, nil
}

// bootstrapSVCBReconcile is the update that makes the SVCB RRset at target
// the one record desired, or withdraws the record this server published when
// desired is nil.
//
// The whole record is compared (dns.IsDuplicate: SvcPriority, TargetName and
// every SvcParam), not the bootstrap value alone: a changed listener changes
// alpn or port and has to be republished, and a record an earlier version
// wrote -- the bootstrap methods as ASCII, or in AliasMode, which BIND 9.18
// refuses together with the zone transfer it is in -- is replaced by an
// ordinary publish rather than left for UnpublishDsyncRRs. The TTL is not
// compared, as before.
//
// With nothing desired, an RRset that carries no `bootstrap` SvcParam is not
// this server's, and is left alone.
func bootstrapSVCBReconcile(target string, desired *dns.SVCB, existing []dns.RR) []dns.RR {
	if target == "" {
		return nil
	}
	var svcbs []dns.RR
	for _, rr := range existing {
		if _, ok := rr.(*dns.SVCB); ok {
			svcbs = append(svcbs, rr)
		}
	}
	if desired == nil && !carriesBootstrapSVCB(svcbs) {
		return nil
	}
	if desired != nil && len(svcbs) == 1 && dns.IsDuplicate(svcbs[0], desired) {
		return nil
	}
	var out []dns.RR
	if len(svcbs) > 0 {
		out = append(out, &dns.SVCB{
			Hdr: dns.RR_Header{Name: target, Rrtype: dns.TypeSVCB, Class: dns.ClassANY},
		})
	}
	if desired != nil {
		out = append(out, desired)
	}
	return out
}

func (zd *ZoneData) bootstrapSVCBActions(ttl uint32) []dns.RR {
	// Only reconcile SVCB while this parent still offers UPDATE. Removing
	// "update" from parent.schemes does not withdraw a previously published
	// bootstrap SVCB; UnpublishDsyncRRs is the operator action that drops it.
	if !dsyncSchemeConfigured(ChildSyncConfig().Schemes, "update") {
		return nil
	}
	target := DsyncUpdateTargetName(zd.ZoneName)
	if target == "" {
		return nil
	}
	if dsyncUpdateTargetIsZoneApex(zd.ZoneName, target) {
		lgDns.Warn("refusing bootstrap SVCB reconcile at zone apex", "zone", zd.ZoneName, "target", target)
		return nil
	}
	var existing []dns.RR
	if owner, err := zd.GetOwner(target); err == nil && owner != nil {
		if rrset, ok := owner.RRtypes.Get(dns.TypeSVCB); ok {
			existing = rrset.RRs
		}
	}
	// No methods, no record: an empty bootstrap value is malformed.
	var desired *dns.SVCB
	if methods := zd.boundDelegationPolicy().BootstrapSVCBMethods(); len(methods) > 0 {
		svcb, err := newBootstrapSVCB(target, methods, currentUpdateReceiverTransports(), ttl)
		if err != nil {
			lgDns.Error("cannot build the bootstrap SVCB; leaving the published one as it is",
				"zone", zd.ZoneName, "target", target, "methods", methods, "err", err)
			return nil
		}
		desired = svcb
	}
	actions := bootstrapSVCBReconcile(target, desired, existing)
	if desired != nil && len(actions) > 0 {
		data, _ := bootstrapSVCBValue(desired)
		methods, _ := decodeBootstrapMethods(data)
		tr := currentUpdateReceiverTransports()
		lgDns.Info("publishing the bootstrap SVCB at the DSYNC UPDATE target",
			"zone", zd.ZoneName, "target", target, "bootstrap", formatBootstrapMethods(methods),
			"alpn", strings.Join(tr.Alpn, ","), "port", tr.Port, "dohpath", tr.DoHPath)
	}
	return actions
}

func (zd *ZoneData) UnpublishDsyncRRs(ctx context.Context) error {
	// A placeholder DSYNC record, used only to carry the owner name and type
	// into a delete. The class is set to ClassANY immediately below, which
	// removes the entire RRset, so none of the rdata values matter -- but the
	// string still has to PARSE, and DSYNC rdata is Type, Scheme, Port, Target
	// (see core/rr_dsync.go). The previous form omitted the leading type field
	// and quoted the scheme, so dns.NewRR failed on every zone and unpublish
	// could never do anything at all.
	dsync_str := fmt.Sprintf("%s 0 IN DSYNC CDS NOTIFY 53 .", imrcore.DsyncOwnerName(zd.ZoneName))

	anti_dsync, err := dns.NewRR(dsync_str)
	if err != nil {
		return fmt.Errorf("failed to create DSYNC RR: %v", err)
	}
	anti_dsync.Header().Class = dns.ClassANY // Delete DSYNC RRset

	actions := []dns.RR{anti_dsync}

	// The API scheme's service description lives at a separate name, so
	// dropping the DSYNC RRset alone would leave a URI and TXT behind
	// advertising an endpoint nothing points at any more. Removed in the same
	// update, in the same order they were published.
	if apiTarget := DsyncApiTargetName(zd.ZoneName); apiTarget != "" {
		anti_uri := &dns.URI{
			Hdr: dns.RR_Header{Name: apiTarget, Rrtype: dns.TypeURI, Class: dns.ClassANY},
		}
		anti_txt := &dns.TXT{
			Hdr: dns.RR_Header{Name: apiTarget, Rrtype: dns.TypeTXT, Class: dns.ClassANY},
		}
		actions = append(actions, anti_uri, anti_txt)
	}

	if updateTarget := DsyncUpdateTargetName(zd.ZoneName); updateTarget != "" && !dsyncUpdateTargetIsZoneApex(zd.ZoneName, updateTarget) {
		antiSVCB := &dns.SVCB{
			Hdr: dns.RR_Header{Name: updateTarget, Rrtype: dns.TypeSVCB, Class: dns.ClassANY},
		}
		antiKEY := &dns.KEY{DNSKEY: dns.DNSKEY{
			Hdr: dns.RR_Header{Name: updateTarget, Rrtype: dns.TypeKEY, Class: dns.ClassANY},
		}}
		actions = append(actions, antiSVCB, antiKEY)
	}

	select {
	case zd.KeyDB.UpdateQ <- UpdateRequest{
		Cmd:            "ZONE-UPDATE",
		ZoneName:       zd.ZoneName,
		Actions:        actions,
		InternalUpdate: true,
	}:
	case <-ctx.Done():
		return fmt.Errorf("UnpublishDsyncRRs: %w while sending update for zone %s", ctx.Err(), zd.ZoneName)
	case <-time.After(5 * time.Second):
		return fmt.Errorf("UnpublishDsyncRRs: timeout sending update for zone %s", zd.ZoneName)
	}

	return nil
}
