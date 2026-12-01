/*
 * Copyright (c) Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */
package tdns

import (
	"context"
	"errors"
	"fmt"

	core "github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
)

// PublishKeyRRs posts the KEY records of sak to the zone updater, bound to
// zd (UpdateRequest.Instance): a publication still queued when the zone is
// deleted and added again, or modified, does not put a key of zd's into the
// zone served under the name then, which may not hold it. That zone
// publishes its own key.
func (zd *ZoneData) PublishKeyRRs(sak *Sig0ActiveKeys) error {
	lgHandler.Debug("PublishKeyRRs: received request to publish KEY records", "zone", zd.ZoneName)
	if zd.Options[OptDontPublishKey] {
		return fmt.Errorf("zone %q does not allow KEY RR publication", zd.ZoneName)
	}

	if zd.KeyDB.UpdateQ == nil {
		return fmt.Errorf("PublishKeyRRs: KeyDB.UpdateQ is nil")
	}

	rrset := core.RRset{
		Name: zd.ZoneName,
	}

	for _, pkc := range sak.Keys {
		if !dns.IsSubDomain(zd.ZoneName, pkc.KeyRR.Header().Name) {
			lgHandler.Debug("PublishKeyRRs: SIG(0) key is not a subdomain of zone", "key", pkc.KeyRR.Header().Name, "zone", zd.ZoneName)
			return fmt.Errorf("PublishKeyRRs: SIG(0) key %q is not a subdomain of zone %q", pkc.KeyRR.Header().Name, zd.ZoneName)
		}
		rrset.RRs = append(rrset.RRs, &pkc.KeyRR)
	}

	zd.KeyDB.UpdateQ <- UpdateRequest{
		Cmd:            "ZONE-UPDATE",
		ZoneName:       zd.ZoneName,
		Actions:        rrset.RRs,
		InternalUpdate: true,
		Instance:       zd,
	}

	return nil
}

func (zd *ZoneData) UnpublishKeyRRs() error {
	anti_key_rr, err := dns.NewRR(fmt.Sprintf("%s 0 ANY KEY 0 0 0 AA==", zd.ZoneName))
	if err != nil {
		return err
	}

	zd.KeyDB.UpdateQ <- UpdateRequest{
		Cmd:            "ZONE-UPDATE",
		ZoneName:       zd.ZoneName,
		Actions:        []dns.RR{anti_key_rr},
		InternalUpdate: true,
	}

	return nil
}

// sig0KeyIsUsable reports whether any KEY published at name is backed by an
// active private key -- i.e. whether this zone can actually sign with what it
// has published.
//
// The distinction matters because a published KEY used to be taken as proof
// that the key situation was in hand. It is not: the record can outlive the
// private key, and then the zone can neither sign updates nor bootstrap, while
// looking from the outside exactly like one that can (#576).
func (zd *ZoneData) sig0KeyIsUsable(name string) bool {
	usable, _ := zd.verifyPublishedKeyRRs(name)
	return usable
}

// VerifyPublishedKeyRRs checks that every KEY published at name is backed by a
// private key this server actually holds, and warns about the ones that are
// not. It reports only whether the check could be CARRIED OUT; use
// sig0KeyIsUsable for the answer itself.
//
// name, not the zone apex. On a childsync zone the caller passes the
// DSYNC UPDATE target (updates.<zone>), where the apex is the wrong owner
// entirely: the check found no KEY there, concluded the zone had none, and
// minted an apex SIG(0) key nothing had asked for -- using the algorithm from
// the CHILD half of the delegationsync config, which on a parent is usually
// unset, so the whole call failed with "unknown keygen algorithm". On the child
// path name IS the apex, so nothing changes there.
//
// The generate-and-publish tail this function once had is gone. Publishing was
// never its job: the caller's own step 4 does it, for the right name and with
// the algorithm the caller was given, and reaches it in exactly the case this
// function is not called (no KEY published yet).
func (zd *ZoneData) VerifyPublishedKeyRRs(name string) error {
	_, err := zd.verifyPublishedKeyRRs(name)
	return err
}

// verifyPublishedKeyRRs is VerifyPublishedKeyRRs plus the answer it was already
// computing and throwing away: whether at least one published KEY has an active
// private key behind it.
func (zd *ZoneData) verifyPublishedKeyRRs(name string) (bool, error) {
	owner, err := zd.GetOwner(name)
	if err != nil {
		return false, err
	}
	if owner == nil || owner.RRtypes == nil {
		return false, nil // nothing published at name, nothing to verify
	}
	key_rrset, exist := owner.RRtypes.Get(dns.TypeKEY)
	numpubkeys := len(key_rrset.RRs)
	if !exist || numpubkeys == 0 {
		return false, nil
	}

	if numpubkeys > 1 {
		zd.Logger.Printf("Warning: %q has %d KEY records published. This is likely a mistake.", name, numpubkeys)
	}

	// A published KEY is only useful if we can sign with it.
	zd.Logger.Printf("VerifyPublishedKeyRRs(%q): KEY RRset exists. Checking availability of private key.", name)
	sak, err := zd.KeyDB.GetSig0Keys(name, Sig0StateActive)
	if err != nil {
		zd.Logger.Printf("Error from GetSig0Keys(%q, %s): %v", name, Sig0StateActive, err)
		return false, err
	}
	usable := false
	for _, pkey := range key_rrset.RRs {
		found := false
		published, ok := pkey.(*dns.KEY)
		if !ok {
			continue
		}
		pkeyid := published.KeyTag()
		for _, key := range sak.Keys {
			// The whole key, not the tag. A key tag is sixteen bits and is not
			// unique: an active keystore key can collide with an orphaned
			// published one, and on a tag-only match this reported the orphan
			// as usable and skipped publishing the active key. The zone then
			// looks prepared, signs with a key nobody can find, and every
			// signature fails to validate against the published record -- the
			// #576 failure again, reached by a different route and with no
			// warning at all, because the tag matched.
			if sameKeyRdata(&key.KeyRR, published) {
				found = true
				break
			}
		}
		if found {
			usable = true
			continue
		}
		zd.Logger.Printf("Warning: %q: no active private key for the published KEY with keyid=%d. This key should be removed.", name, pkeyid)
	}
	return usable, nil
}

// errBootstrapManual: the selected SIG(0) bootstrap method is manual, so no
// automatic ceremony was (or could be) sent. The draft's
// MANUAL-BOOTSTRAP-REQUIRED state seen from the child's side; callers with a
// per-load or retry loop treat it as "waiting for the operator", not as an
// error to retry or to log as such.
var errBootstrapManual = errors.New("manual SIG(0) bootstrap required by the parent")

// errBootstrapNoActiveKey: a path that may only re-upload an existing SIG(0)
// key (BADKEY recovery, #944) found none. It must not generate one.
var errBootstrapNoActiveKey = errors.New("no active SIG(0) key to bootstrap")

// errBootstrapAfterSend wraps a bootstrap failure that came after the parent
// accepted the UPDATE: the ceremony went out, only the local key state change
// failed. A poll counts such a bootstrap as sent (pollParentKeyState).
var errBootstrapAfterSend = errors.New("SIG(0) bootstrap UPDATE accepted, but the local key state was not updated")

// generateBootstrapSig0Key makes the zone's active SIG(0) key for a
// bootstrap that found none, under the zone keys lock (lockZoneKeys), and
// none for a ZoneData that has left Zones. A key another caller made while
// this one waited is left as the one to bootstrap: resp is then nil.
func (zd *ZoneData) generateBootstrapSig0Key(alg uint8) (*KeystoreResponse, error) {
	unlock, err := zd.lockZoneKeys("BootstrapSig0KeyWithParent")
	if err != nil {
		return nil, err
	}
	defer unlock()
	// A failed lookup is no proof that there is no active key: making one
	// then could leave the zone two.
	sak, err := zd.KeyDB.GetSig0Keys(zd.ZoneName, Sig0StateActive)
	if err != nil {
		return nil, err
	}
	if len(sak.Keys) > 0 {
		return nil, nil
	}
	return zd.KeyDB.Sig0KeyMgmt(nil, KeystorePost{
		Command:     "sig0-mgmt",
		SubCommand:  "generate",
		Zone:        zd.ZoneName,
		Algorithm:   alg,
		State:       Sig0StateActive,
		ParentState: 255, // XXX: FIXME johani 20250930
		Creator:     "bootstrap-sig0",
	})
}

func (zd *ZoneData) BootstrapSig0KeyWithParent(ctx context.Context, alg uint8) (string, UpdateResult, error) {
	return zd.bootstrapSig0KeyWithParent(ctx, alg, zd.zoneChildBootstrapMethods(), true)
}

func (zd *ZoneData) bootstrapSig0KeyWithParent(ctx context.Context, alg uint8, willing []string, allowGenerate bool) (string, UpdateResult, error) {
	return zd.bootstrapSig0KeyWithParentGated(ctx, alg, willing, allowGenerate, nil)
}

// bootstrapSig0KeyWithParentGated is bootstrapSig0KeyWithParent for an
// application client's parentsync bootstrap: gate, the client's hold on
// the zone, is given back once the key is in hand, before the parent is
// looked up, and the zone is checked again before the KEY goes to the
// signal names and right before the ceremony is sent. A nil gate does
// nothing.
func (zd *ZoneData) bootstrapSig0KeyWithParentGated(ctx context.Context, alg uint8, willing []string, allowGenerate bool,
	gate *parentExchangeGate) (string, UpdateResult, error) {
	// The zone's SIG(0) claim, held until the parent has answered: a zone
	// delete is refused meanwhile instead of taking the key the ceremony
	// carries, and a bootstrap is refused while a delete runs. Never waited
	// for, so it takes no place in the lock order.
	if zd.KeyDB != nil {
		release, err := zd.KeyDB.beginSig0Bootstrap(zd.ZoneName)
		if err != nil {
			return fmt.Sprintf("BootstrapSig0KeyWithParent(%q): %v", zd.ZoneName, err), UpdateResult{}, err
		}
		defer release()
	}

	if err := zd.resolveParentZone(); err != nil {
		return "", UpdateResult{}, fmt.Errorf("BootstrapSig0KeyWithParent(%q): %w", zd.ZoneName, err)
	}

	sak, err := zd.KeyDB.GetSig0Keys(zd.ZoneName, Sig0StateActive)
	if err != nil {
		return fmt.Sprintf("BootstrapSig0KeyWithParent(%q) failed to get SIG(0) active keys: %v", zd.ZoneName, err), UpdateResult{}, err
	}
	if len(sak.Keys) == 0 {
		if !allowGenerate {
			// Explicit: BADKEY re-bootstrap and other upload-only callers must
			// not invent a key. Do not rely on algorithm 0 being rejected.
			return fmt.Sprintf("BootstrapSig0KeyWithParent(%q): no active SIG(0) key to upload", zd.ZoneName),
				UpdateResult{}, fmt.Errorf("%w for zone %q", errBootstrapNoActiveKey, zd.ZoneName)
		}

		// Made under the zone keys lock, and only for a ZoneData still in
		// Zones (lockZoneKeys): a setup queued before a zone delete, or a
		// bootstrap that was running, makes no key for a zone that is gone.
		// Read again under the lock: a key another caller made meanwhile is
		// the one to bootstrap.
		resp, err := zd.generateBootstrapSig0Key(alg)
		if err != nil {
			return fmt.Sprintf("BootstrapSig0KeyWithParent(%q) failed to generate keypair: %v", zd.ZoneName, err), UpdateResult{}, err
		}
		if resp != nil {
			zd.Logger.Printf("%s", resp.Msg)
		}

		sak, err = zd.KeyDB.GetSig0Keys(zd.ZoneName, Sig0StateActive)
		if err != nil {
			return fmt.Sprintf("BootstrapSig0KeyWithParent(%q, after key generation) failed to get SIG(0) active keys: %v",
				zd.ZoneName, err), UpdateResult{}, err
		}
		if len(sak.Keys) == 0 {
			return fmt.Sprintf("BootstrapSig0KeyWithParent(%q, after key generation) failed to get SIG(0) active keys: %v",
				zd.ZoneName, err), UpdateResult{}, err
		}
	}

	if len(sak.Keys) == 0 {
		return "BootstrapSig0KeyWithParent: no active SIG(0) keys available", UpdateResult{}, fmt.Errorf("no active SIG(0) keys for zone %q", zd.ZoneName)
	}
	pkc := sak.Keys[0]

	// The rest asks the parent, and the claim alone holds the key from
	// here: an application client's hold goes back (gate).
	gate.release()

	// 2. Get the parent DSYNC RRset
	dsyncTarget, err := Globals.ImrEngine.LookupDSYNCTarget(ctx, zd.ZoneName, dns.TypeANY, core.SchemeUpdate)
	if err != nil {
		return fmt.Sprintf("BootstrapSig0KeyWithParent(%q) failed to lookup DSYNC target: %v", zd.ZoneName, err), UpdateResult{}, err
	}

	lgHandler.Info("BootstrapSig0KeyWithParent: DSYNC target found", "zone", zd.ZoneName, "target", dsyncTarget.RR)

	advertised, present, aerr := advertisedBootstrapMethods(ctx, Globals.ImrEngine, dsyncTarget,
		ParentSyncConfig().Update.AllowInsecure)
	if aerr != nil {
		// Retryable, not "no advertisement": see advertisedBootstrapMethods.
		return fmt.Sprintf("BootstrapSig0KeyWithParent(%q): %v", zd.ZoneName, aerr), UpdateResult{},
			fmt.Errorf("BootstrapSig0KeyWithParent(%q): %w", zd.ZoneName, aerr)
	}
	method, merr := selectChildBootstrapMethod(advertised, present, willing)
	if merr != nil {
		return fmt.Sprintf("BootstrapSig0KeyWithParent(%q): %v", zd.ZoneName, merr), UpdateResult{}, merr
	}
	lgHandler.Info("BootstrapSig0KeyWithParent: selected bootstrap method",
		"zone", zd.ZoneName, "method", method, "advertised", advertised, "willing", willing)
	if method == "manual" {
		// Not a failure: the parent said so (its SVCB advertisement, or the
		// child's own list), and the operator has to do the rest. Callers
		// that run on every zone load log this at Info, not Error.
		msg := fmt.Sprintf("BootstrapSig0KeyWithParent(%q): parent requires manual SIG(0) bootstrap; not sending KEY UPDATE", zd.ZoneName)
		return msg, UpdateResult{}, fmt.Errorf("%w for %s", errBootstrapManual, zd.ZoneName)
	}
	// A zone deleted while the parent was looked up sends nothing: the
	// parent would be asked to trust a key that the delete takes. The same
	// check as a rollover's once its key is made; a delete after it finds
	// the ceremony with the parent.
	if zd.removed.Load() {
		return fmt.Sprintf("BootstrapSig0KeyWithParent(%q): the zone was deleted or replaced; no KEY UPDATE sent", zd.ZoneName),
			UpdateResult{}, zd.noKeysForRemovedZone("BootstrapSig0KeyWithParent")
	}
	if method == "at-ns" {
		// An application client's zone, removed, replaced or handed over
		// while the parent was looked up: its KEY goes to no signal name.
		if err := gate.check(); err != nil {
			return fmt.Sprintf("BootstrapSig0KeyWithParent(%q): no KEY published, no KEY UPDATE sent", zd.ZoneName), UpdateResult{}, err
		}
		// The parent will look for this KEY at _sig0key.<child>._signal.<ns>
		// (atNsFindings) the moment the ceremony arrives, so it has
		// to be APPLIED, not merely queued, before the ceremony is sent; the
		// publish waits for the updater's verdict. The willing list only
		// offers at-ns when at least one signal name is publishable here, so
		// zero means the zone changed under us or the apply failed.
		if n := zd.publishSig0KeyAtSignalNames(ctx, []dns.RR{&pkc.KeyRR}); n == 0 {
			msg := fmt.Sprintf("BootstrapSig0KeyWithParent(%q): at-ns selected but the KEY could not be published at any _signal name", zd.ZoneName)
			return msg, UpdateResult{}, fmt.Errorf("at-ns bootstrap: no _sig0key._signal name for %s is in a zone this server is primary for", zd.ZoneName)
		}
	}

	// Right before the ceremony goes out: nothing is sent for an
	// application client's zone that was removed, replaced or handed over
	// while the parent was looked up or the KEY was published.
	if err := gate.check(); err != nil {
		return fmt.Sprintf("BootstrapSig0KeyWithParent(%q): no KEY UPDATE sent", zd.ZoneName), UpdateResult{}, err
	}
	return zd.sendSig0BootstrapCeremony(ctx, sak, dsyncTarget.Addresses)
}

// sendSig0BootstrapCeremony sends the bootstrap ceremony for sak's first key
// to the parent at addrs, and makes the key active once the parent has taken
// it. A parent that does not answer NOERROR is an error (bootstrapOutcome),
// with its rcode and EDE still in the UpdateResult. SendUpdate hands a
// refusal back with a nil error, and the callers that read only the error
// took a REFUSED for a success.
func (zd *ZoneData) sendSig0BootstrapCeremony(ctx context.Context, sak *Sig0ActiveKeys, addrs []string) (string, UpdateResult, error) {
	pkc := sak.Keys[0]

	// 3. Create the self-signed bootstrap ceremony "DEL <child> ANY KEY" +
	// "ADD <child> KEY" (draft-ietf-dnsop-delegation-mgmt-via-ddns-02
	// §"Bootstrapping the Child's Key"). The DEL removes any previously
	// published keys for this child; the parent UPDATE Receiver MUST defer it
	// until this new key is validated, so it never evicts an already-trusted
	// key on an un-validated bootstrap. RemoveRRset builds the class-ANY RRset
	// delete (CreateUpdate's Remove would emit class-NONE per-RR deletes).
	msg := new(dns.Msg)
	msg.SetUpdate(zd.GetParent())
	msg.RemoveRRset([]dns.RR{&pkc.KeyRR}) // DEL <child> ANY KEY
	msg.Insert([]dns.RR{&pkc.KeyRR})      // ADD <child> KEY
	msg.SetEdns0(1232, true)              // OPT RR so the parent can return EDE

	msg, err := SignMsg(*msg, zd.ZoneName, sak)
	if err != nil {
		return fmt.Sprintf("BootstrapSig0KeyWithParent(%q) failed to sign message: %v", zd.ZoneName, err), UpdateResult{}, err
	}

	// 4. Send the message to the parent
	rcode, ur, err := SendUpdate(ctx, msg, zd.GetParent(), addrs)
	if err != nil {
		return fmt.Sprintf("BootstrapSig0KeyWithParent(%q) failed to send update message: %v", zd.ZoneName, err), ur, bootstrapOutcome(ur, err)
	}

	if rcode == dns.RcodeSuccess {
		tx, err := zd.KeyDB.Begin("BootstrapSig0KeyWithParent")
		if err != nil {
			return fmt.Sprintf("BootstrapSig0KeyWithParent(%q) failed to begin transaction: %v", zd.ZoneName, err), UpdateResult{}, fmt.Errorf("%w: %v", errBootstrapAfterSend, err)
		}
		var sig0InvalidateZones []string
		defer func() {
			if err != nil {
				tx.Rollback()
				return
			}
			if cerr := tx.Commit(); cerr != nil {
				return
			}
			for _, zone := range sig0InvalidateZones {
				zd.KeyDB.invalidateSig0Cache(zone)
			}
		}()

		// 5. Change state of the new key from "created" to "active".
		kp := KeystorePost{
			Command:    "sig0-mgmt",
			SubCommand: "setstate",
			Keyname:    pkc.KeyRR.Header().Name,
			Keyid:      uint16(pkc.KeyRR.KeyTag()),
			State:      Sig0StateActive,
		}

		resp, err := zd.KeyDB.Sig0KeyMgmt(tx, kp)
		if err != nil {
			str := fmt.Sprintf("BootstrapSig0KeyWithParent(%q) failed to change state of key %d to active: %v",
				zd.ZoneName, pkc.KeyRR.KeyTag(), err)
			zd.Logger.Print(str)
			return str, UpdateResult{}, fmt.Errorf("%w: %s", errBootstrapAfterSend, str)
		}
		if resp.Error {
			return fmt.Sprintf("BootstrapSig0KeyWithParent(%q) failed to change state of key %d to active: %v",
				zd.ZoneName, pkc.KeyRR.KeyTag(), resp.ErrorMsg), UpdateResult{}, fmt.Errorf("%w: %s", errBootstrapAfterSend, resp.ErrorMsg)
		}
		sig0InvalidateZones = resp.BulkSig0InvalidateZones
		zd.Logger.Printf("%s", resp.Msg)
	}

	return fmt.Sprintf("BootstrapSig0KeyWithParent(%q) sent update message; received rcode %s back", zd.ZoneName, dns.RcodeToString[rcode]), ur, bootstrapOutcome(ur, nil)
}

// rolloverLookupDSYNCTarget and rolloverSendUpdate are the parent exchanges
// RolloverSig0KeyWithParent makes; a test replaces them to play the parent.
var rolloverLookupDSYNCTarget = func(ctx context.Context, zone string) (*DsyncTarget, error) {
	return Globals.ImrEngine.LookupDSYNCTarget(ctx, zone, dns.TypeANY, core.SchemeUpdate)
}
var rolloverSendUpdate = SendUpdate

// Who holds a zone's SIG(0) claim (claimZoneSig0).
const (
	sig0ClaimRollover  = "rollover"
	sig0ClaimBootstrap = "bootstrap"
	sig0ClaimDelete    = "delete"
)

// errSig0ZoneBusy: a SIG(0) rollover, a SIG(0) bootstrap or a delete holds
// the zone's SIG(0) claim, and another of them was refused, not queued.
// The delegation syncher retries a refused setup with its backoff.
var errSig0ZoneBusy = errors.New("the zone's SIG(0) key is busy")

// claimZoneSig0 claims zone for holder, a SIG(0) rollover or bootstrap or
// a zone delete,
// and the func it returns gives the claim back. While the claim is held a
// second claim is refused, not queued, and the holder is returned instead
// of the func. sig0RolloverMu is held only in here and in the release, so
// the claim is never waited for and takes no place in any lock order.
func (kdb *KeyDB) claimZoneSig0(zone, holder string) (release func(), heldBy string) {
	zone = core.CanonicalizeName(dns.Fqdn(zone))
	kdb.sig0RolloverMu.Lock()
	defer kdb.sig0RolloverMu.Unlock()
	if h := kdb.sig0Rollovers[zone]; h != "" {
		return nil, h
	}
	if kdb.sig0Rollovers == nil {
		kdb.sig0Rollovers = map[string]string{}
	}
	kdb.sig0Rollovers[zone] = holder
	return func() {
		kdb.sig0RolloverMu.Lock()
		delete(kdb.sig0Rollovers, zone)
		kdb.sig0RolloverMu.Unlock()
	}, ""
}

// beginSig0Rollover claims zone for one SIG(0) rollover, and the func it
// returns gives the claim back. Refused while another rollover of the zone
// runs: two rollovers of one zone would each get a new key accepted by the
// parent and each make its own key active. Refused too while the zone is
// being deleted (beginZoneDelete).
func (kdb *KeyDB) beginSig0Rollover(zone string) (func(), error) {
	release, heldBy := kdb.claimZoneSig0(zone, sig0ClaimRollover)
	switch heldBy {
	case "":
		return release, nil
	case sig0ClaimDelete:
		return nil, fmt.Errorf("zone %s is being deleted; no rollover started", core.CanonicalizeName(dns.Fqdn(zone)))
	case sig0ClaimBootstrap:
		return nil, fmt.Errorf("a SIG(0) key bootstrap for %s is running; no rollover started", core.CanonicalizeName(dns.Fqdn(zone)))
	}
	return nil, fmt.Errorf("a SIG(0) rollover for %s is already running", core.CanonicalizeName(dns.Fqdn(zone)))
}

// beginSig0Bootstrap claims zone for one SIG(0) bootstrap, from its key to
// the parent's answer, and the func it returns gives the claim back. A
// zone delete is refused while it holds the claim, as during a rollover:
// the ceremony carries the zone's key, and a delete that took the key
// meanwhile could leave the parent trusting a key whose private half is
// gone. A bootstrap is refused, wrapped in errSig0ZoneBusy, while a delete,
// a rollover or another bootstrap of the zone holds it: none of them has a
// use for a ceremony that runs alongside it.
func (kdb *KeyDB) beginSig0Bootstrap(zone string) (func(), error) {
	release, heldBy := kdb.claimZoneSig0(zone, sig0ClaimBootstrap)
	zone = core.CanonicalizeName(dns.Fqdn(zone))
	switch heldBy {
	case "":
		return release, nil
	case sig0ClaimDelete:
		return nil, fmt.Errorf("%w: zone %s is being deleted; no bootstrap started", errSig0ZoneBusy, zone)
	case sig0ClaimRollover:
		return nil, fmt.Errorf("%w: a SIG(0) rollover for %s is running; no bootstrap started", errSig0ZoneBusy, zone)
	}
	return nil, fmt.Errorf("%w: a SIG(0) key bootstrap for %s is already running", errSig0ZoneBusy, zone)
}

// beginZoneDelete claims zone for a zone delete, so that the delete and a
// SIG(0) rollover of the zone never overlap, and the func it returns gives
// the claim back. Refused while a rollover holds the claim: from its new
// key to the parent's answers a rollover cannot be undone, and a delete
// that took the keys meanwhile could leave the parent trusting a key whose
// private half is gone. Not waited for either: the rollover's UPDATEs can
// take network timeouts, and the delete holds templateApplyMu.
func (kdb *KeyDB) beginZoneDelete(zone string) (func(), error) {
	release, heldBy := kdb.claimZoneSig0(zone, sig0ClaimDelete)
	switch heldBy {
	case "":
		return release, nil
	case sig0ClaimRollover:
		return nil, fmt.Errorf("zone %s not deleted: a SIG(0) key rollover is in progress; try again when it finishes", core.CanonicalizeName(dns.Fqdn(zone)))
	case sig0ClaimBootstrap:
		return nil, fmt.Errorf("zone %s not deleted: a SIG(0) key bootstrap is in progress; try again when it finishes", core.CanonicalizeName(dns.Fqdn(zone)))
	}
	return nil, fmt.Errorf("zone %s not deleted: another delete of it is in progress", core.CanonicalizeName(dns.Fqdn(zone)))
}

// Returns msg, old keyid, new keyid, error, UpdateResult
//
// No keystore transaction is held across an UPDATE to the parent, or every
// other keystore writer would wait for the parent. The new key is committed
// before the parent is asked to trust it, and the local state changes are a
// second short transaction once the parent has accepted the roll. One
// rollover per zone at a time, and none while the zone is being deleted,
// nor a delete while it runs (beginSig0Rollover, beginZoneDelete).
func (zd *ZoneData) RolloverSig0KeyWithParent(ctx context.Context, alg uint8, action string) (string, uint16, uint16, UpdateResult, error) {
	return zd.rolloverSig0KeyWithParent(ctx, alg, action, nil)
}

// rolloverSig0KeyWithParent is RolloverSig0KeyWithParent with gate, an
// application client's hold on the zone (parentExchangeGate): given back
// once the rollover has its claim, before the parent is looked up, taken
// again for the new key, and the zone checked again right before each
// UPDATE. A new key that is never sent is discarded, as for any rollover
// that stops before its ADD. A nil gate does nothing.
func (zd *ZoneData) rolloverSig0KeyWithParent(ctx context.Context, alg uint8, action string,
	gate *parentExchangeGate) (string, uint16, uint16, UpdateResult, error) {
	release, err := zd.KeyDB.beginSig0Rollover(zd.ZoneName)
	if err != nil {
		return "", 0, 0, UpdateResult{}, fmt.Errorf("RolloverSig0KeyWithParent(%q): %w", zd.ZoneName, err)
	}
	defer release()

	// 1. Get the parent zone
	if err := zd.resolveParentZone(); err != nil {
		return "", 0, 0, UpdateResult{}, fmt.Errorf("RolloverSig0KeyWithParent(%q): %w", zd.ZoneName, err)
	}

	// The DSYNC lookup asks the network: an application client's hold
	// goes back first (gate), and the claim keeps the zone's delete out.
	gate.release()

	// 2. Get the parent DSYNC RRset
	dsyncTarget, err := rolloverLookupDSYNCTarget(ctx, zd.ZoneName)
	if err != nil {
		return "", 0, 0, UpdateResult{}, fmt.Errorf("RolloverSig0KeyWithParent(%q) failed to lookup DSYNC target: %v", zd.ZoneName, err)
	}
	lgHandler.Info("RolloverSig0KeyWithParent: DSYNC target found", "zone", zd.ZoneName)

	//	if action == "complete" || action == "add" {
	sak, err := zd.KeyDB.GetSig0Keys(zd.ZoneName, Sig0StateActive)
	if err != nil {
		return "", 0, 0, UpdateResult{}, fmt.Errorf("RolloverSig0KeyWithParent(%q) failed to get SIG(0) active keys: %v", zd.ZoneName, err)
	}
	if len(sak.Keys) == 0 {
		return "", 0, 0, UpdateResult{}, fmt.Errorf("RolloverSig0KeyWithParent(%q): no active SIG(0) keys found", zd.ZoneName)
	}
	oldkey := sak.Keys[0]

	// 3. Generate a new key, unless the zone has gone meanwhile
	// (generateRolloverSig0Key). The key is taken from the result: a query
	// for created keys can find an older one. For an application client
	// under its hold again, checked again first: no key for a zone that
	// was handed over or replaced while the parent was looked up.
	unhold, err := gate.rehold()
	if err != nil {
		return "", 0, 0, UpdateResult{}, err
	}
	kpresp, err := zd.generateRolloverSig0Key(alg)
	unhold()
	if errors.Is(err, errRolloverZoneGone) {
		return "", 0, 0, UpdateResult{}, fmt.Errorf("RolloverSig0KeyWithParent(%q): %w; no new key was made", zd.ZoneName, err)
	}
	if err != nil {
		return "", 0, 0, UpdateResult{}, fmt.Errorf("RolloverSig0KeyWithParent(%q) failed to generate keypair: %v", zd.ZoneName, err)
	}
	pkc := kpresp.GeneratedSig0Key
	if pkc == nil {
		return "", 0, 0, UpdateResult{}, fmt.Errorf("RolloverSig0KeyWithParent(%q): key generation returned no key", zd.ZoneName)
	}
	zd.Logger.Printf("%s", kpresp.Msg)
	// A delete that marked the zone while the key was being made waited
	// for it (removeZoneKeys): the key went with the zone's keys, or was
	// kept and counted with them. The parent is not asked to trust it, and
	// the key is left as it is, since a delete with --keep-keys has
	// reported it among the kept ones. A delete that comes later finds the
	// rollover with the parent, as before.
	if zd.removed.Load() {
		return "", 0, 0, UpdateResult{}, fmt.Errorf("RolloverSig0KeyWithParent(%q): %w; its new key %d was not sent",
			zd.ZoneName, errRolloverZoneGone, pkc.KeyRR.KeyTag())
	}

	oldkeyid := oldkey.KeyRR.KeyTag()
	newkeyid := pkc.KeyRR.KeyTag()

	// 4. Create the DNS UPDATE message
	m, err := CreateUpdate(zd.GetParent(), []dns.RR{&pkc.KeyRR}, []dns.RR{})
	if err != nil {
		zd.discardRolloverKey(pkc)
		return "", 0, 0, UpdateResult{}, fmt.Errorf("RolloverSig0KeyWithParent(%q) failed to create update message: %v", zd.ZoneName, err)
	}

	lgHandler.Info("RolloverSig0KeyWithParent: signing addition of new key",
		"zone", zd.ZoneName, "newKeyid", newkeyid, "signingKeyid", oldkeyid)

	m, err = SignMsg(*m, zd.ZoneName, sak)
	if err != nil {
		zd.discardRolloverKey(pkc)
		return "", 0, 0, UpdateResult{}, fmt.Errorf("RolloverSig0KeyWithParent(%q) failed to sign message: %v", zd.ZoneName, err)
	}

	// 5. Send the ADD message to the parent, unless an application
	// client's zone was handed over or replaced since its key was made:
	// then the key is never sent, and goes.
	if err := gate.check(); err != nil {
		zd.discardRolloverKey(pkc)
		return "", 0, 0, UpdateResult{}, err
	}
	rcode, ur, err := rolloverSendUpdate(ctx, m, zd.GetParent(), dsyncTarget.Addresses)
	if err != nil {
		// No answer, so the parent may have applied the UPDATE: keep the key.
		return "", 0, 0, ur, fmt.Errorf("RolloverSig0KeyWithParent(%q) failed to send update message: %v (new key %d kept in state %s)",
			zd.ZoneName, err, newkeyid, Sig0StateCreated)
	}

	// XXX: Here it is *very important* to update the active key in the keystore
	// to the new key, but only after we have received a successful response
	// from the parent.

	if rcode != dns.RcodeSuccess {
		zd.discardRolloverKey(pkc)
		return "", 0, 0, ur, fmt.Errorf("RolloverSig0KeyWithParent(%q) update message failed: %s. Rollover aborted",
			zd.ZoneName, dns.RcodeToString[rcode])
	}

	if action == "add" {
		return fmt.Sprintf("RolloverSig0KeyWithParent(%q) successfully added new key with keyid %d",
			zd.ZoneName, newkeyid), oldkeyid, newkeyid, ur, nil
	}
	//	} // end of phase 1

	//	if action == "complete" || action == "remove" {
	// 6. Request deletion of the old active key from the parent, signed by the new active key.
	m, err = CreateUpdate(zd.GetParent(), []dns.RR{}, []dns.RR{&oldkey.KeyRR})
	if err != nil {
		return fmt.Sprintf("RolloverSig0KeyWithParent(%q) failed to create update message: %v",
			zd.ZoneName, err), oldkeyid, newkeyid, ur, err
	}

	newSak := &Sig0ActiveKeys{Keys: []*PrivateKeyCache{pkc}}
	lgHandler.Info("RolloverSig0KeyWithParent: signing removal of old key",
		"zone", zd.ZoneName, "removeKeyid", oldkeyid, "signingKeyid", newkeyid)
	m, err = SignMsg(*m, zd.ZoneName, newSak)
	if err != nil {
		return "", oldkeyid, newkeyid, ur, fmt.Errorf("RolloverSig0KeyWithParent(%q) failed to sign message: %v", zd.ZoneName, err)
	}

	// 7. Send the REMOVE message to the parent, unless an application
	// client's zone was handed over or replaced during the ADD. The
	// parent then trusts both keys, the old one stays active here, and
	// the new one stays created, as after "roll-key add": the zone's new
	// owner finishes or undoes the roll. Only the log names the keys.
	if err := gate.check(); err != nil {
		lgHandler.Warn("RolloverSig0KeyWithParent: zone handed over or replaced during the ADD; REMOVE not sent; the parent trusts both keys",
			"zone", zd.ZoneName, "newKeyid", newkeyid, "oldKeyid", oldkeyid, "err", err)
		return "", 0, 0, ur, err
	}
	rcode, ur, err = rolloverSendUpdate(ctx, m, zd.GetParent(), dsyncTarget.Addresses)
	if err != nil {
		// No answer, so the parent may have dropped the old key: then it
		// trusts only the new one, as after a failed activation below. It
		// accepted the new key either way, so making that one active is safe.
		return "", oldkeyid, newkeyid, ur, fmt.Errorf("RolloverSig0KeyWithParent(%q): the REMOVE of key %d got no answer: %v. "+
			"The parent accepted key %d and may or may not have dropped key %d. "+
			"Do not run roll-key again: if the parent dropped key %d, its ADD would be signed by a key the parent no longer trusts. "+
			"The parent trusts key %d either way, so finish the roll with this daemon's CLI: %s",
			zd.ZoneName, oldkeyid, err, newkeyid, oldkeyid, oldkeyid, newkeyid,
			sig0SetstateRecovery(zd.ZoneName, newkeyid, oldkeyid))
	}

	if rcode != dns.RcodeSuccess {
		// Delete of the old active key from the parent truststore failed. So we will continue to use the old key.
		return "", oldkeyid, newkeyid, ur, fmt.Errorf("RolloverSig0KeyWithParent(%q) update message failed: %s. Rollover aborted",
			zd.ZoneName, dns.RcodeToString[rcode])
	}
	//	} // end of phase 2

	// At this point we have successfully rolled the trusted SIG(0) key in the parent truststore.
	// We now need to update the active key in our own keystore to the new key and also possibly publish the new key.

	//	if action == "complete" || action == "update-local" {
	// 8. Change state of the new key from "created" to "active". Change state of the old key from "active" to "retired".
	if err := zd.activateRolledSig0Key(pkc, oldkey); err != nil {
		// The parent trusts only the new key now, and this zone still signs
		// with the old one. A new roll-key would sign its ADD with the old key
		// too, so name the way out instead.
		msg := fmt.Sprintf("RolloverSig0KeyWithParent(%q): the parent accepted the roll and now trusts only key %d, but the local key state change failed: %v. "+
			"Do not run roll-key again: its ADD would be signed by key %d, which the parent has dropped. "+
			"Set the states with this daemon's CLI: %s",
			zd.ZoneName, newkeyid, err, oldkeyid, sig0SetstateRecovery(zd.ZoneName, newkeyid, oldkeyid))
		zd.Logger.Print(msg)
		return "", oldkeyid, newkeyid, ur, errors.New(msg)
	}

	// 9. Publish the new key
	if err := zd.PublishKeyRRs(newSak); err != nil {
		msg := fmt.Sprintf("RolloverSig0KeyWithParent(%q) failed to publish new key: %v", zd.ZoneName, err)
		zd.Logger.Print(msg)
		return "", oldkeyid, newkeyid, ur, errors.New(msg)
	}
	// And wherever an at-ns bootstrap put the old one.
	if _, err := zd.refreshSig0KeyAtSignalNames(ctx, []dns.RR{&pkc.KeyRR}); err != nil {
		msg := fmt.Sprintf("RolloverSig0KeyWithParent(%q) rolled to SIG(0) key %d, but signal names where its at-ns bootstrap published key %d may still hold it: %v",
			zd.ZoneName, newkeyid, oldkeyid, err)
		zd.Logger.Print(msg)
		return "", oldkeyid, newkeyid, ur, errors.New(msg)
	}
	//	} // end of phase 3

	return fmt.Sprintf("RolloverSig0KeyWithParent(%q) successfully rolled from SIG(0) key %d to SIG(0) key %d",
		zd.ZoneName, oldkeyid, newkeyid), oldkeyid, newkeyid, ur, nil
}

// errRolloverZoneGone: the ZoneData a SIG(0) rollover started on left Zones
// before the rollover asked the parent to trust its new key
// (generateRolloverSig0Key).
var errRolloverZoneGone = errors.New("the zone was deleted or modified while the rollover ran; the parent was not asked")

// testHookSig0RolloverGenerating, when set, runs in generateRolloverSig0Key
// with the zone's rollover lock held, after the zone is checked and before
// the key is made.
var testHookSig0RolloverGenerating func()

// generateRolloverSig0Key makes a SIG(0) rollover's new key, in state
// created, and commits it, under the zone's rollover lock. A zone delete
// sets zd.removed and then deletes the zone's keys under that lock
// (removeZoneKeys), so the new key is either committed before the delete
// takes the lock, and goes with the zone's other keys, or not made at all.
// A ZoneData that has left Zones (zd.removed: deleted, or replaced by a
// modify) gets no new key, and the rollover stops before it asks the
// parent to trust one. A delete with --keep-keys takes the lock too, to
// count the kept keys: a key committed first is counted with them, and
// none is made after. A delete that marks the zone while this holds the
// lock waits for it, and the rollover finds the mark when it checks again
// after this returns, before the parent is asked.
//
// Lock order: the per-zone rollover lock, then the KeyDB transaction that
// Sig0KeyMgmt begins, as in removeZoneKeys and the rollover ticks. The
// rollover's claim (beginSig0Rollover) is not a lock: sig0RolloverMu is
// held only inside claimZoneSig0 and its release, never across this. With
// the claim a zone delete is refused for the whole rollover; the checks of
// zd.removed here and after the key is made are the defence behind it.
// Neither templateApplyMu nor zd.mu is taken under the rollover lock here,
// and the lock is not held across the exchanges with the parent.
func (zd *ZoneData) generateRolloverSig0Key(alg uint8) (*KeystoreResponse, error) {
	lock := AcquireRolloverLock(zd.ZoneName)
	lock.Lock()
	defer lock.Unlock()
	if zd.removed.Load() {
		return nil, errRolloverZoneGone
	}
	if testHookSig0RolloverGenerating != nil {
		testHookSig0RolloverGenerating()
	}
	// With a nil tx Sig0KeyMgmt commits the key in a short transaction of
	// its own, before it returns.
	return zd.KeyDB.Sig0KeyMgmt(nil, KeystorePost{
		Command:    "sig0-mgmt",
		SubCommand: "generate",
		Zone:       zd.ZoneName,
		Algorithm:  alg,
		State:      Sig0StateCreated,
		Creator:    "rollover-sig0",
	})
}

// sig0SetstateRecovery names the CLI commands that finish a SIG(0) roll by
// hand: newkeyid active, then oldkeyid retired. Without the CLI's own prefix,
// which differs between the daemons that serve roll-key.
func sig0SetstateRecovery(zone string, newkeyid, oldkeyid uint16) string {
	return fmt.Sprintf("\"keystore sig0 setstate -z %s --keyid %d --state %s\", then \"keystore sig0 setstate -z %s --keyid %d --state %s\"",
		zone, newkeyid, Sig0StateActive, zone, oldkeyid, Sig0StateRetired)
}

// discardRolloverKey removes a new rollover key that the parent cannot hold:
// it was never sent, or the parent refused it. Logged, not returned, since
// the rollover has already failed for the reason the caller reports.
func (zd *ZoneData) discardRolloverKey(pkc *PrivateKeyCache) {
	keyname := pkc.KeyRR.Header().Name
	keyid := pkc.KeyRR.KeyTag()
	_, err := zd.KeyDB.Sig0KeyMgmt(nil, KeystorePost{
		Command:    "sig0-mgmt",
		SubCommand: "delete",
		Zone:       keyname,
		Keyname:    keyname,
		Keyid:      keyid,
	})
	if err != nil {
		lgHandler.Error("RolloverSig0KeyWithParent: failed to remove the new key after the rollover failed",
			"zone", zd.ZoneName, "keyid", keyid, "err", err)
	}
}

// activateRolledSig0Key makes newkey the zone's active SIG(0) key and retires
// oldkey, in one short transaction.
func (zd *ZoneData) activateRolledSig0Key(newkey, oldkey *PrivateKeyCache) error {
	tx, err := zd.KeyDB.Begin("RolloverSig0KeyWithParent")
	if err != nil {
		return fmt.Errorf("failed to begin transaction: %v", err)
	}
	for _, change := range []struct {
		key   *PrivateKeyCache
		state string
	}{{newkey, Sig0StateActive}, {oldkey, Sig0StateRetired}} {
		kpresp, err := zd.KeyDB.Sig0KeyMgmt(tx, KeystorePost{
			Command:    "sig0-mgmt",
			SubCommand: "setstate",
			Keyname:    change.key.KeyRR.Header().Name,
			Keyid:      change.key.KeyRR.KeyTag(),
			State:      change.state,
		})
		if err == nil && kpresp.Error {
			err = errors.New(kpresp.ErrorMsg)
		}
		if err != nil {
			tx.Rollback()
			return fmt.Errorf("failed to change state of key %d to %s: %v", change.key.KeyRR.KeyTag(), change.state, err)
		}
		zd.Logger.Printf("%s", kpresp.Msg)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("failed to commit the key state changes: %v", err)
	}
	// setstate only schedules the drop (BulkSig0InvalidateZones); apply it
	// after OUR commit so a read-through cannot repopulate from pre-commit rows.
	zd.KeyDB.invalidateSig0Cache(newkey.KeyRR.Header().Name)
	return nil
}

// sameKeyRdata reports whether two KEY records carry the same key.
//
// RDATA only: owner name and TTL are not part of the key's identity, and the
// two sides genuinely differ there -- one is read from the published RRset at
// some owner, the other from the keystore.
func sameKeyRdata(a, b *dns.KEY) bool {
	if a == nil || b == nil {
		return false
	}
	return a.Flags == b.Flags &&
		a.Protocol == b.Protocol &&
		a.Algorithm == b.Algorithm &&
		a.PublicKey == b.PublicKey
}
