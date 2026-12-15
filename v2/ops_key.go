/*
 * Copyright (c) Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */
package tdns

import (
	"context"
	"errors"
	"fmt"

	core "github.com/johanix/tdns/v2/core"
	"github.com/johanix/tdns/v2/edns0"
	"github.com/miekg/dns"
)

func (zd *ZoneData) PublishKeyRRs(sak *Sig0ActiveKeys) error {
	lgHandler.Debug("PublishKeyRRs: received request to publish KEY records", "zone", zd.ZoneName)
	if zd.Option(OptDontPublishKey) {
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

// errBootstrapNoActiveKey: a path that may only re-upload an existing SIG(0)
// key (BADKEY recovery, #944) found none. It must not generate one.
var errBootstrapNoActiveKey = errors.New("no active SIG(0) key to bootstrap")

// errBootstrapAfterSend wraps a bootstrap failure that came after the parent
// accepted the UPDATE: the ceremony went out, only the local key state change
// failed. A poll counts such a bootstrap as sent (pollParentKeyState).
var errBootstrapAfterSend = errors.New("SIG(0) bootstrap UPDATE accepted, but the local key state was not updated")

func (zd *ZoneData) BootstrapSig0KeyWithParent(ctx context.Context, alg uint8) (string, UpdateResult, error) {
	return zd.bootstrapSig0KeyWithParent(ctx, alg, zd.zoneChildBootstrapMethods(), true)
}

func (zd *ZoneData) bootstrapSig0KeyWithParent(ctx context.Context, alg uint8, willing []string, allowGenerate bool) (string, UpdateResult, error) {
	if err := zd.resolveParentZone(); err != nil {
		return "", UpdateResult{}, fmt.Errorf("zone %s: %w", zd.ZoneName, err)
	}

	sak, err := zd.KeyDB.GetSig0Keys(zd.ZoneName, Sig0StateActive)
	if err != nil {
		return fmt.Sprintf("zone %s: failed to get SIG(0) active keys: %v", zd.ZoneName, err), UpdateResult{}, err
	}
	if len(sak.Keys) == 0 {
		if !allowGenerate {
			// Explicit: BADKEY re-bootstrap and other upload-only callers must
			// not invent a key. Do not rely on algorithm 0 being rejected.
			return fmt.Sprintf("zone %s: no active SIG(0) key to upload", zd.ZoneName),
				UpdateResult{}, fmt.Errorf("%w for zone %q", errBootstrapNoActiveKey, zd.ZoneName)
		}

		kp := KeystorePost{
			Command:     "sig0-mgmt",
			SubCommand:  "generate",
			Zone:        zd.ZoneName,
			Algorithm:   alg,
			State:       Sig0StateActive,
			ParentState: 255, // XXX: FIXME johani 20250930
			Creator:     "bootstrap-sig0",
		}
		resp, err := zd.KeyDB.Sig0KeyMgmt(nil, kp)
		if err != nil {
			return fmt.Sprintf("zone %s: failed to generate keypair: %v", zd.ZoneName, err), UpdateResult{}, err
		}
		zd.Logger.Printf("%s", resp.Msg)

		sak, err = zd.KeyDB.GetSig0Keys(zd.ZoneName, Sig0StateActive)
		if err != nil {
			return fmt.Sprintf("zone %s: after key generation, failed to get SIG(0) active keys: %v",
				zd.ZoneName, err), UpdateResult{}, err
		}
		if len(sak.Keys) == 0 {
			return fmt.Sprintf("zone %s: after key generation, failed to get SIG(0) active keys: %v",
				zd.ZoneName, err), UpdateResult{}, err
		}
	}

	if len(sak.Keys) == 0 {
		return "no active SIG(0) keys available", UpdateResult{}, fmt.Errorf("no active SIG(0) keys for zone %q", zd.ZoneName)
	}
	pkc := sak.Keys[0]

	// 2. Get the parent DSYNC RRset
	dsyncTarget, err := Globals.Imr().LookupDSYNCTarget(ctx, zd.ZoneName, dns.TypeANY, core.SchemeUpdate)
	if err != nil {
		return fmt.Sprintf("zone %s: failed to lookup DSYNC target: %v", zd.ZoneName, err), UpdateResult{}, err
	}

	lgHandler.Info("BootstrapSig0KeyWithParent: DSYNC target found", "zone", zd.ZoneName, "target", dsyncTarget.RR)

	advertised, present, aerr := advertisedBootstrapMethods(ctx, Globals.Imr(), dsyncTarget,
		ParentSyncConfig().Update.AllowInsecure)
	if aerr != nil {
		// Retryable, not "no advertisement": see advertisedBootstrapMethods.
		return fmt.Sprintf("zone %s: %v", zd.ZoneName, aerr), UpdateResult{},
			fmt.Errorf("zone %s: %w", zd.ZoneName, aerr)
	}
	method, merr := selectChildBootstrapMethod(advertised, present, willing)
	if merr != nil {
		return fmt.Sprintf("zone %s: %v", zd.ZoneName, merr), UpdateResult{}, merr
	}
	lgHandler.Info("BootstrapSig0KeyWithParent: selected bootstrap method",
		"zone", zd.ZoneName, "method", method, "advertised", advertised, "willing", willing)
	switch method {
	case "manual":
		// The bootstrap UPDATE goes out for manual too: it is what starts
		// every method (draft-ietf-dnsop-delegation-mgmt-via-ddns-03
		// §"Bootstrapping the Child's Key"), and the parent holds the key as
		// known until its operator trusts it by means outside the DNS
		// (§"Manual Bootstrap"). There is nothing to publish first. NOERROR
		// says the key is queued, as for every method; the poll that
		// follows reports the parent waiting for its operator.
		lgHandler.Info("BootstrapSig0KeyWithParent: the parent's operator has to trust the key; sending the bootstrap UPDATE so that the parent holds it",
			"zone", zd.ZoneName)
	case "via-ns":
		// The parent will look for this KEY at _sig0key.<child>._signal.<ns>
		// (childKeyRequest.viaNs) the moment the ceremony arrives, so it has
		// to be APPLIED, not merely queued, before the ceremony is sent; the
		// publish waits for the updater's verdict. The willing list only
		// offers via-ns when at least one signal name is publishable here, so
		// zero means the zone changed under us or the apply failed.
		if n := zd.publishSig0KeyAtSignalNames(ctx, []dns.RR{&pkc.KeyRR}); n == 0 {
			msg := fmt.Sprintf("zone %s: via-ns selected but the KEY could not be published at any _signal name", zd.ZoneName)
			return msg, UpdateResult{}, fmt.Errorf("via-ns bootstrap: no _sig0key._signal name for %s is in a zone this server is primary for", zd.ZoneName)
		}
	}

	return zd.sendSig0BootstrapCeremony(ctx, sak, newUpdateReceiver(zd.KeyDB, Globals.Imr(), dsyncTarget))
}

// newKeyReplaceUpdate builds the UPDATE that makes key the child's only KEY
// at the parent: "DEL <child> ANY KEY" + "ADD <child> KEY key", with the OPT
// an UPDATE MUST carry. Signed by key itself it is the bootstrap UPDATE;
// signed by the child's trusted key it is the rollover
// (draft-ietf-dnsop-delegation-mgmt-via-ddns-03 §"Bootstrapping the Child's
// Key", §"Rolling the SIG(0) Key and Re-bootstrapping"). RemoveRRset builds
// the class-ANY RRset delete (CreateUpdate's Remove would emit class-NONE
// per-RR deletes).
func newKeyReplaceUpdate(parent string, key *dns.KEY) *dns.Msg {
	msg := new(dns.Msg)
	msg.SetUpdate(parent)
	msg.RemoveRRset([]dns.RR{key}) // DEL <child> ANY KEY
	msg.Insert([]dns.RR{key})      // ADD <child> KEY
	msg.SetEdns0(1232, true)       // the OPT an UPDATE MUST carry
	return msg
}

// sendSig0BootstrapCeremony sends the bootstrap ceremony for sak's first key
// to the parent's UPDATE Receiver rcv, and makes the key active once the
// parent has taken it. A parent that does not answer NOERROR is an error (bootstrapOutcome),
// with its rcode and EDE still in the UpdateResult. SendUpdate hands a
// refusal back with a nil error, and the callers that read only the error
// took a REFUSED for a success.
func (zd *ZoneData) sendSig0BootstrapCeremony(ctx context.Context, sak *Sig0ActiveKeys, rcv *updateReceiver) (string, UpdateResult, error) {
	pkc := sak.Keys[0]

	// 3. Create the self-signed bootstrap ceremony "DEL <child> ANY KEY" +
	// "ADD <child> KEY" (draft-ietf-dnsop-delegation-mgmt-via-ddns-03
	// §"Bootstrapping the Child's Key"). The DEL removes any previously
	// published keys for this child; the parent UPDATE Receiver MUST defer it
	// until this new key is validated, so it never evicts an already-trusted
	// key on an un-validated bootstrap.
	msg := newKeyReplaceUpdate(zd.GetParent(), &pkc.KeyRR)

	// Self-signed: the key it adds signs it.
	msg, err := signChildUpdate(msg, zd.ZoneName, &Sig0ActiveKeys{Keys: []*PrivateKeyCache{pkc}})
	if err != nil {
		return fmt.Sprintf("zone %s: failed to sign message: %v", zd.ZoneName, err), UpdateResult{}, err
	}

	// 4. Send the message to the parent
	rcode, ur, err := sendChildUpdate(ctx, msg, zd.GetParent(), rcv)
	if err != nil {
		return fmt.Sprintf("zone %s: failed to send update message: %v", zd.ZoneName, err), ur, bootstrapOutcome(ur, err)
	}

	if rcode == dns.RcodeSuccess {
		tx, err := zd.KeyDB.Begin("BootstrapSig0KeyWithParent")
		if err != nil {
			return fmt.Sprintf("zone %s: failed to begin transaction: %v", zd.ZoneName, err), UpdateResult{}, fmt.Errorf("%w: %v", errBootstrapAfterSend, err)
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
			str := fmt.Sprintf("zone %s: failed to change state of key %d to active: %v",
				zd.ZoneName, pkc.KeyRR.KeyTag(), err)
			zd.Logger.Print(str)
			return str, UpdateResult{}, fmt.Errorf("%w: %s", errBootstrapAfterSend, str)
		}
		if resp.Error {
			return fmt.Sprintf("zone %s: failed to change state of key %d to active: %v",
				zd.ZoneName, pkc.KeyRR.KeyTag(), resp.ErrorMsg), UpdateResult{}, fmt.Errorf("%w: %s", errBootstrapAfterSend, resp.ErrorMsg)
		}
		sig0InvalidateZones = resp.BulkSig0InvalidateZones
		zd.Logger.Printf("%s", resp.Msg)
	}

	return fmt.Sprintf("zone %s: sent update message; received rcode %s back", zd.ZoneName, dns.RcodeToString[rcode]), ur, bootstrapOutcome(ur, nil)
}

// rolloverLookupDSYNCTarget, rolloverSendUpdate and rolloverReBootstrap are
// the parent exchanges RolloverSig0KeyWithParent makes; a test replaces them
// to play the parent. rolloverRetryDelay is the first wait between the
// attempts of one rollover UPDATE.
var rolloverLookupDSYNCTarget = func(ctx context.Context, zone string) (*DsyncTarget, error) {
	return Globals.Imr().LookupDSYNCTarget(ctx, zone, dns.TypeANY, core.SchemeUpdate)
}
var rolloverSendUpdate = sendChildUpdate
var rolloverReBootstrap = func(ctx context.Context, zd *ZoneData) error {
	return zd.reBootstrapSig0KeyAfterBADKEY(ctx)
}
var rolloverRetryDelay = delegationSyncInitialDelay

// sendRolloverUpdate sends m, signed by sak, to the parent: up to
// delegationSyncMaxRetries attempts with exponential backoff, each signed
// anew (draft-ietf-dnsop-delegation-mgmt-via-ddns-03 §"Interpretation of the
// Response"). Only no answer, SERVFAIL and BADTIME are retried; any other
// answer is the parent's word on the roll and is returned at once, for the
// caller to act on by its RCODE. A parent that answered only SERVFAIL or
// BADTIME has its last answer returned. unanswered says some attempt got no
// answer, some address of an attempt that another address answered got no
// answer, or an answer was disregarded (UpdateResult.AnswerDisregarded), so
// the UPDATE may have been applied there whatever the last answer says. err
// is no answer at all after every attempt, or an UPDATE that could not be
// signed.
func (zd *ZoneData) sendRolloverUpdate(ctx context.Context, m *dns.Msg, sak *Sig0ActiveKeys, rcv *updateReceiver) (rcode int, ur UpdateResult, unanswered bool, err error) {
	answered := false
	err = retryWithBackoff(ctx, delegationSyncMaxRetries, rolloverRetryDelay, func(attempt int) (bool, error) {
		sm, serr := signChildUpdate(m, zd.ZoneName, sak)
		if serr != nil {
			return true, serr
		}
		r, u, serr := rolloverSendUpdate(ctx, sm, zd.GetParent(), rcv)
		if serr != nil {
			unanswered = true
			lgHandler.Warn("RolloverSig0KeyWithParent: no answer from the parent, will retry",
				"zone", zd.ZoneName, "attempt", attempt, "err", serr)
			return false, serr
		}
		rcode, ur, answered = r, u, true
		if u.AnswerDisregarded {
			// Another address of the receiver got this attempt and its
			// answer was disregarded: it may have applied it.
			unanswered = true
		}
		if dst := unansweredAddress(u); dst != "" {
			// SendUpdate tries the next address after one that does not
			// answer, and returns what the next one said.
			unanswered = true
			lgHandler.Warn("RolloverSig0KeyWithParent: one of the parent's addresses did not answer; another did",
				"zone", zd.ZoneName, "attempt", attempt, "unanswered", dst, "rcode", rcodeName(r))
		}
		switch rcode {
		case dns.RcodeServerFailure:
			lgHandler.Warn("RolloverSig0KeyWithParent: the parent answered SERVFAIL, will retry",
				"zone", zd.ZoneName, "attempt", attempt)
			return false, fmt.Errorf("the parent answered SERVFAIL")
		case dns.RcodeBadTime:
			lgHandler.Warn("RolloverSig0KeyWithParent: the parent answered BADTIME: it does not accept the signature's times, most likely clock skew; check this host's clock. Will retry, signed anew",
				"zone", zd.ZoneName, "attempt", attempt)
			return false, fmt.Errorf("the parent answered BADTIME")
		}
		return true, nil
	})
	if errors.Is(err, errChildUpdateSign) || (err != nil && ctx.Err() != nil) {
		return 0, ur, unanswered, err
	}
	if answered {
		return rcode, ur, unanswered, nil
	}
	return 0, ur, unanswered, err
}

// unansweredAddress is an address of ur's target that gave no DNS answer at
// all (TargetStatus: an error, and no RCODE), or "" when every address tried
// answered.
func unansweredAddress(ur UpdateResult) string {
	for dst, ts := range ur.TargetStatus {
		if ts.Error && ts.Rcode == dns.RcodeSuccess {
			return dst
		}
	}
	return ""
}

// beginSig0Rollover claims zone for one SIG(0) rollover, and the func it
// returns gives the claim back. A second claim while one is held is refused,
// not queued: two rollovers of one zone would each get a new key accepted by
// the parent and each make its own key active.
func (kdb *KeyDB) beginSig0Rollover(zone string) (func(), error) {
	zone = core.CanonicalizeName(dns.Fqdn(zone))
	kdb.sig0RolloverMu.Lock()
	defer kdb.sig0RolloverMu.Unlock()
	if kdb.sig0Rollovers[zone] {
		return nil, fmt.Errorf("a SIG(0) rollover for %s is already running", zone)
	}
	if kdb.sig0Rollovers == nil {
		kdb.sig0Rollovers = map[string]bool{}
	}
	kdb.sig0Rollovers[zone] = true
	return func() {
		kdb.sig0RolloverMu.Lock()
		delete(kdb.sig0Rollovers, zone)
		kdb.sig0RolloverMu.Unlock()
	}, nil
}

// sig0RolloverCreator marks the keys a SIG(0) rollover makes. One left in
// state created is a roll whose outcome at the parent is not known yet.
const sig0RolloverCreator = "rollover-sig0"

// sig0RolloverAddCreator marks the keys action "add" makes. The parent holds
// such a key beside the old one, so it is no unfinished roll: a later roll
// must not finish it (pendingRolloverKeys), or the zone would switch to it
// and leave the old key trusted at the parent.
const sig0RolloverAddCreator = "rollover-sig0-add"

// RolloverSig0KeyWithParent rolls the zone's SIG(0) key at the parent in the
// shape of draft-ietf-dnsop-delegation-mgmt-via-ddns-03 §"Rolling the SIG(0)
// Key and Re-bootstrapping": one UPDATE, "DEL <child> ANY KEY" + "ADD <child>
// KEY new", signed with the old key, which the parent trusts. The new key is
// then trusted at once and the old one gone, at the parent, and here the new
// key becomes active and the old one retired.
//
// action "add" sends only an ADD of the new key, signed with the old one, and
// leaves both keys as they are: the first step of the earlier two-step roll,
// kept for the CLI's hidden --rollaction. "complete", "remove" and
// "update-local" all make the one-UPDATE roll.
//
// The parent's answer is read by its RCODE:
//   - NOERROR: rolled.
//   - BADKEY: the parent does not know the old key. Most likely an earlier
//     attempt was applied and its answer lost; a null UPDATE signed with the
//     new key tells (rolloverAfterBADKEY): trusted, the roll is finished
//     here; unknown too, the zone switches to the new key and bootstraps it.
//   - no answer after every attempt: the parent may have applied it. The new
//     key is kept in state created and the zone goes on signing with the old
//     one; whatever next learns the parent's answer finishes the roll: the
//     next roll-key (resumeSig0Rollover), or a delegation UPDATE that gets
//     BADKEY (reBootstrapSig0KeyAfterBADKEY).
//   - any other answer: not applied; the new key is discarded. Unless an
//     earlier attempt went unanswered: then the new key is asked about first.
//
// Returns msg, old keyid, new keyid, UpdateResult, error.
//
// No keystore transaction is held across an UPDATE to the parent, or every
// other keystore writer would wait for the parent. The new key is committed
// before the parent is asked to trust it, and the local state changes are a
// second short transaction once the parent has accepted the roll. One
// rollover per zone at a time (beginSig0Rollover).
func (zd *ZoneData) RolloverSig0KeyWithParent(ctx context.Context, alg uint8, action string) (string, uint16, uint16, UpdateResult, error) {
	release, err := zd.KeyDB.beginSig0Rollover(zd.ZoneName)
	if err != nil {
		return "", 0, 0, UpdateResult{}, fmt.Errorf("zone %s: %w", zd.ZoneName, err)
	}
	defer release()

	// 1. Get the parent zone
	if err := zd.resolveParentZone(); err != nil {
		return "", 0, 0, UpdateResult{}, fmt.Errorf("zone %s: %w", zd.ZoneName, err)
	}

	// 2. Get the parent DSYNC RRset
	dsyncTarget, err := rolloverLookupDSYNCTarget(ctx, zd.ZoneName)
	if err != nil {
		return "", 0, 0, UpdateResult{}, fmt.Errorf("zone %s: failed to lookup DSYNC target: %v", zd.ZoneName, err)
	}
	lgHandler.Info("RolloverSig0KeyWithParent: DSYNC target found", "zone", zd.ZoneName)
	rcv := newUpdateReceiver(zd.KeyDB, Globals.Imr(), dsyncTarget)

	sak, err := zd.KeyDB.GetSig0Keys(zd.ZoneName, Sig0StateActive)
	if err != nil {
		return "", 0, 0, UpdateResult{}, fmt.Errorf("zone %s: failed to get SIG(0) active keys: %v", zd.ZoneName, err)
	}
	if len(sak.Keys) == 0 {
		return "", 0, 0, UpdateResult{}, fmt.Errorf("zone %s: no active SIG(0) keys found", zd.ZoneName)
	}
	oldkey := sak.Keys[0]
	oldkeyid := oldkey.KeyRR.KeyTag()

	// 3. A roll an earlier call left unfinished is settled first: another
	// roll on top of it would be signed with a key the parent may have
	// dropped already.
	msg, resumed, err := zd.resumeSig0Rollover(ctx, oldkey, rcv)
	if err != nil {
		return "", oldkeyid, 0, UpdateResult{}, err
	}
	if resumed != 0 {
		return msg, oldkeyid, resumed, UpdateResult{}, nil
	}

	// 4. Generate a new key. With a nil tx Sig0KeyMgmt commits it in a short
	// transaction of its own. The key is taken from the result: a query for
	// created keys can find an older one.
	creator := sig0RolloverCreator
	if action == "add" {
		creator = sig0RolloverAddCreator
	}
	kpresp, err := zd.KeyDB.Sig0KeyMgmt(nil, KeystorePost{
		Command:    "sig0-mgmt",
		SubCommand: "generate",
		Zone:       zd.ZoneName,
		Algorithm:  alg,
		State:      Sig0StateCreated,
		Creator:    creator,
	})
	if err != nil {
		return "", 0, 0, UpdateResult{}, fmt.Errorf("zone %s: failed to generate keypair: %v", zd.ZoneName, err)
	}
	pkc := kpresp.GeneratedSig0Key
	if pkc == nil {
		return "", 0, 0, UpdateResult{}, fmt.Errorf("zone %s: key generation returned no key", zd.ZoneName)
	}
	zd.Logger.Printf("%s", kpresp.Msg)
	newkeyid := pkc.KeyRR.KeyTag()

	if action == "add" {
		return zd.rolloverAddOnly(ctx, sak, pkc, oldkeyid, rcv)
	}

	// 5. The roll: one UPDATE, signed with the old key.
	m := newKeyReplaceUpdate(zd.GetParent(), &pkc.KeyRR)
	lgHandler.Info("RolloverSig0KeyWithParent: sending the roll, signed with the old key",
		"zone", zd.ZoneName, "newKeyid", newkeyid, "signingKeyid", oldkeyid)
	rcode, ur, unanswered, err := zd.sendRolloverUpdate(ctx, m, sak, rcv)
	if err != nil {
		if errors.Is(err, errChildUpdateSign) && !unanswered {
			zd.discardRolloverKey(pkc)
			return "", oldkeyid, newkeyid, ur, fmt.Errorf("zone %s: %v. Rollover aborted", zd.ZoneName, err)
		}
		// No answer, so the parent may have applied the UPDATE: keep the key.
		return "", oldkeyid, newkeyid, ur, fmt.Errorf("zone %s: the roll to key %d got no answer: %v. "+
			"The parent may have applied it, so key %d is kept in state %s and the zone signs with key %d. "+
			"The next roll-key asks the parent about key %d and finishes the roll or discards the key",
			zd.ZoneName, newkeyid, err, newkeyid, Sig0StateCreated, oldkeyid, newkeyid)
	}

	switch rcode {
	case dns.RcodeSuccess:
		return zd.finishSig0Rollover(ctx, pkc, oldkey, ur, "")

	case dns.RcodeBadKey:
		return zd.rolloverAfterBADKEY(ctx, pkc, oldkey, rcv, ur)
	}

	reason := edeSuffix(updateResultEDEText(ur))
	if unanswered {
		// An earlier attempt got no answer, and may have been applied: the
		// refusal may be of the retry alone. The new key says which.
		ks, kerr := zd.rolloverKeyState(ctx, pkc, rcv)
		switch {
		case kerr != nil:
			return "", oldkeyid, newkeyid, ur, fmt.Errorf("zone %s: the roll to key %d was answered %s%s after an attempt that got no answer, "+
				"and the parent could not be asked about key %d: %v. Key %d is kept in state %s; the next roll-key asks again",
				zd.ZoneName, newkeyid, rcodeName(rcode), reason, newkeyid, kerr, newkeyid, Sig0StateCreated)
		case ks.KeyState == edns0.KeyStateTrusted:
			return zd.finishSig0Rollover(ctx, pkc, oldkey, ur, "an earlier attempt was applied")
		case ks.KeyState != edns0.KeyStateUnknown:
			return "", oldkeyid, newkeyid, ur, fmt.Errorf("zone %s: the roll to key %d was answered %s%s, and the parent holds key %d without trusting it. "+
				"Key %d is kept in state %s; the next roll-key asks again",
				zd.ZoneName, newkeyid, rcodeName(rcode), reason, newkeyid, newkeyid, Sig0StateCreated)
		}
	}
	zd.discardRolloverKey(pkc)
	return "", oldkeyid, newkeyid, ur, fmt.Errorf("zone %s: the parent answered %s to the roll%s. Rollover aborted",
		zd.ZoneName, rcodeName(rcode), reason)
}

// rolloverAddOnly sends an ADD of the new key pkc, signed with the old keys
// in sak, and changes no key's state: action "add".
func (zd *ZoneData) rolloverAddOnly(ctx context.Context, sak *Sig0ActiveKeys, pkc *PrivateKeyCache, oldkeyid uint16, rcv *updateReceiver) (string, uint16, uint16, UpdateResult, error) {
	newkeyid := pkc.KeyRR.KeyTag()
	m, err := CreateUpdate(zd.GetParent(), []dns.RR{&pkc.KeyRR}, []dns.RR{})
	if err != nil {
		zd.discardRolloverKey(pkc)
		return "", oldkeyid, newkeyid, UpdateResult{}, fmt.Errorf("zone %s: failed to create update message: %v", zd.ZoneName, err)
	}
	lgHandler.Info("RolloverSig0KeyWithParent: signing addition of new key",
		"zone", zd.ZoneName, "newKeyid", newkeyid, "signingKeyid", oldkeyid)
	rcode, ur, unanswered, err := zd.sendRolloverUpdate(ctx, m, sak, rcv)
	if err != nil {
		if errors.Is(err, errChildUpdateSign) && !unanswered {
			zd.discardRolloverKey(pkc)
			return "", oldkeyid, newkeyid, ur, fmt.Errorf("zone %s: %v. Rollover aborted", zd.ZoneName, err)
		}
		// No answer, so the parent may have applied the UPDATE: keep the key.
		return "", oldkeyid, newkeyid, ur, fmt.Errorf("zone %s: failed to send update message: %v (new key %d kept in state %s)",
			zd.ZoneName, err, newkeyid, Sig0StateCreated)
	}
	if rcode != dns.RcodeSuccess {
		if !unanswered {
			zd.discardRolloverKey(pkc)
		}
		return "", oldkeyid, newkeyid, ur, fmt.Errorf("zone %s: update message failed: %s%s. Rollover aborted",
			zd.ZoneName, rcodeName(rcode), edeSuffix(updateResultEDEText(ur)))
	}
	return fmt.Sprintf("zone %s: successfully added new key with keyid %d",
		zd.ZoneName, newkeyid), oldkeyid, newkeyid, ur, nil
}

// rolloverKeyState asks the parent's UPDATE Receiver rcv about key pkc with a
// null UPDATE signed by pkc, with the rollover's retries.
func (zd *ZoneData) rolloverKeyState(ctx context.Context, pkc *PrivateKeyCache, rcv *updateReceiver) (*edns0.KeyStateOption, error) {
	rcode, ur, _, err := zd.sendRolloverUpdate(ctx, newNullUpdate(zd.GetParent()), &Sig0ActiveKeys{Keys: []*PrivateKeyCache{pkc}}, rcv)
	if err != nil {
		return nil, err
	}
	return keyStateFromNullUpdate(pkc.KeyRR.KeyTag(), rcode, ur)
}

// rolloverAfterBADKEY acts on a roll answered BADKEY: the parent does not know
// the old key. "If the response to such an UPDATE is lost, a retry signed
// with the old key results in BADKEY once the rollover has been applied; the
// child should then switch to the new key, and re-bootstrap only if that key
// is unknown as well" (§"Rolling the SIG(0) Key and Re-bootstrapping"). A null
// UPDATE signed with the new key tells which.
func (zd *ZoneData) rolloverAfterBADKEY(ctx context.Context, pkc, oldkey *PrivateKeyCache, rcv *updateReceiver, ur UpdateResult) (string, uint16, uint16, UpdateResult, error) {
	oldkeyid, newkeyid := oldkey.KeyRR.KeyTag(), pkc.KeyRR.KeyTag()
	lgHandler.Warn("RolloverSig0KeyWithParent: the parent does not know the old key; asking it about the new one",
		"zone", zd.ZoneName, "oldKeyid", oldkeyid, "newKeyid", newkeyid)
	ks, err := zd.rolloverKeyState(ctx, pkc, rcv)
	if err != nil {
		return "", oldkeyid, newkeyid, ur, fmt.Errorf("zone %s: the parent answered BADKEY to the roll: it does not know key %d. "+
			"Asking it about key %d failed: %v. Key %d is kept in state %s; the next roll-key asks again",
			zd.ZoneName, oldkeyid, newkeyid, err, newkeyid, Sig0StateCreated)
	}
	switch ks.KeyState {
	case edns0.KeyStateTrusted:
		return zd.finishSig0Rollover(ctx, pkc, oldkey, ur, "the parent had applied the roll, and its answer was lost")

	case edns0.KeyStateUnknown:
		// Neither key: switch to the new one, and bootstrap it. The old key
		// is retired here and never sent again.
		lgHandler.Warn("RolloverSig0KeyWithParent: the parent knows neither key; switching to the new key and bootstrapping it",
			"zone", zd.ZoneName, "oldKeyid", oldkeyid, "newKeyid", newkeyid)
		msg, _, _, _, err := zd.finishSig0Rollover(ctx, pkc, oldkey, ur, "")
		if err != nil {
			return "", oldkeyid, newkeyid, ur, err
		}
		if berr := rolloverReBootstrap(ctx, zd); berr != nil {
			return "", oldkeyid, newkeyid, ur, fmt.Errorf("zone %s: the parent knew neither key %d nor key %d. "+
				"The zone now signs with key %d and publishes it, and its bootstrap UPDATE is not sent yet: %v. "+
				"The next delegation UPDATE (BADKEY) or zone load sends it",
				zd.ZoneName, oldkeyid, newkeyid, newkeyid, berr)
		}
		return msg + fmt.Sprintf("; the parent knew neither key, so key %d was bootstrapped, and the parent trusts it once it has validated it", newkeyid),
			oldkeyid, newkeyid, ur, nil
	}
	return "", oldkeyid, newkeyid, ur, fmt.Errorf("zone %s: the parent answered BADKEY to the roll: it does not know key %d, "+
		"and it holds key %d without trusting it%s. Key %d is kept in state %s and the zone signs with key %d; the next roll-key asks again",
		zd.ZoneName, oldkeyid, newkeyid, edeSuffix(ks.ExtraText), newkeyid, Sig0StateCreated, oldkeyid)
}

// finishSig0Rollover makes the new key pkc active and retires oldkey, here,
// once the parent trusts the new key, and publishes it: at the apex (unless
// the zone says dont-publish-key), and wherever a via-ns bootstrap put the
// old one. note says how the roll was learnt to be applied, when not by its
// own NOERROR.
func (zd *ZoneData) finishSig0Rollover(ctx context.Context, pkc, oldkey *PrivateKeyCache, ur UpdateResult, note string) (string, uint16, uint16, UpdateResult, error) {
	oldkeyid, newkeyid := oldkey.KeyRR.KeyTag(), pkc.KeyRR.KeyTag()
	if err := zd.activateRolledSig0Key(pkc, oldkey); err != nil {
		// The parent trusts only the new key now, and this zone still signs
		// with the old one. A new roll-key would sign with the old key too,
		// so name the way out instead.
		msg := fmt.Sprintf("zone %s: the parent now trusts only key %d, but the local key state change failed: %v. "+
			"Set the states with this daemon's CLI: %s",
			zd.ZoneName, newkeyid, err, sig0SetstateRecovery(zd.ZoneName, newkeyid, oldkeyid))
		zd.Logger.Print(msg)
		return "", oldkeyid, newkeyid, ur, errors.New(msg)
	}

	newSak := &Sig0ActiveKeys{Keys: []*PrivateKeyCache{pkc}}
	if zd.Option(OptDontPublishKey) {
		// The zone's choice, as in Sig0KeyPreparation: not a failure, and
		// not a reason to skip the rest (a re-bootstrap may follow).
		lgHandler.Info("RolloverSig0KeyWithParent: dont-publish-key is set, the new key is not published at the apex",
			"zone", zd.ZoneName, "newKeyid", newkeyid)
	} else if err := zd.PublishKeyRRs(newSak); err != nil {
		msg := fmt.Sprintf("zone %s: failed to publish new key: %v", zd.ZoneName, err)
		zd.Logger.Print(msg)
		return "", oldkeyid, newkeyid, ur, errors.New(msg)
	}
	if _, err := zd.refreshSig0KeyAtSignalNames(ctx, []dns.RR{&pkc.KeyRR}); err != nil {
		msg := fmt.Sprintf("zone %s: rolled to SIG(0) key %d, but signal names where its via-ns bootstrap published key %d may still hold it: %v",
			zd.ZoneName, newkeyid, oldkeyid, err)
		zd.Logger.Print(msg)
		return "", oldkeyid, newkeyid, ur, errors.New(msg)
	}
	msg := fmt.Sprintf("zone %s: successfully rolled from SIG(0) key %d to SIG(0) key %d",
		zd.ZoneName, oldkeyid, newkeyid)
	if note != "" {
		msg += " (" + note + ")"
	}
	return msg, oldkeyid, newkeyid, ur, nil
}

// pendingRolloverKeys returns the zone's SIG(0) keys that a roll made and did
// not finish (state created, creator sig0RolloverCreator), newest first.
func (zd *ZoneData) pendingRolloverKeys() ([]*PrivateKeyCache, error) {
	ids, err := zd.KeyDB.sig0KeyidsInState(zd.ZoneName, Sig0StateCreated, sig0RolloverCreator)
	if err != nil {
		return nil, err
	}
	var keys []*PrivateKeyCache
	for i := len(ids) - 1; i >= 0; i-- {
		pkc, _, _, found, err := zd.KeyDB.GetSig0KeyByKeyid(zd.ZoneName, ids[i])
		if err != nil {
			return nil, err
		}
		if found {
			keys = append(keys, pkc)
		}
	}
	return keys, nil
}

// resumeSig0Rollover settles the rolls an earlier call left unfinished, its
// UPDATE unanswered: each pending key is asked about with a null UPDATE
// signed by it. A key the parent trusts finishes its roll, and resumed is its
// key tag. A key the parent does not know was never applied, and is
// discarded. Any other answer, or none, stops the new roll with an error.
func (zd *ZoneData) resumeSig0Rollover(ctx context.Context, oldkey *PrivateKeyCache, rcv *updateReceiver) (msg string, resumed uint16, err error) {
	pending, err := zd.pendingRolloverKeys()
	if err != nil {
		return "", 0, fmt.Errorf("zone %s: looking for an unfinished SIG(0) roll: %v", zd.ZoneName, err)
	}
	for _, pkc := range pending {
		keyid := pkc.KeyRR.KeyTag()
		ks, kerr := zd.rolloverKeyState(ctx, pkc, rcv)
		switch {
		case kerr != nil:
			return "", 0, fmt.Errorf("zone %s: an earlier roll to key %d got no answer, and asking the parent about key %d failed: %v. Not rolling again until the parent's answer is known",
				zd.ZoneName, keyid, keyid, kerr)
		case ks.KeyState == edns0.KeyStateTrusted:
			msg, _, _, _, err := zd.finishSig0Rollover(ctx, pkc, oldkey, UpdateResult{}, "finishing an earlier roll, whose answer was lost")
			return msg, keyid, err
		case ks.KeyState == edns0.KeyStateUnknown:
			lgHandler.Info("RolloverSig0KeyWithParent: an earlier roll was not applied by the parent; discarding its key",
				"zone", zd.ZoneName, "keyid", keyid)
			zd.discardRolloverKey(pkc)
		default:
			return "", 0, fmt.Errorf("zone %s: an earlier roll to key %d got no answer, and the parent holds key %d without trusting it%s. Not rolling again until it does, or until key %d is deleted from the keystore",
				zd.ZoneName, keyid, keyid, edeSuffix(ks.ExtraText), keyid)
		}
	}
	return "", 0, nil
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
