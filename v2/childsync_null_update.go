/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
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

// The child's side of the null UPDATE (draft-ietf-dnsop-delegation-mgmt-via-ddns-03
// §"Rolling the SIG(0) Key and Re-bootstrapping"): an UPDATE with an empty
// Update Section, signed with the key the child asks about. It changes
// nothing, so the RCODE of the answer is the state of the key: NOERROR, the
// key is trusted; BADKEY, the key is unknown; REFUSED, the key is known and
// not trusted. It replaces the KeyState EDNS(0) inquiry: it needs no option
// the parent has to implement, and it is signed by the key in question, so it
// works for a key in any state of the keystore -- one being rolled in, one
// being retired.

// errChildUpdateSign marks an UPDATE the child could not sign. Not a parent's
// answer and not a transport failure: no retry signs it any better.
var errChildUpdateSign = errors.New("the UPDATE could not be signed")

// signChildUpdate signs an UPDATE the child sends its parent with sak under
// signer, and returns the signed copy; m is not changed.
//
// Every child UPDATE goes through here (delegation sync, DS delivery,
// bootstrap, rollover, null UPDATE), for three things:
//   - the copy: a retry signs m afresh, so each attempt has its own
//     signature with a later inception (§"Sending the UPDATE"; SignMsg keeps
//     the inception from going backwards). Any SIG(0) m already carries is
//     dropped from the copy first.
//   - the OPT: an UPDATE MUST include one (§"Sending the UPDATE"); one is
//     added if m has none.
//   - the Report-Channel option (RFC 9567 §6.1), when
//     parentsync.update.report-channel is set: added to the OPT before
//     signing, so that the SIG(0) covers it.
//
// It is not part of SignMsg, which the receiver uses for its own responses
// too.
func signChildUpdate(m *dns.Msg, signer string, sak *Sig0ActiveKeys) (*dns.Msg, error) {
	if m == nil {
		return nil, fmt.Errorf("%w: no message", errChildUpdateSign)
	}
	c := m.Copy()
	extra := c.Extra[:0]
	for _, rr := range c.Extra {
		if rr.Header().Rrtype == dns.TypeSIG {
			continue
		}
		extra = append(extra, rr)
	}
	c.Extra = extra
	opt := c.IsEdns0()
	if opt == nil {
		c.SetEdns0(1232, true)
		opt = c.IsEdns0()
	}
	if agent := ParentSyncConfig().Update.ReportChannel; agent != "" {
		edns0.RemoveEROption(opt)
		if err := edns0.AddEROption(opt, agent); err != nil {
			return nil, fmt.Errorf("%w: Report-Channel option %q: %v", errChildUpdateSign, agent, err)
		}
	}
	sm, err := SignMsg(*c, signer, sak)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errChildUpdateSign, err)
	}
	if sm == nil {
		return nil, fmt.Errorf("%w: signing produced no message and no error", errChildUpdateSign)
	}
	return sm, nil
}

// newNullUpdate builds a null UPDATE for parent: the Zone Section names the
// parent zone, the Prerequisite and Update Sections are empty, and the
// Additional Section has the OPT that an UPDATE MUST carry.
func newNullUpdate(parent string) *dns.Msg {
	m := new(dns.Msg)
	m.SetUpdate(dns.Fqdn(parent))
	m.SetEdns0(1232, true)
	return m
}

// nullUpdateSend sends one signed null UPDATE. A test replaces it to play the
// parent.
var nullUpdateSend = sendChildUpdate

// sendNullUpdate signs a null UPDATE for parent with pkc alone, under signer,
// and sends it to the UPDATE Receiver rcv, once. The answer comes back as
// sendChildUpdate returns it: a rejection is an rcode, only no answer at all
// (or only answers the child disregards) is an error, and ur.Authenticated
// says whether the answer was authenticated.
func sendNullUpdate(ctx context.Context, signer string, pkc *PrivateKeyCache, parent string, rcv *updateReceiver) (int, UpdateResult, error) {
	if pkc == nil {
		return 0, UpdateResult{}, fmt.Errorf("%w: no key", errChildUpdateSign)
	}
	sm, err := signChildUpdate(newNullUpdate(parent), signer, &Sig0ActiveKeys{Keys: []*PrivateKeyCache{pkc}})
	if err != nil {
		return 0, UpdateResult{}, err
	}
	return nullUpdateSend(ctx, sm, dns.Fqdn(parent), rcv)
}

// keyStateFromNullUpdate reads the parent's answer to a null UPDATE signed by
// key keyid as the state of that key, in the KeyState codepoints the callers
// already speak (tdns-mp among them):
//
//	NOERROR -> KeyStateTrusted
//	BADKEY  -> KeyStateUnknown
//	REFUSED -> KeyStateBootstrapAutoOngoing (known, not trusted)
//
// The RCODE alone decides. An EDE that came with the answer is diagnostic
// (§"Interpretation of the Response", RFC 8914 §6): it goes into ExtraText
// and nowhere else. Any other answer says nothing about the key: FORMERR is
// a message the parent could not take, BADTIME a clock the parent does not
// accept, SERVFAIL a parent that failed. Those are errors.
func keyStateFromNullUpdate(keyid uint16, rcode int, ur UpdateResult) (*edns0.KeyStateOption, error) {
	ks := &edns0.KeyStateOption{KeyID: keyid, ExtraText: updateResultEDEText(ur)}
	switch rcode {
	case dns.RcodeSuccess:
		ks.KeyState = edns0.KeyStateTrusted
	case dns.RcodeBadKey:
		ks.KeyState = edns0.KeyStateUnknown
	case dns.RcodeRefused:
		ks.KeyState = edns0.KeyStateBootstrapAutoOngoing
	case dns.RcodeBadTime:
		return nil, fmt.Errorf("the parent answered the null UPDATE for key %d with BADTIME: it does not accept the signature's times; check this host's clock%s",
			keyid, edeSuffix(ks.ExtraText))
	default:
		return nil, fmt.Errorf("the parent answered the null UPDATE for key %d with %s, which says nothing about the key%s",
			keyid, rcodeName(rcode), edeSuffix(ks.ExtraText))
	}
	return ks, nil
}

// updateResultEDEText is the EDE of a parent's answer as one line of text,
// or "" when the answer carried none.
func updateResultEDEText(ur UpdateResult) string {
	if !ur.EDEFound {
		return ""
	}
	text := ur.EDEMessage
	if text == "" {
		text, _ = edns0.EDEToString(ur.EDECode)
	}
	return fmt.Sprintf("%s (EDE %d)", text, ur.EDECode)
}

func edeSuffix(text string) string {
	if text == "" {
		return ""
	}
	return ": " + text
}

func rcodeName(rcode int) string {
	if s, ok := dns.RcodeToString[rcode]; ok {
		return s
	}
	return fmt.Sprintf("RCODE%d", rcode)
}

// nullUpdateTarget finds where child's null UPDATE goes: the parent zone,
// which the Zone Section names, and the DSYNC UPDATE target for child. A
// test replaces it.
var nullUpdateTarget = func(ctx context.Context, imr *Imr, child string) (string, *DsyncTarget, error) {
	if imr == nil {
		return "", nil, fmt.Errorf("no resolver to find the parent's UPDATE target with: %w", ErrNoImrEngine)
	}
	target, err := imr.LookupDSYNCTarget(ctx, child, dns.TypeANY, core.SchemeUpdate)
	if err != nil {
		return "", nil, fmt.Errorf("DSYNC lookup failed: %v", err)
	}
	if target == nil || len(target.Addresses) == 0 {
		return "", nil, fmt.Errorf("the parent's DSYNC UPDATE target for %s has no address", child)
	}
	var parent string
	if zd, ok := Zones.Get(child); ok && zd != nil {
		parent, err = zd.ResolveParentVia(imr)
	} else {
		parent, err = imr.ParentZone(child)
	}
	if err != nil {
		return "", nil, fmt.Errorf("parent zone of %s: %v", child, err)
	}
	if parent == "" || parent == "." {
		return "", nil, fmt.Errorf("parent zone of %s is unknown", child)
	}
	return dns.Fqdn(parent), target, nil
}

// QueryParentKeyState asks the parent's UPDATE Receiver, found by DSYNC
// discovery, what it holds about keyName's SIG(0) key keyid, by a null UPDATE
// signed with that key itself, whatever its state in the keystore. The answer
// comes back as a KeyState option (keyStateFromNullUpdate): KeyStateTrusted,
// KeyStateUnknown or KeyStateBootstrapAutoOngoing, with the parent's EDE, if
// any, in ExtraText. Any other answer, and no answer, is an error.
//
// authenticated says whether the answer was authenticated: it carried a
// SIG(0) by the UPDATE Receiver's key, over the null UPDATE and the answer,
// and the child trusts that key (§"Mutual Authentication";
// updateReceiver.authenticate). An answer that is not authenticated is acted
// on only when the child has no trusted key for the receiver; with one, an
// unsigned or badly signed answer is disregarded, and with no other answer
// this returns an error, as for no answer. The worst an unauthenticated
// answer can do is a needless bootstrap or a poll that stops early
// (§"Authenticating Responses").
//
// The signature and the exported shape are kept for the callers outside this
// module.
func QueryParentKeyState(ctx context.Context, kdb *KeyDB, imr *Imr, keyName string, keyid uint16) (*edns0.KeyStateOption, bool, error) {
	keyName = dns.Fqdn(keyName)
	pkc, state, _, found, err := kdb.GetSig0KeyByKeyid(keyName, keyid)
	if err != nil {
		return nil, false, fmt.Errorf("keystore lookup of SIG(0) key %s/%d: %w", keyName, keyid, err)
	}
	if !found {
		return nil, false, fmt.Errorf("no SIG(0) key %d for %s in the keystore; a null UPDATE is signed by the key it asks about",
			keyid, keyName)
	}
	parent, target, err := nullUpdateTarget(ctx, imr, keyName)
	if err != nil {
		return nil, false, err
	}
	rcode, ur, err := sendNullUpdate(ctx, keyName, pkc, parent, newUpdateReceiver(kdb, imr, target))
	if err != nil {
		return nil, false, fmt.Errorf("null UPDATE for key %d to %s: %w", keyid, parent, err)
	}
	ks, err := keyStateFromNullUpdate(keyid, rcode, ur)
	if err != nil {
		return nil, ur.Authenticated, err
	}
	lgElect.Debug("QueryParentKeyState: the parent answered the null UPDATE",
		"zone", keyName, "keyid", keyid, "keystate", state, "rcode", rcodeName(rcode),
		"parentstate", edns0.KeyStateToString(ks.KeyState), "detail", ks.ExtraText,
		"authenticated", ur.Authenticated)
	return ks, ur.Authenticated, nil
}
