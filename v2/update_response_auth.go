/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */
package tdns

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/johanix/tdns/v2/cache"
	core "github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
)

// Mutual authentication (draft-ietf-dnsop-delegation-mgmt-via-ddns-03
// §"Mutual Authentication", §"Authenticating Responses"): the child signs its
// UPDATEs with its SIG(0) key, and the parent's UPDATE Receiver signs its
// answers with its own.
//
// The receiver's half. An UPDATE Receiver that publishes a KEY at its DSYNC
// UPDATE target "MUST sign all its responses" with that key, under that name.
// tdns signs every answer to a delegation-management UPDATE, whatever its
// RCODE, a null UPDATE's included, and every answer given before the UPDATE
// is classified, which may be one (receiverSigningWriter). An update of the
// zone's own data (ZONE-UPDATE) is not part of the mechanism, and its answer
// is not signed. An UPDATE that carries a TSIG gets a TSIG-signed answer and
// no SIG(0): a message has room for one of the two, as the last record. A
// receiver that publishes no KEY signs nothing.
//
// The signature covers the request, as received, as well as the response
// (RFC 2931 §3.1), so it binds the answer to the UPDATE it answers: a signed
// answer to one UPDATE cannot be replayed as the answer to another.
//
// The child's half. The child checks the signature over the bytes it sent and
// the bytes it received.
//
// The child trusts the receiver's key when
//
//   - the KEY RRset at the target and the DSYNC RRset that named the target
//     are both DNSSEC-secure, or
//   - the operator has put the receiver's KEY in the child's truststore and
//     trusted it (manual bootstrap: `truststore sig0 add --child <target>
//     --src <keyfile>` followed by `... trust --keyid <id>`).
//
// With a trusted key, an answer that is unsigned or whose signature does not
// verify is disregarded: it is treated as no answer at all, and the UPDATE is
// retried as for a timeout. Before an answer is disregarded the KEY RRset at
// the target is fetched once more, past the resolver's cache, and the
// signature is checked against that: the receiver may have rolled its key.
// The key stays trusted unless that second lookup shows, DNSSEC-secure, that
// the receiver publishes no KEY. A second lookup that fails, or whose answer
// is not DNSSEC-secure, says nothing about the key, and the answer is
// disregarded.
//
// With no trusted key, settled by the lookup (the DSYNC RRset or the KEY
// RRset is insecure, or a DNSSEC-secure or insecure answer says no KEY is
// published at the target), the child acts on the answer, signed or not,
// unauthenticated: tdns choice, the draft's "subject to local policy". The
// worst a forged answer can then do is a needless bootstrap, a retry that
// stops early, or an UPDATE given up on; it cannot change the parent
// (§"Authenticating Responses").
//
// The child acts on an answer only once its KEY lookup has settled the
// question (project owner, 2026-12-15). A KEY lookup that fails, or whose
// answer has no DNSSEC verdict, settles nothing; nor does a DNSSEC verdict
// of bogus, on the DSYNC RRset or on the KEY RRset: a chain of trust that
// exists and fails is what an attack looks like, not an unsigned zone (the
// SVCB bootstrap advertisement is ignored for the same reason, whatever
// allow-insecure says). The answer is then checked against the fresh
// lookup, and disregarded unless that settles it, whether a key was trusted
// before or not.

// receiverSigningWriter signs the UPDATE Receiver's answer to an UPDATE, as
// the receiver's half of mutual authentication above describes.
// UpdateResponder writes every answer through it, so whatever path answers,
// the answer is signed here. The transport's writers underneath may still
// truncate it (UDP), which costs the signature, and the TC bit sends the
// child to TCP; an answer to an UPDATE is far below 512 octets.
type receiverSigningWriter struct {
	dns.ResponseWriter
	req  *dns.Msg
	wire []byte // req as received; nil when the transport did not keep it
	// zd is the zone the UPDATE is for, once UpdateResponder has found it.
	// An answer given before that is not signed: no zone, no receiver.
	zd *ZoneData
	// status is the UPDATE's status; its Type says whether this is a
	// delegation-management UPDATE.
	status *UpdateStatus
}

// Unwrap gives the writer underneath, for connectionState and requestWire.
func (w *receiverSigningWriter) Unwrap() dns.ResponseWriter { return w.ResponseWriter }

func (w *receiverSigningWriter) WriteMsg(m *dns.Msg) error {
	if signed := w.sign(m); signed != nil {
		return w.ResponseWriter.WriteMsg(signed)
	}
	return w.ResponseWriter.WriteMsg(m)
}

// sign returns m signed by the receiver's key, or nil when m is to go out
// as it is.
func (w *receiverSigningWriter) sign(m *dns.Msg) *dns.Msg {
	if m == nil || w.zd == nil || w.req == nil || w.req.IsTsig() != nil {
		return nil
	}
	if w.status != nil && w.status.Type == "ZONE-UPDATE" {
		return nil
	}
	signer, pkc := w.zd.receiverSigningKey()
	if pkc == nil {
		return nil
	}
	query := w.wire
	if len(query) == 0 {
		// The transports keep the bytes of every request that ends in a
		// SIG RR, which is every child's UPDATE (requestWire). A re-pack is
		// only for an UPDATE without one, from no child of this mechanism.
		var err error
		if query, err = w.req.Pack(); err != nil {
			lgHandler.Warn("cannot sign the answer to an UPDATE: the request does not pack",
				"zone", w.zd.ZoneName, "receiver", signer, "err", err)
			return nil
		}
	}
	signed, err := signReceiverResponse(m, signer, pkc, query, time.Now())
	if err != nil {
		// An unsigned answer is still an answer: a child that does not trust
		// the receiver's key acts on it, and one that does retries.
		lgHandler.Error("could not sign the answer to an UPDATE with the UPDATE Receiver's key; sending it unsigned",
			"zone", w.zd.ZoneName, "receiver", signer, "keyid", pkc.KeyRR.KeyTag(), "rcode", rcodeName(m.Rcode), "err", err)
		return nil
	}
	return signed
}

// signReceiverResponse returns a copy of m with a SIG(0) by pkc under the
// name signer, over query and m (RFC 2931 §3.1). The validity window is the
// one the child's own UPDATEs carry (sig0InceptionBackdate,
// sig0ExpirationAhead), counted from now. The monotonic mark the child's
// signatures keep (sig0SignatureTimes) is not kept here: it guards the
// receiver's replay check against a child whose clock steps back, and no one
// holds the receiver's answers to an inception.
//
// The copy is packed uncompressed, as the transport packs a message that
// fits (Msg.Truncate), so that the bytes signed are the bytes sent.
func signReceiverResponse(m *dns.Msg, signer string, pkc *PrivateKeyCache, query []byte, now time.Time) (*dns.Msg, error) {
	out := m.Copy()
	out.Compress = false
	sig := new(dns.SIG)
	sig.KeyTag = pkc.KeyRR.KeyTag()
	sig.Algorithm = pkc.KeyRR.Algorithm
	sig.SignerName = dns.Fqdn(signer)
	sig.Inception = uint32(now.Add(-sig0InceptionBackdate).Unix())
	sig.Expiration = uint32(now.Add(sig0ExpirationAhead).Unix())
	if _, err := sig.SignResponse(pkc.CS, out, query); err != nil {
		return nil, err
	}
	out.Extra = append(out.Extra, sig)
	return out, nil
}

// receiverSigningKey returns the name of zd's UPDATE Receiver, its DSYNC
// UPDATE target, and the key it signs its answers with: an active SIG(0) key
// for that name whose KEY is published there. No key when the receiver
// publishes none of its own: then it signs nothing.
//
// Published means in the zone data this server serves for the target, which
// is the zone itself for a target below its apex, as SetupZoneSync publishes
// it (and as the childsync proxy of a tdns-agent has the parent's primary
// publish it). For a target in a zone this server does not serve, the
// publication cannot be seen from here, and an active key for the name is
// taken as published: the key exists to be published there, and an answer
// signed when it need not be costs nothing, while one left unsigned when it
// should be is disregarded by a child that trusts the key.
func (zd *ZoneData) receiverSigningKey() (string, *PrivateKeyCache) {
	target := DsyncUpdateTargetName(zd.ZoneName)
	if target == "" {
		return "", nil
	}
	kdb := zd.KeyDB
	if kdb == nil {
		kdb = Conf.Internal.KeyDB
	}
	if kdb == nil {
		return target, nil
	}
	sak, err := kdb.GetSig0Keys(target, Sig0StateActive)
	if err != nil || sak == nil || len(sak.Keys) == 0 {
		return target, nil
	}
	tz := zd
	if !dns.IsSubDomain(zd.ZoneName, target) {
		tz = FindZone(target)
	}
	if tz == nil {
		return target, sak.Keys[0]
	}
	owner, err := tz.GetOwner(target)
	if err != nil || owner == nil {
		return target, nil
	}
	rrset, ok := owner.RRtypes.Get(dns.TypeKEY)
	if !ok {
		return target, nil
	}
	for _, rr := range rrset.RRs {
		pub, ok := rr.(*dns.KEY)
		if !ok {
			continue
		}
		for _, held := range sak.Keys {
			if keyRRSameKey(&held.KeyRR, pub) {
				return target, held
			}
		}
	}
	return target, nil
}

// errResponseDisregarded marks an answer from the UPDATE Receiver that the
// child disregards: the receiver's key is trusted and the answer does not
// carry a valid signature by it, or the KEY lookup settled nothing.
var errResponseDisregarded = errors.New("the UPDATE Receiver's answer is disregarded")

// receiverKeyFetcher returns the KEY RRset published at the UPDATE
// Receiver's name (the DSYNC UPDATE target) and the DNSSEC verdict on that
// answer. No RRset and no error is "no KEY published there", with the verdict
// on the denial. Injected so the logic can be tested without a resolver; the
// production fetcher is imrReceiverKeyFetcher.
type receiverKeyFetcher func(ctx context.Context, name string) (keys []dns.RR, state cache.ValidationState, err error)

// imrReceiverKeyFetcher looks the receiver's KEY up through the IMR. With
// fresh the IMR's cached answer is not used (ImrQueryFresh): that is the
// second look before an answer is disregarded, which must see a key the
// receiver has rolled to. nil when there is no IMR.
func imrReceiverKeyFetcher(imr *Imr, fresh bool) receiverKeyFetcher {
	if imr == nil {
		return nil
	}
	return func(ctx context.Context, name string) ([]dns.RR, cache.ValidationState, error) {
		query := imr.ImrQuery
		if fresh {
			query = imr.ImrQueryFresh
		}
		resp, err := query(ctx, dns.Fqdn(name), dns.TypeKEY, dns.ClassINET)
		if err != nil {
			return nil, 0, fmt.Errorf("KEY lookup for %s failed: %v", name, err)
		}
		if resp == nil || resp.Error {
			msg := "no response"
			if resp != nil {
				msg = resp.ErrorMsg
			}
			return nil, 0, fmt.Errorf("KEY lookup for %s failed: %s", name, msg)
		}
		if resp.RRset == nil {
			return nil, resp.ValidationState, nil
		}
		return resp.RRset.RRs, resp.ValidationState, nil
	}
}

// receiverKeyTrust returns the KEYs for the receiver name that the child's
// operator has trusted in the truststore. Injected for the same reason as
// receiverKeyFetcher; the production lookup is KeyDB.trustedReceiverKeys.
type receiverKeyTrust func(name string) []*dns.KEY

// trustedReceiverKeys reads the truststore for name's trusted KEYs. Only a
// key explicitly marked trusted counts: `truststore sig0 add --src <file>`
// stores a key untrusted, and the operator's `trust` is the manual bootstrap
// the draft describes.
func (kdb *KeyDB) trustedReceiverKeys(name string) []*dns.KEY {
	if kdb == nil {
		return nil
	}
	rows, err := kdb.Query("SELECT keyrr FROM Sig0TrustStore WHERE zonename = ? COLLATE NOCASE AND trusted = 1", dns.Fqdn(name))
	if err != nil {
		lgDns.Debug("truststore lookup of the UPDATE Receiver's key failed", "receiver", name, "err", err)
		return nil
	}
	defer rows.Close()
	var keys []*dns.KEY
	for rows.Next() {
		var keyrr string
		if err := rows.Scan(&keyrr); err != nil {
			continue
		}
		rr, err := dns.NewRR(keyrr)
		if err != nil {
			continue
		}
		if key, ok := rr.(*dns.KEY); ok {
			keys = append(keys, key)
		}
	}
	return keys
}

// updateReceiver is the parent's UPDATE Receiver as a child sends to it: the
// DSYNC UPDATE target (its name, its addresses, and what DNSSEC said about the
// DSYNC lookup that named it), and how the child finds the receiver's key to
// authenticate the answers with.
type updateReceiver struct {
	target  *DsyncTarget
	trusted receiverKeyTrust
	fetch   receiverKeyFetcher // the KEY RRset at the target, as the IMR has it
	refetch receiverKeyFetcher // the same, past the IMR's cache
}

// newUpdateReceiver is the receiver at target, its key looked up through imr
// and in kdb's truststore. Either may be nil: no IMR, no DNSSEC-validated
// key; no keystore, no manually trusted one.
func newUpdateReceiver(kdb *KeyDB, imr *Imr, target *DsyncTarget) *updateReceiver {
	u := &updateReceiver{
		target:  target,
		fetch:   imrReceiverKeyFetcher(imr, false),
		refetch: imrReceiverKeyFetcher(imr, true),
	}
	if kdb != nil {
		u.trusted = kdb.trustedReceiverKeys
	}
	return u
}

// addressReceiver is a receiver known only by its addresses: its answers
// are acted on unauthenticated, as there is no name to look its key up by.
func addressReceiver(addrs []string) *updateReceiver {
	return &updateReceiver{target: &DsyncTarget{Addresses: addrs}}
}

func (u *updateReceiver) addresses() []string {
	if u == nil || u.target == nil {
		return nil
	}
	return u.target.Addresses
}

// name is the receiver's identity, the DSYNC UPDATE target; "" when it is
// not known.
func (u *updateReceiver) name() string {
	if u == nil || u.target == nil || u.target.Name == "" {
		return ""
	}
	return dns.Fqdn(u.target.Name)
}

// receiverKeyVerdict is what the child can say about the receiver's key.
type receiverKeyVerdict int

const (
	// receiverKeyUntrusted: no key the child trusts. Answers are acted on,
	// unauthenticated, when the lookup settled it (receiverKeys.settled).
	receiverKeyUntrusted receiverKeyVerdict = iota
	// receiverKeyTrusted: the answers must be signed by one of the keys.
	receiverKeyTrusted
	// receiverKeyUnknown: a bogus DNSSEC verdict. Neither trusted nor known
	// to be untrusted.
	receiverKeyUnknown
)

// receiverKeys is the receiver's key as the child knows it at one moment.
type receiverKeys struct {
	verdict receiverKeyVerdict
	keys    []*dns.KEY
	reason  string // why, for the log
	// settled: an untrusted verdict that the lookup established, with a
	// DNSSEC verdict of secure or insecure, rather than one it failed to
	// reach (an error, or no DNSSEC verdict).
	settled bool
	// denied: a DNSSEC-secure answer that no KEY is published at the
	// receiver. The only untrusted verdict that ends the trust in a key
	// the child held before.
	denied bool
}

// settledState says whether state is a DNSSEC verdict the child can act on:
// secure or insecure. Bogus, indeterminate and none settle nothing.
func settledState(state cache.ValidationState) bool {
	return state == cache.ValidationStateSecure || state == cache.ValidationStateInsecure
}

// keysVia establishes the receiver's key with fetch (the cached or the fresh
// lookup), and the truststore.
func (u *updateReceiver) keysVia(ctx context.Context, fetch receiverKeyFetcher) receiverKeys {
	receiver := u.name()
	var rk receiverKeys
	switch {
	case u.target.Bogus:
		rk = receiverKeys{verdict: receiverKeyUnknown,
			reason: "the DSYNC RRset that named the receiver failed DNSSEC validation (bogus)"}
	case !u.target.Validated:
		rk = receiverKeys{verdict: receiverKeyUntrusted, settled: true,
			reason: "the DSYNC RRset that named the receiver is not DNSSEC-secure"}
	case fetch == nil:
		rk = receiverKeys{verdict: receiverKeyUntrusted, settled: true,
			reason: "no resolver to look up the receiver's KEY with"}
	default:
		rrs, state, err := fetch(ctx, receiver)
		keys := keysOwnedBy(rrs, receiver)
		switch {
		case err != nil:
			rk = receiverKeys{verdict: receiverKeyUntrusted, reason: err.Error()}
		case state == cache.ValidationStateBogus:
			rk = receiverKeys{verdict: receiverKeyUnknown,
				reason: "the KEY RRset at the receiver failed DNSSEC validation (bogus)"}
		case len(keys) == 0 && settledState(state):
			rk = receiverKeys{verdict: receiverKeyUntrusted, reason: "no KEY is published at the receiver",
				settled: true, denied: state == cache.ValidationStateSecure}
		case len(keys) == 0:
			rk = receiverKeys{verdict: receiverKeyUntrusted,
				reason: "the answer that no KEY is published at the receiver has no DNSSEC verdict"}
		case state == cache.ValidationStateInsecure:
			rk = receiverKeys{verdict: receiverKeyUntrusted, settled: true,
				reason: "the KEY RRset at the receiver is not DNSSEC-secure"}
		case state != cache.ValidationStateSecure:
			rk = receiverKeys{verdict: receiverKeyUntrusted,
				reason: "the KEY RRset at the receiver has no DNSSEC verdict"}
		default:
			rk = receiverKeys{verdict: receiverKeyTrusted, keys: keys,
				reason: "the KEY RRset at the receiver and the DSYNC RRset are DNSSEC-secure"}
		}
	}
	if u.trusted != nil {
		if manual := u.trusted(receiver); len(manual) > 0 {
			// A key the operator trusted holds whatever the DNS says.
			if rk.verdict != receiverKeyTrusted {
				rk.keys = nil
			}
			rk.verdict = receiverKeyTrusted
			rk.keys = append(manual, rk.keys...)
			rk.reason = "the receiver's KEY is trusted in the truststore"
		}
	}
	return rk
}

func keysOwnedBy(rrs []dns.RR, owner string) []*dns.KEY {
	var keys []*dns.KEY
	for _, rr := range rrs {
		if key, ok := rr.(*dns.KEY); ok && core.EqualNames(key.Hdr.Name, owner) {
			keys = append(keys, key)
		}
	}
	return keys
}

// authenticate decides what the child makes of r, the receiver's answer to
// the UPDATE query (as sent); wire is r as received.
//
// authenticated: r's SIG(0) verified with a key of the receiver that the
// child trusts. err (errResponseDisregarded): the child trusts the
// receiver's key and r is not signed by it, also after a fresh look at the
// KEY RRset, or that fresh look failed or is not DNSSEC-secure; or neither
// look settled whether the receiver has a key; r is to be treated as no
// answer. Neither: r is acted on, unauthenticated.
func (u *updateReceiver) authenticate(ctx context.Context, query, wire []byte, r *dns.Msg) (bool, error) {
	receiver := u.name()
	if receiver == "" {
		return false, nil
	}
	sig := responseSig0(r)

	first := u.keysVia(ctx, u.fetch)
	var failure error
	switch first.verdict {
	case receiverKeyUntrusted:
		if first.settled {
			lgDns.Debug("acting on the UPDATE Receiver's answer unauthenticated: its key is not trusted",
				"receiver", receiver, "signed", sig != nil, "reason", first.reason)
			return false, nil
		}
		failure = errors.New(first.reason)
	case receiverKeyTrusted:
		if failure = verifyReceiverResponse(sig, first.keys, receiver, query, wire); failure == nil {
			lgDns.Debug("the UPDATE Receiver's answer is authenticated", "receiver", receiver, "keyid", sig.KeyTag)
			return true, nil
		}
	default:
		failure = errors.New(first.reason)
	}

	// §"Mutual Authentication": a child whose check against the trusted key
	// fails fetches and validates the KEY RRset at the target again, and
	// checks the signature against the result, before it disregards the
	// answer. A lookup that settled nothing gets the same second look.
	fresh := u.keysVia(ctx, u.refetch)
	switch fresh.verdict {
	case receiverKeyTrusted:
		err := verifyReceiverResponse(sig, fresh.keys, receiver, query, wire)
		if err == nil {
			lgDns.Info("the UPDATE Receiver's answer is authenticated by its KEY as fetched again",
				"receiver", receiver, "keyid", sig.KeyTag)
			return true, nil
		}
		failure = err
	case receiverKeyUntrusted:
		// A lookup that settled nothing leaves the answer disregarded. A
		// trusted key is not given up on a lookup that is not DNSSEC-secure
		// either: that is what an attack on the lookup looks like. Only a
		// DNSSEC-secure answer that the receiver publishes no KEY ends the
		// trust.
		if fresh.settled && (first.verdict != receiverKeyTrusted || fresh.denied) {
			lgDns.Warn("the fresh lookup settles that the UPDATE Receiver has no key the child trusts; acting on its answer unauthenticated",
				"receiver", receiver, "reason", fresh.reason, "earlier", failure)
			return false, nil
		}
		failure = fmt.Errorf("%v; fetched again: %s", failure, fresh.reason)
	default:
		failure = fmt.Errorf("%v; fetched again: %s", failure, fresh.reason)
	}
	return false, fmt.Errorf("%w: %v", errResponseDisregarded, failure)
}

// responseSig0 returns the SIG(0) on r: the last RR of the additional
// section (RFC 2931 §3.1), which is where VerifyResponse looks for it too.
func responseSig0(r *dns.Msg) *dns.SIG {
	if r == nil || len(r.Extra) == 0 {
		return nil
	}
	sig, ok := r.Extra[len(r.Extra)-1].(*dns.SIG)
	if !ok || sig.TypeCovered != 0 {
		return nil
	}
	return sig
}

// matchingReceiverKey picks the KEY in keys that sig was made with: the
// receiver's name, the same key tag, the same algorithm.
func matchingReceiverKey(keys []*dns.KEY, receiver string, sig *dns.SIG) *dns.KEY {
	for _, key := range keys {
		if key == nil || !core.EqualNames(key.Hdr.Name, receiver) {
			continue
		}
		if key.KeyTag() != sig.KeyTag || key.Algorithm != sig.Algorithm {
			continue
		}
		return key
	}
	return nil
}

// verifyReceiverResponse checks that wire, an answer to the UPDATE query, is
// signed by one of keys under the receiver's name, over the query and the
// answer (RFC 2931 §3.1, (*SIG).VerifyResponse).
func verifyReceiverResponse(sig *dns.SIG, keys []*dns.KEY, receiver string, query, wire []byte) error {
	if sig == nil {
		return errors.New("the answer is not SIG(0)-signed")
	}
	if !core.EqualNames(sig.SignerName, receiver) {
		return fmt.Errorf("the answer is signed by %s, not by the UPDATE Receiver %s", sig.SignerName, receiver)
	}
	key := matchingReceiverKey(keys, receiver, sig)
	if key == nil {
		return fmt.Errorf("the answer is signed by keyid %d, which is not a trusted key of %s", sig.KeyTag, receiver)
	}
	if len(query) == 0 {
		return errors.New("the UPDATE as sent is not known, so the signature cannot be checked")
	}
	if err := sig.VerifyResponse(key, wire, query); err != nil {
		if errors.Is(err, dns.ErrTime) {
			return fmt.Errorf("the SIG(0) by keyid %d is outside its validity window (inception %s, expiration %s; clock skew?)",
				sig.KeyTag, dns.TimeToString(sig.Inception), dns.TimeToString(sig.Expiration))
		}
		return fmt.Errorf("the SIG(0) by keyid %d does not verify over this UPDATE and its answer: %v", sig.KeyTag, err)
	}
	return nil
}

// exchangeRawCancellable is exchangeCancellable (childsync_utils.go) for a
// caller that must know the bytes on the wire both ways: query is sent as it
// is, and the answer comes back with the bytes it arrived as. A response
// SIG(0) is verified over exactly those (RFC 2931 §3.1); a re-pack of a
// parsed message is only usually identical, and "usually" is not a property
// to hang authentication on. id is query's message ID.
func exchangeRawCancellable(ctx context.Context, client *dns.Client, query []byte, id uint16, dst string) (*dns.Msg, []byte, error) {
	conn, err := client.DialContext(ctx, dst)
	if err != nil {
		return nil, nil, err
	}
	defer conn.Close()

	finished := make(chan struct{})
	defer close(finished)
	go func() {
		select {
		case <-ctx.Done():
			conn.Close()
		case <-finished:
		}
	}()

	timeout := client.Timeout
	if timeout <= 0 {
		timeout = updateResponseTimeout
	}
	deadline := time.Now().Add(timeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	if err := conn.SetDeadline(deadline); err != nil {
		return nil, nil, err
	}

	if _, err := conn.Write(query); err != nil {
		return nil, nil, err
	}
	_, isPacket := conn.Conn.(net.PacketConn)
	for {
		wire, err := conn.ReadMsgHeader(nil)
		if err != nil {
			return nil, nil, err
		}
		r := new(dns.Msg)
		if err := r.Unpack(wire); err != nil {
			return nil, nil, err
		}
		if r.Id != id {
			if isPacket {
				continue // a late answer to an earlier query
			}
			return nil, nil, dns.ErrId
		}
		return r, wire, nil
	}
}

// disregardedSummary is the reason an answer from dst was disregarded, for
// the per-target status.
func disregardedSummary(err error) string {
	return strings.TrimPrefix(err.Error(), errResponseDisregarded.Error()+": ")
}
