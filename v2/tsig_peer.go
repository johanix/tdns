/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package tdns

import (
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"net/netip"
	"time"

	edns0 "github.com/johanix/tdns/v2/edns0"
	"github.com/miekg/dns"
)

// tsigFudge is the TSIG time-window slack, in seconds (RFC 8945 default 300).
const tsigFudge = 300

// tsigKeyProvider adapts the live TsigKeyStore to the dns.TsigProvider interface,
// so signing and verifying always consult the current keystore (including keys
// upserted by the dynamic-zone API) rather than a static snapshot. It mirrors the
// vendored library's built-in HMAC provider, parameterised by the secret looked
// up via the TSIG RR's key name; matching the library byte-for-byte is what makes
// it interoperate with BIND/NSD peers.
type tsigKeyProvider struct{ store *TsigKeyStore }

func (p tsigKeyProvider) hmac(t *dns.TSIG) (hash.Hash, error) {
	d, ok := p.store.Get(t.Hdr.Name) // Get canonicalises the wire name
	if !ok {
		return nil, dns.ErrSecret
	}
	// Bind the algorithm to the configured key (RFC 8945 keys are algorithm-bound):
	// an inbound TSIG must use the algorithm the key was provisioned with, else a
	// hmac-sha256 key would also accept a hmac-sha1 MAC whenever the secret matches.
	if dns.CanonicalName(t.Algorithm) != dns.CanonicalName(d.Algorithm) {
		return nil, dns.ErrKeyAlg
	}
	rawsecret, err := base64.StdEncoding.DecodeString(d.Secret)
	if err != nil {
		return nil, err
	}
	switch dns.CanonicalName(d.Algorithm) {
	case dns.HmacSHA1:
		return hmac.New(sha1.New, rawsecret), nil
	case dns.HmacSHA224:
		return hmac.New(sha256.New224, rawsecret), nil
	case dns.HmacSHA256:
		return hmac.New(sha256.New, rawsecret), nil
	case dns.HmacSHA384:
		return hmac.New(sha512.New384, rawsecret), nil
	case dns.HmacSHA512:
		return hmac.New(sha512.New, rawsecret), nil
	default:
		return nil, dns.ErrKeyAlg
	}
}

func (p tsigKeyProvider) Generate(msg []byte, t *dns.TSIG) ([]byte, error) {
	h, err := p.hmac(t)
	if err != nil {
		return nil, err
	}
	h.Write(msg)
	return h.Sum(nil), nil
}

func (p tsigKeyProvider) Verify(msg []byte, t *dns.TSIG) error {
	b, err := p.Generate(msg, t)
	if err != nil {
		return err
	}
	mac, err := hex.DecodeString(t.MAC)
	if err != nil {
		return err
	}
	if !hmac.Equal(b, mac) {
		return dns.ErrSig
	}
	return nil
}

// tsigProvider returns a dns.TsigProvider backed by this server's TSIG key store.
// Set it on dns.Client / dns.Transfer (outbound) and dns.Server (inbound verify).
func (conf *Config) tsigProvider() dns.TsigProvider {
	return tsigKeyProvider{conf.Internal.TsigKeyStore}
}

// tsigSignResponseWriter wraps a dns.ResponseWriter so a response to a
// TSIG-signed request is itself TSIG-signed with the same key (RFC 8945 §5.1).
// miekg never adds a response TSIG on its own: the server's TsigProvider only
// computes the MAC for a response that already carries a TSIG RR. This writer
// adds that RR (SetTsig) just before WriteMsg, so the underlying miekg writer
// then MACs it, prefixing the request MAC (§5.4.1).
//
// Only responses to a request whose TSIG *verified* (TsigStatus() == nil) are
// signed. A request with a bad or unknown key is left unsigned here; returning
// a proper error TSIG (BADKEY/BADSIG) is a separate, deferred concern.
type tsigSignResponseWriter struct {
	dns.ResponseWriter
	reqTsig *dns.TSIG
}

// Unwrap exposes the wrapped writer so connectionState (downstream_auth.go)
// can reach the TLS ConnectionState through the wrapper chain.
func (w *tsigSignResponseWriter) Unwrap() dns.ResponseWriter { return w.ResponseWriter }

func (w *tsigSignResponseWriter) WriteMsg(m *dns.Msg) error {
	if w.reqTsig != nil && w.ResponseWriter.TsigStatus() == nil && m.IsTsig() == nil {
		m.SetTsig(w.reqTsig.Hdr.Name, w.reqTsig.Algorithm, tsigFudge, time.Now().Unix())
	}
	return w.ResponseWriter.WriteMsg(m)
}

// TsigSigningHandler wraps next so that a TSIG-signed request is handled per
// RFC 8945: if its TSIG failed verification the request is rejected with a
// NOTAUTH error TSIG (see writeTsigErrorResponse) and next is NOT called; if it
// verified, next's response is TSIG-signed (see tsigSignResponseWriter).
//
// Install it ONLY on transports whose dns.Server has a TsigProvider set (Do53
// and DoT): the underlying writer must be able to verify inbound and MAC the
// reply. DoH/DoQ (buffer-backed writers with no TSIG machinery) must get the
// UNWRAPPED handler, or they would emit/expect TSIGs the writer can't process.
func TsigSigningHandler(next func(dns.ResponseWriter, *dns.Msg)) func(dns.ResponseWriter, *dns.Msg) {
	return func(w dns.ResponseWriter, r *dns.Msg) {
		if rt := r.IsTsig(); rt != nil {
			// The request's TSIG failed verification: reject with NOTAUTH + an
			// error TSIG + EDE, and do NOT answer. An UNSIGNED request that an
			// ACL requires a key for is a different case, handled downstream as
			// REFUSED (ACL denial), not here.
			if terr := w.TsigStatus(); terr != nil {
				writeTsigErrorResponse(w, r, rt, terr)
				return
			}
			w = &tsigSignResponseWriter{ResponseWriter: w, reqTsig: rt}
		}
		next(w, r)
	}
}

// tsigErrorCode maps a TSIG verification failure (from w.TsigStatus(), set by the
// keystore provider or miekg's time-window check) to the RFC 8945 TSIG error
// code carried in the response TSIG's Error field, plus a short human reason.
func tsigErrorCode(err error) (uint16, string) {
	switch err {
	case dns.ErrSig:
		return dns.RcodeBadSig, "BADSIG (bad signature/MAC)"
	case dns.ErrSecret:
		return dns.RcodeBadKey, "BADKEY (unknown key)"
	case dns.ErrKeyAlg:
		return dns.RcodeBadKey, "BADKEY (algorithm mismatch)"
	case dns.ErrTime:
		return dns.RcodeBadTime, "BADTIME (time outside fudge window)"
	default:
		return dns.RcodeBadSig, fmt.Sprintf("TSIG verification failed (%v)", err)
	}
}

// writeTsigErrorResponse answers a request whose TSIG failed verification with a
// NOTAUTH message carrying (1) an error TSIG RR — same key name + algorithm, the
// mapped BADKEY/BADSIG/BADTIME error code — and (2) an EDE giving a
// human-readable reason. The query itself is NOT answered.
//
// RFC 8945 §5.3.2 splits the error TSIGs in two:
//
//   - BADKEY and BADSIG relate to the key or the MAC, so the server cannot (or
//     must not) sign with it: the error TSIG has an EMPTY MAC. The message is
//     packed and written raw (w.Write) so the server's WriteMsg does not try to
//     sign it.
//
//   - BADTIME means the MAC verified and only the time was outside the fudge
//     window (miekg checks the MAC first, as §5.2 requires, and reports ErrTime
//     only after it). That response MUST be signed with the request's key
//     (§5.2.3), with the request MAC in the digest. Time Signed and Fudge are
//     the CLIENT's, echoed from the request, so that a client with a skewed
//     clock can still verify the response; the server's own time goes in Other
//     Data. It is written through w.WriteMsg: the server's writer holds the
//     request MAC and the provider, and its TsigGenerateWithProvider signs any
//     error TSIG other than BADKEY and BADSIG.
func writeTsigErrorResponse(w dns.ResponseWriter, r *dns.Msg, reqTsig *dns.TSIG, tsigErr error) {
	code, reason := tsigErrorCode(tsigErr)

	resp := new(dns.Msg)
	resp.SetRcode(r, dns.RcodeNotAuth)
	resp.Authoritative = true
	// RFC 6891 section 7: an OPT, and so the EDE, only if the request had
	// one. The DO bit is the request's.
	edns0.EnsureResponseOPT(resp, r, dns.DefaultMsgSize)
	edns0.AttachEDEWithExtraText(resp, dns.ExtendedErrorCodeOther,
		fmt.Sprintf("TSIG %s for key %q", reason, reqTsig.Hdr.Name))
	et := &dns.TSIG{
		Hdr:        dns.RR_Header{Name: reqTsig.Hdr.Name, Rrtype: dns.TypeTSIG, Class: dns.ClassANY},
		Algorithm:  reqTsig.Algorithm,
		TimeSigned: uint64(time.Now().Unix()),
		Fudge:      tsigFudge,
		OrigId:     r.Id,
		Error:      code,
	}
	if code == dns.RcodeBadTime {
		// RFC 8945 §5.2.3 and §5.3.2: the client's Time Signed and Fudge, and the
		// server's current time (48-bit, 6 bytes) in Other Data, so the client
		// can measure its offset. OtherData is a hex string of OtherLen bytes.
		now := uint64(time.Now().Unix())
		et.TimeSigned = reqTsig.TimeSigned
		et.Fudge = reqTsig.Fudge
		et.OtherLen = 6
		et.OtherData = hex.EncodeToString([]byte{
			byte(now >> 40), byte(now >> 32), byte(now >> 24),
			byte(now >> 16), byte(now >> 8), byte(now),
		})
		resp.Extra = append(resp.Extra, et)
		if err := w.WriteMsg(resp); err != nil {
			lgDns.Warn("TSIG error response: write failed", "keyname", reqTsig.Hdr.Name, "err", err)
		}
		lgDns.Info("rejected TSIG-signed request that failed verification",
			"keyname", reqTsig.Hdr.Name, "reason", reason, "remote", w.RemoteAddr())
		return
	}
	resp.Extra = append(resp.Extra, et)

	packed, err := resp.Pack()
	if err != nil {
		lgDns.Error("TSIG error response: pack failed", "keyname", reqTsig.Hdr.Name, "err", err)
		return
	}
	if _, err := w.Write(packed); err != nil {
		lgDns.Warn("TSIG error response: write failed", "keyname", reqTsig.Hdr.Name, "err", err)
	}
	lgDns.Info("rejected TSIG-signed request that failed verification",
		"keyname", reqTsig.Hdr.Name, "reason", reason, "remote", w.RemoteAddr())
}

// SignForPeer prepares msg for TSIG signing under keyName and returns the
// provider to set on the dns.Client / dns.Transfer. keyName == NOKEY (or the
// empty string) is a no-op: it returns (nil, nil) and the caller signs nothing.
// An unknown key name is an error (it should have been caught at config
// validation). The key's algorithm comes from the keystore; the wire name and
// algorithm are canonicalised (lowercase FQDN) per RFC 8945.
func SignForPeer(msg *dns.Msg, keyName string, conf *Config) (dns.TsigProvider, error) {
	provider, algorithm, err := TsigMaterialForPeer(keyName, conf)
	if err != nil || provider == nil {
		return nil, err
	}
	StampTsigForPeer(msg, keyName, algorithm)
	return provider, nil
}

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

// StampTsigForPeer sets the TSIG RR on msg with a current timestamp. Call it
// immediately before the exchange; see TsigMaterialForPeer.
func StampTsigForPeer(msg *dns.Msg, keyName, algorithm string) {
	msg.SetTsig(dns.CanonicalName(keyName), dns.CanonicalName(algorithm), tsigFudge, time.Now().Unix())
}

// notifyKeyFor returns the TSIG key name to sign an outbound NOTIFY to target,
// found by matching target's IP against the zone's notify peers (IP-only — the
// configured and actual ports may differ). NOKEY when no peer matches (e.g. a
// parent NOTIFY for CSYNC/CDS, which has no notify: entry).
func (zd *ZoneData) notifyKeyFor(target string) string {
	tip, ok := peerIP(target)
	if !ok {
		return NOKEY
	}
	for _, p := range zd.Notify {
		if pip, ok := peerIP(p.Addr); ok && pip == tip {
			return p.Key
		}
	}
	return NOKEY
}

// errTsigUnverified is the TsigStatus of a signed request that arrived over a
// transport whose writer cannot verify TSIG (DoH, DoQ). It is an error, not nil:
// nil means "the MAC verified", and checkInboundTSIG and the transfer ACL trust
// exactly that.
var errTsigUnverified = errors.New("TSIG is not verified on this transport")

// checkInboundTSIG verifies that an inbound request — already ACL-allowed — is
// authenticated by ONE OF the keys approved for its source. approvedKeys is the set
// returned by the ACL match: a NOKEY (or "") member means "unsigned accepted"; a
// named member means "a TSIG under that key is accepted". The request passes iff:
//   - it is unsigned AND NOKEY is in the approved set, or
//   - it is signed, its MAC verified (w.TsigStatus()==nil, set by the server's
//     TsigProvider), AND its key name matches one of the approved NAMED keys.
//
// Accepting ANY approved key (not just one) is what makes the dual-key rotation
// overlap work. Returns nil on success, else a reason error for the caller to log.
// The provider must be set on the dns.Server or w.TsigStatus() is meaningless.
func checkInboundTSIG(w dns.ResponseWriter, r *dns.Msg, approvedKeys []string) error {
	// NOKEY (or "") in the approved set => the source is trusted by address; TSIG is
	// not required and a present one is not enforced. Accept — preserving the
	// empty-allow-notify "accept from primaries" behaviour (a primary that happens to
	// sign its NOTIFY is still accepted). Checked first, so a NOKEY entry alongside
	// named keys still means "unsigned is OK too".
	for _, k := range approvedKeys {
		if k == "" || k == NOKEY {
			return nil
		}
	}
	// Named key(s) required: the request must be signed, its MAC must have verified
	// (w.TsigStatus()==nil, set by the server's TsigProvider), and the key must be
	// one of the approved names — ANY of them, which is the dual-key overlap.
	ts := r.IsTsig()
	if ts == nil {
		return fmt.Errorf("TSIG required but request is unsigned (approved keys: %v)", approvedKeys)
	}
	if status := w.TsigStatus(); status != nil {
		return fmt.Errorf("TSIG verification failed: %w", status)
	}
	wire := dns.CanonicalName(ts.Hdr.Name)
	for _, k := range approvedKeys {
		if dns.CanonicalName(k) == wire {
			return nil
		}
	}
	return fmt.Errorf("TSIG signed with key %q, not approved for this source (approved keys: %v)", ts.Hdr.Name, approvedKeys)
}

// signResponseLikeRequest mirrors a verified request's TSIG onto a single-message
// response so the server's WriteMsg fills in the response MAC (RFC 8945: a signed
// request gets a signed response). It is a no-op when the request was unsigned or
// its TSIG failed verification (w.TsigStatus() != nil) — matching the library's own
// Transfer.Out gate. Multi-message AXFR responses are handled by Transfer.Out
// directly and must NOT call this. The server must have a TsigProvider set for the
// MAC to actually be written.
func signResponseLikeRequest(w dns.ResponseWriter, req, resp *dns.Msg) {
	if w == nil || req == nil || resp == nil {
		return
	}
	if ts := req.IsTsig(); ts != nil && w.TsigStatus() == nil {
		resp.SetTsig(ts.Hdr.Name, ts.Algorithm, ts.Fudge, time.Now().Unix())
	}
}

// allowNotifyDecision resolves the allow-notify ACL for an inbound NOTIFY's source
// IP. An empty ACL accepts (unsigned) from any configured primary's IP — so
// operators needn't restate the primary list — and ignores everything else. A
// non-empty ACL is matched verbatim (matchACL: BLOCKED/no-match => deny).
func (zd *ZoneData) allowNotifyDecision(src netip.Addr) (allowed bool, approvedKeys []string) {
	zd.mu.Lock()
	acl := zd.allowNotifyACLLocked()
	upstreams := zd.Upstreams
	zd.mu.Unlock()
	if len(acl) == 0 {
		for _, p := range upstreams { // resolved primaries
			if pip, ok := peerIP(p.Addr); ok && pip == src {
				return true, []string{NOKEY}
			}
		}
		return false, nil
	}
	return matchACL(acl, src)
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

// peerIP reduces a "host:port" (or bare "host") address to its IP for ACL
// matching. The inbound RemoteAddr()'s ephemeral source port is irrelevant, so it
// is dropped. Returns (zero, false) if no valid IP can be parsed.
func peerIP(addr string) (netip.Addr, bool) {
	if ap, err := netip.ParseAddrPort(addr); err == nil {
		return ap.Addr().Unmap(), true
	}
	if a, err := netip.ParseAddr(addr); err == nil {
		return a.Unmap(), true
	}
	return netip.Addr{}, false
}
