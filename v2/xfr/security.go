package xfr

import (
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"net/netip"
	"sync"
	"time"

	core "github.com/johanix/tdns/v2/core"
	edns0 "github.com/johanix/tdns/v2/edns0"
	"github.com/miekg/dns"
)

// Security supplies what a connection to a peer needs: TLS settings and TSIG.
// tdns.Config implements it from the server's configuration; *Keys is the plain
// implementation for a program that holds its own secrets.
type Security interface {
	// ClientTLSConfigForPeer returns the TLS settings for a connection to
	// peer. nil means plain TCP or UDP, and is an error for a DoT peer.
	ClientTLSConfigForPeer(peer PeerConf) (*tls.Config, error)
	// TsigForPeer returns what signs a message under keyName and the key's
	// algorithm. A nil provider with no error means: send unsigned (NOKEY or
	// ""). A name it has no key for is an error.
	TsigForPeer(keyName string) (dns.TsigProvider, string, error)
}

// clientTLS is sec's TLS settings for a connection to peer, nil for plain DNS.
// A DoT peer without any is an error, never a reason to use plaintext.
func clientTLS(sec Security, peer PeerConf) (*tls.Config, error) {
	cfg, err := sec.ClientTLSConfigForPeer(peer)
	if err == nil && cfg == nil && PeerUsesDoT(peer) {
		err = fmt.Errorf("peer %s: transport dot, and no TLS settings for it", peer.Addr)
	}
	return cfg, err
}

// signedWith reports whether r carries a TSIG under the key and algorithm
// named. The exchange has verified whatever TSIG a reply does carry, and accepts
// one that carries none.
func signedWith(r *dns.Msg, keyName, algorithm string) bool {
	t := r.IsTsig()
	return t != nil && core.EqualNames(t.Hdr.Name, dns.Fqdn(keyName)) && core.EqualNames(t.Algorithm, dns.Fqdn(algorithm))
}

// SignForPeer stamps msg with keyName's TSIG and returns the provider the
// exchange must use. NOKEY or "" leaves msg unsigned and returns nil.
func SignForPeer(msg *dns.Msg, keyName string, sec Security) (dns.TsigProvider, error) {
	if sec == nil {
		sec = &Keys{} // no keys: only an unsigned message goes through
	}
	provider, algorithm, err := sec.TsigForPeer(keyName)
	if err != nil || provider == nil {
		return nil, err
	}
	StampTsigForPeer(msg, keyName, algorithm)
	return provider, nil
}

// Key is one TSIG secret.
type Key struct {
	Algorithm string // e.g. dns.HmacSHA256
	Secret    string // base64
}

// Keys is a Security over TSIG secrets held in memory, by key name. The zero
// value holds none and is ready to use, and keys may be set and deleted while a
// Server uses them. It does XoT when XoT is set: without it a peer configured
// for DoT is an error.
type Keys struct {
	// XoT, when set, is what Keys brings to a connection over TLS. Set it
	// before the first connection.
	XoT *XoTSettings

	mu     sync.RWMutex
	byName map[string]Key // by keyID
}

// keyID is the form a key name is stored under: fully qualified, case folded.
func keyID(name string) string { return core.CanonicalizeName(dns.Fqdn(name)) }

// Set adds a key, or replaces the one of that name. A key that cannot sign (no
// secret, not base64, an algorithm not supported) is an error, and changes
// nothing.
func (k *Keys) Set(name string, key Key) error {
	it := HmacProvider{Lookup: func(string) (string, string, bool) { return key.Algorithm, key.Secret, true }}
	if _, err := it.hmac(&dns.TSIG{Algorithm: key.Algorithm}); err != nil {
		return fmt.Errorf("xfr: TSIG key %q: %w", name, err)
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.byName == nil {
		k.byName = map[string]Key{}
	}
	k.byName[keyID(name)] = key
	return nil
}

// Delete removes a key. Zones that name it still do: nothing more is signed with
// it, and what a peer signs with it is rejected.
func (k *Keys) Delete(name string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	delete(k.byName, keyID(name))
}

func (k *Keys) lookup(name string) (string, string, bool) {
	k.mu.RLock()
	defer k.mu.RUnlock()
	key, ok := k.byName[keyID(name)]
	return key.Algorithm, key.Secret, ok
}

// Provider verifies and signs with the keys k holds at the time.
func (k *Keys) Provider() dns.TsigProvider { return HmacProvider{Lookup: k.lookup} }

func (k *Keys) ClientTLSConfigForPeer(peer PeerConf) (*tls.Config, error) {
	if !PeerUsesDoT(peer) {
		return nil, nil
	}
	if k.XoT == nil {
		return nil, fmt.Errorf("xfr: peer %s: transport dot needs a Security that provides TLS settings", peer.Addr)
	}
	return ClientTLSConfig(peer, k.XoT.Certificate, validatedOnly(k.XoT.LookupTLSA), nil)
}

func (k *Keys) TsigForPeer(keyName string) (dns.TsigProvider, string, error) {
	if keyName == "" || keyName == NOKEY {
		return nil, "", nil
	}
	algorithm, _, ok := k.lookup(keyName)
	if !ok {
		return nil, "", fmt.Errorf("TSIG key %q not found", keyName)
	}
	return k.Provider(), algorithm, nil
}

// HmacProvider signs and verifies TSIG with the secrets Lookup returns.
type HmacProvider struct {
	Lookup func(name string) (algorithm, secret string, ok bool)
}

// TsigFudge is the TSIG time-window slack, in seconds (RFC 8945 default 300).
const TsigFudge = 300

func (p HmacProvider) hmac(t *dns.TSIG) (hash.Hash, error) {
	algorithm, secret, ok := p.Lookup(t.Hdr.Name)
	if !ok {
		return nil, dns.ErrSecret
	}
	// Bind the algorithm to the configured key (RFC 8945 keys are algorithm-bound):
	// an inbound TSIG must use the algorithm the key was provisioned with, else a
	// hmac-sha256 key would also accept a hmac-sha1 MAC whenever the secret matches.
	if dns.CanonicalName(t.Algorithm) != dns.CanonicalName(algorithm) {
		return nil, dns.ErrKeyAlg
	}
	rawsecret, err := base64.StdEncoding.DecodeString(secret)
	if err != nil {
		return nil, err
	}
	// An HMAC over an empty key proves nothing about who made it.
	if len(rawsecret) == 0 {
		return nil, dns.ErrSecret
	}
	switch dns.CanonicalName(algorithm) {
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

func (p HmacProvider) Generate(msg []byte, t *dns.TSIG) ([]byte, error) {
	h, err := p.hmac(t)
	if err != nil {
		return nil, err
	}
	h.Write(msg)
	return h.Sum(nil), nil
}

func (p HmacProvider) Verify(msg []byte, t *dns.TSIG) error {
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

// TsigSignResponseWriter wraps a dns.ResponseWriter so a response to a
// TSIG-signed request is itself TSIG-signed with the same key (RFC 8945 §5.1).
// miekg never adds a response TSIG on its own: the server's TsigProvider only
// computes the MAC for a response that already carries a TSIG RR. This writer
// adds that RR (SetTsig) just before WriteMsg, so the underlying miekg writer
// then MACs it, prefixing the request MAC (§5.4.1).
//
// Only responses to a request whose TSIG *verified* (TsigStatus() == nil) are
// signed. A request with a bad or unknown key is left unsigned here; returning
// a proper error TSIG (BADKEY/BADSIG) is a separate, deferred concern.
type TsigSignResponseWriter struct {
	dns.ResponseWriter
	ReqTsig *dns.TSIG
}

// Unwrap exposes the wrapped writer so connectionState (downstream_auth.go)
// can reach the TLS ConnectionState through the wrapper chain.
func (w *TsigSignResponseWriter) Unwrap() dns.ResponseWriter { return w.ResponseWriter }

func (w *TsigSignResponseWriter) WriteMsg(m *dns.Msg) error {
	if w.ReqTsig != nil && w.ResponseWriter.TsigStatus() == nil && m.IsTsig() == nil {
		m.SetTsig(w.ReqTsig.Hdr.Name, w.ReqTsig.Algorithm, TsigFudge, time.Now().Unix())
	}
	return w.ResponseWriter.WriteMsg(m)
}

// TsigSigningHandler wraps next so that a TSIG-signed request is handled per
// RFC 8945: if its TSIG failed verification the request is rejected with a
// NOTAUTH error TSIG (see WriteTsigErrorResponse) and next is NOT called; if it
// verified, next's response is TSIG-signed (see TsigSignResponseWriter).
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
				WriteTsigErrorResponse(w, r, rt, terr)
				return
			}
			w = &TsigSignResponseWriter{ResponseWriter: w, ReqTsig: rt}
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

// WriteTsigErrorResponse answers a request whose TSIG failed verification with a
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
func WriteTsigErrorResponse(w dns.ResponseWriter, r *dns.Msg, reqTsig *dns.TSIG, tsigErr error) {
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
		Fudge:      TsigFudge,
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

// StampTsigForPeer sets the TSIG RR on msg with a current timestamp. Call it
// immediately before the exchange; see TsigMaterialForPeer.
func StampTsigForPeer(msg *dns.Msg, keyName, algorithm string) {
	msg.SetTsig(dns.CanonicalName(keyName), dns.CanonicalName(algorithm), TsigFudge, time.Now().Unix())
}

// ErrTSIGUnverified is the TsigStatus of a signed request that arrived over a
// transport whose writer cannot verify TSIG (DoH, DoQ). It is an error, not nil:
// nil means "the MAC verified", and checkInboundTSIG and the transfer ACL trust
// exactly that.
var ErrTSIGUnverified = errors.New("TSIG is not verified on this transport")

// CheckInboundTSIG verifies that an inbound request — already ACL-allowed — is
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
func CheckInboundTSIG(w dns.ResponseWriter, r *dns.Msg, approvedKeys []string) error {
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

// SignResponseLikeRequest mirrors a verified request's TSIG onto a single-message
// response so the server's WriteMsg fills in the response MAC (RFC 8945: a signed
// request gets a signed response). It is a no-op when the request was unsigned or
// its TSIG failed verification (w.TsigStatus() != nil) — matching the library's own
// Transfer.Out gate. Multi-message AXFR responses are handled by Transfer.Out
// directly and must NOT call this. The server must have a TsigProvider set for the
// MAC to actually be written.
func SignResponseLikeRequest(w dns.ResponseWriter, req, resp *dns.Msg) {
	if w == nil || req == nil || resp == nil {
		return
	}
	if ts := req.IsTsig(); ts != nil && w.TsigStatus() == nil {
		resp.SetTsig(ts.Hdr.Name, ts.Algorithm, ts.Fudge, time.Now().Unix())
	}
}

// PeerIP reduces a "host:port" (or bare "host") address to its IP for ACL
// matching. The inbound RemoteAddr()'s ephemeral source port is irrelevant, so it
// is dropped. Returns (zero, false) if no valid IP can be parsed.
func PeerIP(addr string) (netip.Addr, bool) {
	if ap, err := netip.ParseAddrPort(addr); err == nil {
		return ap.Addr().Unmap(), true
	}
	if a, err := netip.ParseAddr(addr); err == nil {
		return a.Unmap(), true
	}
	return netip.Addr{}, false
}
