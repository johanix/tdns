/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package imr

import (
	"context"
	"net"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/johanix/tdns/v2/cache"
	"github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
)

// rootDoubleImr: a resolver with no anchor yet whose root is a double on
// 127.0.0.1 serving what serve holds at the time of each question.
func rootDoubleImr(t *testing.T, serve *atomic.Pointer[taRoot]) *Imr {
	t.Helper()
	soa := mustRR(t, ". 300 IN SOA "+taRootNS+" hostmaster.root-ta.test. 1 7200 1800 604800 300")
	port := startRefDouble(t, net.IPv4(127, 0, 0, 1), 0, func(w dns.ResponseWriter, r *dns.Msg) {
		s := serve.Load()
		m := new(dns.Msg)
		m.SetReply(r)
		m.Authoritative = true
		switch q := r.Question[0]; {
		case q.Name == "." && q.Qtype == dns.TypeDNSKEY:
			m.Answer = append(m.Answer, s.dnskey...)
		case q.Name == "." && q.Qtype == dns.TypeNS:
			m.Answer = append(m.Answer, s.ns...)
		default:
			m.Ns = append(m.Ns, soa)
		}
		_ = w.WriteMsg(m)
	})
	imr := verdictImr(t, false)
	p := strconv.Itoa(port)
	imr.Cache.DNSClient[core.TransportDo53] = core.NewDNSClient(core.TransportDo53, p, nil)
	imr.Cache.DNSClient[core.TransportDo53TCP] = core.NewDNSClient(core.TransportDo53TCP, p, nil)
	resetRootServers(imr)
	return imr
}

// resetRootServers points the root's server map at the double, as priming
// (RefreshRoot) does.
func resetRootServers(imr *Imr) {
	srv := imr.Cache.GetOrCreateAuthServer(taRootNS)
	srv.SetAddrs([]string{"127.0.0.1"})
	imr.Cache.ServerMap.Set(".", map[string]*cache.AuthServer{cache.ServerKey(taRootNS): srv})
}

// A DS trust anchor for the root names the old and the new KSK, and at
// start-up only the old key is in the root's DNSKEY RRset. Activation
// (processTrustAnchorZone) makes the old key a DNSKEY trust anchor. Then the
// root rolls to the new key alone. The DNSKEY RRset the old key no longer
// signs is still the root's: the DS anchor names the key that does. The root
// validates Secure as it did before the roll, with or without activation.
//
// ValidateDNSKEYs used to answer Bogus (EDE 9) as soon as the DNSKEY anchor
// keys validated nothing, without trying the root's DS anchor, while every
// zone below the root had its DS tried first.
func TestTheRootStaysSecureAcrossAKSKRollItsDSAnchorNames(t *testing.T) {
	for _, startup := range []bool{true, false} {
		t.Run("startup="+strconv.FormatBool(startup), func(t *testing.T) {
			oldK, newK := newRefKey(t, "."), newRefKey(t, ".")
			var serve atomic.Pointer[taRoot]
			before := rootServing(t, oldK, true, true)
			serve.Store(&before)
			imr := rootDoubleImr(t, &serve)

			dsOld := oldK.key.ToDS(dns.SHA256)
			dsNew := newK.key.ToDS(dns.SHA256)
			dsOld.Hdr.Ttl, dsNew.Hdr.Ttl = 3600, 3600
			dsByName := map[string][]*dns.DS{".": {dsOld, dsNew}}
			imr.seedDSRRsetFromTrustAnchors(".", dsByName["."])
			if startup {
				if err := imr.processTrustAnchorZone(t.Context(), ".", dsByName); err != nil {
					t.Fatalf("processTrustAnchorZone: %v", err)
				}
				if k := imr.Cache.DnskeyCache.Get(".", oldK.key.KeyTag()); k == nil || !k.TrustAnchor {
					t.Fatalf("activation did not make the old KSK a trust anchor: %+v", k)
				}
			}
			wantSecure(t, askType(t, imr, ".", dns.TypeNS))

			// The roll: only the new key, signing both RRsets, and the old
			// RRsets expire from the cache.
			after := rootServing(t, newK, true, true)
			serve.Store(&after)
			expireCached(t, imr, ".", dns.TypeNS)
			expireCached(t, imr, ".", dns.TypeDNSKEY)
			// The root's servers went with its NS RRset; a resolver re-primes
			// them (RefreshRoot).
			resetRootServers(imr)
			wantSecure(t, askType(t, imr, ".", dns.TypeNS))
			if c := imr.Cache.Get(".", dns.TypeDNSKEY); c == nil || c.State != cache.ValidationStateSecure {
				t.Errorf("the root's DNSKEY RRset after the roll is not cached Secure: %+v", c)
			}
		})
	}
}

// A root with both a DNSKEY anchor and a DS anchor, where only the DS
// anchor's key signs the root's DNSKEY RRset: the DNSKEY anchor is a standby
// KSK, published but not signing yet, or a retired KSK no longer published.
// Activation succeeds, and the root validates through the DS anchor.
func TestRootWithADNSKEYAnchorThatDoesNotSignValidatesThroughItsDSAnchor(t *testing.T) {
	for name, published := range map[string]bool{"standby key anchored": true, "retired key anchored": false} {
		t.Run(name, func(t *testing.T) {
			ksk, other := newRefKey(t, "."), newRefKey(t, ".")
			keys := []dns.RR{ksk.key}
			if published {
				keys = append(keys, other.key)
			}
			now := time.Now()
			serve := rootServing(t, ksk, true, true)
			serve.dnskey = ksk.signWithin(t, now.Add(-time.Hour), now.Add(time.Hour), keys...)
			var p atomic.Pointer[taRoot]
			p.Store(&serve)
			imr := rootDoubleImr(t, &p)
			ds := ksk.key.ToDS(dns.SHA256)
			ds.Hdr.Ttl = 3600
			ic := Config{TrustAnchorDNSKEY: other.key.String(), TrustAnchorDS: ds.String()}
			if err := imr.initializeImrTrustAnchors(context.Background(), ic); err != nil {
				t.Errorf("activation: %v", err)
			}
			wantSecure(t, askType(t, imr, ".", dns.TypeNS))
		})
	}
}

// A root signed by one key (a CSK) whose DNSKEY RRset has TTL 0, anchored by
// that key's DS and activated at start-up: the root's NS RRset validates.
func TestRootWithTTL0KeysValidatesAfterActivation(t *testing.T) {
	csk := newRefKey(t, ".")
	k0 := dns.Copy(csk.key).(*dns.DNSKEY)
	k0.Hdr.Ttl = 0
	now := time.Now()
	serve := rootServing(t, csk, true, true)
	serve.dnskey = csk.signWithin(t, now.Add(-time.Hour), now.Add(time.Hour), k0)
	var p atomic.Pointer[taRoot]
	p.Store(&serve)
	imr := rootDoubleImr(t, &p)
	ds := csk.key.ToDS(dns.SHA256)
	ds.Hdr.Ttl = 3600
	if err := imr.initializeImrTrustAnchors(context.Background(), Config{TrustAnchorDS: ds.String()}); err != nil {
		t.Errorf("activation: %v", err)
	}
	wantSecure(t, askType(t, imr, ".", dns.TypeNS))
}
