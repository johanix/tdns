/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package imr

import (
	"net"
	"strconv"
	"sync"
	"testing"

	"github.com/johanix/tdns/v2/cache"
	"github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
)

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
			oldK := newRefKey(t, ".")
			newK := newRefKey(t, ".")
			var mu sync.Mutex
			serve := rootServing(t, oldK, true, true)
			soa := mustRR(t, ". 300 IN SOA "+taRootNS+" hostmaster.root-ta.test. 1 7200 1800 604800 300")
			port := startRefDouble(t, net.IPv4(127, 0, 0, 1), 0, func(w dns.ResponseWriter, r *dns.Msg) {
				mu.Lock()
				s := serve
				mu.Unlock()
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
			imr.DnskeyCache = imr.Cache.DnskeyCache
			p := strconv.Itoa(port)
			imr.Cache.DNSClient[core.TransportDo53] = core.NewDNSClient(core.TransportDo53, p, nil)
			imr.Cache.DNSClient[core.TransportDo53TCP] = core.NewDNSClient(core.TransportDo53TCP, p, nil)
			srv := imr.Cache.GetOrCreateAuthServer(taRootNS)
			srv.SetAddrs([]string{"127.0.0.1"})
			imr.Cache.ServerMap.Set(".", map[string]*cache.AuthServer{cache.ServerKey(taRootNS): srv})

			dsOld := oldK.key.ToDS(dns.SHA256)
			dsNew := newK.key.ToDS(dns.SHA256)
			dsOld.Hdr.Ttl, dsNew.Hdr.Ttl = 3600, 3600
			dsByName := map[string][]*dns.DS{".": {dsOld, dsNew}}
			imr.seedDSRRsetFromTrustAnchors(".", dsByName["."])
			if startup {
				if err := imr.processTrustAnchorZone(t.Context(), ".", dsByName, nil); err != nil {
					t.Fatalf("processTrustAnchorZone: %v", err)
				}
				if k := imr.DnskeyCache.Get(".", oldK.key.KeyTag()); k == nil || !k.TrustAnchor {
					t.Fatalf("activation did not make the old KSK a trust anchor: %+v", k)
				}
			}
			wantSecure(t, askType(t, imr, ".", dns.TypeNS))

			mu.Lock()
			serve = rootServing(t, newK, true, true)
			mu.Unlock()
			expireCached(t, imr, ".", dns.TypeNS)
			expireCached(t, imr, ".", dns.TypeDNSKEY)
			imr.Cache.ServerMap.Set(".", map[string]*cache.AuthServer{cache.ServerKey(taRootNS): srv})
			wantSecure(t, askType(t, imr, ".", dns.TypeNS))
			if c := imr.Cache.Get(".", dns.TypeDNSKEY); c == nil || c.State != cache.ValidationStateSecure {
				t.Errorf("the root's DNSKEY RRset after the roll is not cached Secure: %+v", c)
			}
		})
	}
}
