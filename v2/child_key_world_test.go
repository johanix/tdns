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
	"sync"
	"testing"

	"github.com/johanix/tdns/v2/cache"
	core "github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
)

// keyWorld is the DNS as child key verification sees it, for tests: what the
// signaling names answer through the IMR, the addresses of nameservers the
// parent holds no glue for, and what every nameserver address serves at the
// child's apex. It replaces the verifier's seams (childKeyQuery, childKeyAsk,
// childKeyAddresses, childKeyValidate) for the rest of the test, and records
// what was asked.
type keyWorld struct {
	t       *testing.T
	mu      sync.Mutex
	signals map[string]keyAnswer  // signaling name -> answer; absent: no KEY, secure denial
	addrs   map[string][]string   // NS name -> addresses, for an NS without glue
	apex    map[string]apexAnswer // IP -> what it serves at the apex
	// apexAt, when set, answers instead of apex; n counts the questions to
	// that address so far, from 1.
	apexAt func(ip string, n int) apexAnswer

	// addrFail makes the lookup of one family of a nameserver's addresses
	// fail: "ns.provider.net./AAAA".
	addrFail map[string]bool

	askedSignals []string
	askedApex    []string
	apexCalls    map[string]int
	transports   map[string][]string // IP -> the transports it was asked over
	lookedUp     []string            // "ns/A", "ns/AAAA": the address lookups made
	states       map[*core.RRset]cache.ValidationState
}

// apexAnswer is what one nameserver address serves for the KEY at the child's
// apex: the KEY records (any owner, re-owned onto the child), what validating
// them gives, and who signed them ("" is the child). silent: it does not
// answer at all, over either transport. udpSilent: it does not answer over
// UDP. udpTruncated: its answer over UDP is truncated.
type apexAnswer struct {
	keys         []string
	state        cache.ValidationState
	signer       string
	silent       bool
	udpSilent    bool
	udpTruncated bool
}

func secureApex(keys ...string) apexAnswer {
	return apexAnswer{keys: keys, state: cache.ValidationStateSecure}
}

func insecureApex(keys ...string) apexAnswer {
	return apexAnswer{keys: keys, state: cache.ValidationStateInsecure}
}

func newKeyWorld(t *testing.T) *keyWorld {
	t.Helper()
	w := &keyWorld{
		t:          t,
		signals:    map[string]keyAnswer{},
		addrs:      map[string][]string{},
		apex:       map[string]apexAnswer{},
		apexCalls:  map[string]int{},
		transports: map[string][]string{},
		addrFail:   map[string]bool{},
		states:     map[*core.RRset]cache.ValidationState{},
	}
	origQuery, origAsk, origAddrs, origValidate := childKeyQuery, childKeyAsk, childKeyAddresses, childKeyValidate
	t.Cleanup(func() {
		childKeyQuery, childKeyAsk, childKeyAddresses, childKeyValidate = origQuery, origAsk, origAddrs, origValidate
	})
	childKeyQuery = w.query
	childKeyAsk = w.ask
	childKeyAddresses = w.addresses
	childKeyValidate = w.validate
	return w
}

func (w *keyWorld) query(ctx context.Context, imr *Imr, name string) (*ImrResponse, error) {
	w.mu.Lock()
	w.askedSignals = append(w.askedSignals, name)
	a, ok := w.signals[name]
	w.mu.Unlock()
	if !ok {
		return &ImrResponse{Validated: true, ValidationState: cache.ValidationStateSecure, Denial: cache.ContextNXDOMAIN}, nil
	}
	return a.response(w.t, name)
}

// addresses gives the addresses of ns of the family qtype asks for, from
// w.addrs.
func (w *keyWorld) addresses(ctx context.Context, imr *Imr, ns string, qtype uint16) ([]string, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	family := dns.TypeToString[qtype]
	w.lookedUp = append(w.lookedUp, ns+"/"+family)
	if w.addrFail[ns+"/"+family] {
		return nil, errors.New("SERVFAIL")
	}
	addrs, ok := w.addrs[ns]
	if !ok {
		return nil, errors.New("no such host")
	}
	var out []string
	for _, ip := range addrs {
		if strings.Contains(ip, ":") == (qtype == dns.TypeAAAA) {
			out = append(out, ip)
		}
	}
	return out, nil
}

// ask answers one question to one address over one transport. A question
// over TCP counts as the next question to the address (apexAt's n), and so
// does one over UDP that is answered; a UDP question that gets no answer,
// or a truncated one, does not, being asked again over TCP.
func (w *keyWorld) ask(ctx context.Context, addr, qname, transport string) (*core.RRset, []*core.RRset, error) {
	ip, _, err := net.SplitHostPort(addr)
	if err != nil {
		w.t.Errorf("childKeyAsk: address %q has no port: %v", addr, err)
		return nil, nil, err
	}
	w.mu.Lock()
	w.transports[ip] = append(w.transports[ip], transport)
	n := w.apexCalls[ip] + 1
	a, ok := w.apex[ip]
	if w.apexAt != nil {
		a, ok = w.apexAt(ip, n), true
	}
	if transport == "udp" && (a.udpSilent || a.udpTruncated) && !a.silent {
		w.mu.Unlock()
		if a.udpTruncated {
			return nil, nil, errChildKeyTruncated
		}
		return nil, nil, fmt.Errorf("%w over udp: i/o timeout", errChildKeyNoResponse)
	}
	if transport == "udp" && (!ok || a.silent) {
		w.mu.Unlock()
		return nil, nil, fmt.Errorf("%w over udp: i/o timeout", errChildKeyNoResponse)
	}
	w.askedApex = append(w.askedApex, ip)
	w.apexCalls[ip] = n
	w.mu.Unlock()
	if !ok || a.silent {
		return nil, nil, fmt.Errorf("%w over %s: i/o timeout", errChildKeyNoResponse, transport)
	}
	rrset := &core.RRset{Name: qname, Class: dns.ClassINET, RRtype: dns.TypeKEY}
	for _, k := range a.keys {
		rr := mustRR(w.t, k)
		rr.Header().Name = qname
		rrset.RRs = append(rrset.RRs, rr)
	}
	if len(rrset.RRs) > 0 && a.state != cache.ValidationStateInsecure {
		signer := a.signer
		if signer == "" {
			signer = qname
		}
		rrset.RRSIGs = append(rrset.RRSIGs, &dns.RRSIG{
			Hdr:         dns.RR_Header{Name: qname, Rrtype: dns.TypeRRSIG, Class: dns.ClassINET, Ttl: 3600},
			TypeCovered: dns.TypeKEY, Algorithm: dns.ED25519, SignerName: signer,
		})
	}
	w.mu.Lock()
	w.states[rrset] = a.state
	w.mu.Unlock()
	return rrset, nil, nil
}

func (w *keyWorld) validate(ctx context.Context, imr *Imr, rrset *core.RRset, authority []*core.RRset) (cache.ValidationState, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	state, ok := w.states[rrset]
	if !ok {
		w.t.Errorf("childKeyValidate: asked about an RRset no nameserver served")
	}
	return state, nil
}

// asked returns the apex addresses asked, and the signaling names asked, and
// forgets them.
func (w *keyWorld) asked() (apex, signals []string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	apex, signals = w.askedApex, w.askedSignals
	w.askedApex, w.askedSignals = nil, nil
	return apex, signals
}

// keyAnswer is one stubbed KEY lookup at a signaling name: the key it holds
// (empty for none) and the DNSSEC state the answer validated to. With no key
// it is a denial: secure, insecure, or (state zero) not validated. err makes
// the lookup itself fail.
type keyAnswer struct {
	key   string
	state cache.ValidationState
	err   error
}

func (a keyAnswer) response(t *testing.T, name string) (*ImrResponse, error) {
	t.Helper()
	if a.err != nil {
		return nil, a.err
	}
	if a.key == "" {
		return &ImrResponse{
			Validated:       a.state == cache.ValidationStateSecure,
			ValidationState: a.state,
			Denial:          cache.ContextNXDOMAIN,
		}, nil
	}
	rr := mustRR(t, a.key)
	rr.Header().Name = name
	return &ImrResponse{
		RRset:           &core.RRset{Name: name, RRtype: dns.TypeKEY, RRs: []dns.RR{rr}},
		Validated:       a.state == cache.ValidationStateSecure,
		ValidationState: a.state,
	}, nil
}

// The addresses of the nameservers of the test delegations: ns1.child.example.
// has glue in cuParentZone; the providers have none, and are found through
// the IMR (childKeyAddresses).
const (
	wInChildV4  = "192.0.2.1"
	wInChildV6  = "2001:db8::1"
	wProviderIP = "198.51.100.7"
	wOtherIP    = "203.0.113.9"
)

// servesEverywhere makes every address of cuParentZone's delegation (and of
// the other provider) serve a.
func (w *keyWorld) servesEverywhere(a apexAnswer) {
	w.addrs["ns1.child.example."] = []string{wInChildV4, wInChildV6}
	w.addrs["ns.provider.net."] = []string{wProviderIP}
	w.addrs["ns.other.net."] = []string{wOtherIP}
	for _, ip := range []string{wInChildV4, wInChildV6, wProviderIP, wOtherIP} {
		w.apex[ip] = a
	}
}
