package cache

import (
	"context"
	"errors"
	"testing"

	core "github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
)

// fetchFunc answers a test resolver's Fetch.
type fetchFunc func(ctx context.Context, qname string, qtype uint16) (*core.RRset, error)

// testResolver is a Resolver for tests. A nil fetch gets no answer; a nil
// configured knows no configured zone. It answers nothing locally.
type testResolver struct {
	fetch      fetchFunc
	configured func(name string) bool
}

func (r testResolver) Fetch(ctx context.Context, qname string, qtype uint16) (*core.RRset, error) {
	if r.fetch == nil {
		return nil, errors.New("no answer")
	}
	return r.fetch(ctx, qname, qtype)
}

func (r testResolver) ConfiguredZone(name string) bool {
	return r.configured != nil && r.configured(name)
}

func (testResolver) AnsweredLocally(string, uint16) bool { return false }

// withFetch attaches a test resolver that fetches with fetch to rrcache,
// keeping the configured zones of one already attached.
func withFetch(rrcache *RRsetCacheT, fetch fetchFunc) {
	r, _ := rrcache.Resolver.(testResolver)
	r.fetch = fetch
	rrcache.Resolver = r
}

// withConfiguredZone attaches a test resolver for which zone is the apex of a
// configured zone to rrcache, keeping the fetch of one already attached.
func withConfiguredZone(rrcache *RRsetCacheT, zone string) {
	r, _ := rrcache.Resolver.(testResolver)
	r.configured = func(name string) bool { return core.EqualNames(name, zone) }
	rrcache.Resolver = r
}

// The validator asks the attached resolver for a signer's missing DNSKEY, and
// asks nothing for a signal read with no context (SignalRRsetState) or inside
// a referral's own DS questions (noFetchKey).
func TestTheValidatorAsksTheResolverOnlyWhereItMay(t *testing.T) {
	kid := newKidZone(t)
	for _, c := range []struct {
		name     string
		validate func(rrcache *RRsetCacheT)
		asks     bool
	}{
		{"ValidateRRset", func(rrcache *RRsetCacheT) {
			_, _ = rrcache.ValidateRRset(context.Background(), kid.www)
		}, true},
		{"SignalRRsetState", func(rrcache *RRsetCacheT) {
			_ = rrcache.SignalRRsetState(kid.www)
		}, false},
		{"inside a referral's DS questions", func(rrcache *RRsetCacheT) {
			_, _ = rrcache.ValidateRRset(context.WithValue(context.Background(), noFetchKey{}, true), kid.www)
		}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			rrcache, _ := secCache(t)
			var asked []string
			withFetch(rrcache, func(_ context.Context, qname string, qtype uint16) (*core.RRset, error) {
				asked = append(asked, qname+" "+dns.TypeToString[qtype])
				return nil, errors.New("no answer")
			})
			c.validate(rrcache)
			if got := len(asked) > 0; got != c.asks {
				t.Errorf("asked %v; want questions: %v", asked, c.asks)
			}
		})
	}
}
