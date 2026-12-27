package dog

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
)

// cancellingClient answers from a tree until query number last, during which
// the user gives up: that query cancels the context and returns when it ends.
type cancellingClient struct {
	*chaseTree
	cancel  context.CancelFunc
	last    int
	queries int
}

func (c *cancellingClient) ExchangeContextWithResult(ctx context.Context, m *dns.Msg, server string, debug bool) (*dns.Msg, time.Duration, core.ExchangeResult, error) {
	c.queries++
	if c.queries < c.last {
		return c.chaseTree.ExchangeWithResult(m, server, debug)
	}
	c.cancel()
	<-ctx.Done()
	return nil, 0, core.ExchangeResult{}, ctx.Err()
}

// TestChaseStopsWhenCancelled: a cancelled chase returns the context's error
// and no result, and asks nothing more, wherever in the walk it was.
func TestChaseStopsWhenCancelled(t *testing.T) {
	tr := secureTree(t)

	for last := 1; last <= 4; last++ {
		ctx, cancel := context.WithCancel(t.Context())
		client := &cancellingClient{chaseTree: tr, cancel: cancel, last: last}
		res, err := NewChaser(client, "192.0.2.1", tr.anchors()).Chase(ctx, "www.sec.example.", dns.TypeA)
		if !errors.Is(err, context.Canceled) || res != nil {
			t.Errorf("cancelled in query %d: result %v, error %v; want no result and context.Canceled", last, res, err)
		}
		if client.queries != last {
			t.Errorf("cancelled in query %d: %d queries were sent", last, client.queries)
		}
	}
}
