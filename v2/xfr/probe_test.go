package xfr

import (
	"errors"
	"fmt"
	"net"
	"os"
	"testing"
)

// A probe that ran out of time is tried again however the timeout reads.
func TestProbeTimedOut(t *testing.T) {
	closed := fmt.Errorf("read udp: %w", net.ErrClosed)
	for what, c := range map[string]struct {
		network string
		err     error
		spent   bool
		want    bool
	}{
		"read deadline":              {"", os.ErrDeadlineExceeded, false, true},
		"closed at the deadline":     {"", closed, true, true},
		"closed before it":           {"udp", closed, false, false},
		"refused":                    {"", errors.New("connection refused"), false, false},
		"a stream is not a datagram": {"tcp", closed, true, false},
	} {
		if got := probeTimedOut(c.network, c.err, c.spent); got != c.want {
			t.Errorf("%s: %v, want %v", what, got, c.want)
		}
	}
}
