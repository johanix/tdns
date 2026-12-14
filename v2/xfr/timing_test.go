package xfr

import (
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestClampInterval(t *testing.T) {
	for _, c := range []struct{ secs, least, most, want uint32 }{
		{1, 0, 0, DefaultMinRefresh},
		{3600, 0, 0, 3600},
		{1 << 31, 0, 0, DefaultMaxRefresh},
		{1, 1, 0, 1},
		{500, 600, 100, 600}, // the lower bound wins when they cross
	} {
		if got := ClampInterval(c.secs, c.least, c.most); got != c.want {
			t.Errorf("ClampInterval(%d, %d, %d) = %d, want %d", c.secs, c.least, c.most, got, c.want)
		}
	}
}

func TestEffectiveExpire(t *testing.T) {
	const top = 1<<32 - 1
	for _, c := range []struct {
		refresh, retry, expire, most uint32
		want                         time.Duration
	}{
		{3600, 600, 86400, 0, 86400 * time.Second},
		{3600, 600, 0, 0, 4205 * time.Second},
		// Probed every 60 s, whatever the primary says.
		{30, 10, 45, 0, 125 * time.Second},
		{0, 0, 0, 0, 0},
		{top, top, 1, 0, (2*8*3600 + 5) * time.Second},
		{top, top, 1, top, (2*top + 5) * time.Second},
	} {
		soa := &dns.SOA{Refresh: c.refresh, Retry: c.retry, Expire: c.expire}
		if got := EffectiveExpire(soa, 0, c.most); got != c.want {
			t.Errorf("EffectiveExpire(%d, %d, %d, most %d) = %s, want %s", c.refresh, c.retry, c.expire, c.most, got, c.want)
		}
	}
}
