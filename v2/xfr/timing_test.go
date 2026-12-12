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
	for _, c := range []struct {
		refresh, retry, expire uint32
		want                   time.Duration
	}{
		{3600, 600, 86400, 86400 * time.Second},
		{3600, 600, 0, 4200 * time.Second},
		{0, 0, 0, 0},
		{1<<32 - 1, 1<<32 - 1, 1, 2 * (1<<32 - 1) * time.Second},
	} {
		soa := &dns.SOA{Refresh: c.refresh, Retry: c.retry, Expire: c.expire}
		if got := EffectiveExpire(soa); got != c.want {
			t.Errorf("EffectiveExpire(%d, %d, %d) = %s, want %s", c.refresh, c.retry, c.expire, got, c.want)
		}
	}
}
