package xfr

import (
	"testing"
	"time"
)

// ShortenExpireMargin makes a copy expire sooner, until t ends. Call it before
// any server runs.
func ShortenExpireMargin(t *testing.T, d time.Duration) {
	was := expireMargin
	expireMargin = d
	t.Cleanup(func() { expireMargin = was })
}
