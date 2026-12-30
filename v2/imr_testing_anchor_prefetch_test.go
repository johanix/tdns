/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package tdns

import (
	"testing"
)

// imrengine.testing.anchor-prefetch: false (docs/2026-09-28-imr-deckard-test-clock-and-switches.md, S2).

// The switch is a known key, including for the strict decode a reload uses.
func TestReloadImrEngineFromFileAcceptsTestingAnchorPrefetch(t *testing.T) {
	conf := writeImrConfig(t, `imrengine:
   testing:
      anchor-prefetch: false
`)
	block, err := conf.reloadImrEngineFromFile()
	if err != nil {
		t.Fatalf("reloadImrEngineFromFile: %v", err)
	}
	if block == nil || !block.Testing.SkipAnchorPrefetch() {
		t.Fatalf("testing.anchor-prefetch: false did not decode: %+v", block)
	}
}

func TestImrTestingConfSkipAnchorPrefetch(t *testing.T) {
	on, off := true, false
	for _, tc := range []struct {
		prefetch *bool
		want     bool
	}{{nil, false}, {&on, false}, {&off, true}} {
		if got := (ImrTestingConf{AnchorPrefetch: tc.prefetch}).SkipAnchorPrefetch(); got != tc.want {
			t.Errorf("AnchorPrefetch=%v: SkipAnchorPrefetch() = %v, want %v", tc.prefetch, got, tc.want)
		}
	}
}
