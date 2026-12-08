/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package core

import "testing"

func TestQuietQuicBufferWarning(t *testing.T) {
	cases := []struct {
		name    string
		goos    string
		preset  *string // the operator's own value; nil = not set
		wantSet bool    // whether quietQuicBufferWarning writes the variable
	}{
		{name: "netbsd, not set: turned off", goos: "netbsd", wantSet: true},
		{name: "openbsd, not set: turned off", goos: "openbsd", wantSet: true},
		{name: "linux keeps the real warning", goos: "linux"},
		{name: "darwin keeps the real warning", goos: "darwin"},
		{name: "freebsd keeps the real warning", goos: "freebsd"},
		{name: "android (linux build tag) keeps the real warning", goos: "android"},
		{name: "ios (darwin build tag) keeps the real warning", goos: "ios"},
		{name: "netbsd, operator set false: kept", goos: "netbsd", preset: strp("false")},
		{name: "netbsd, operator set empty: kept", goos: "netbsd", preset: strp("")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var wrote []string
			lookup := func(k string) (string, bool) {
				if k != quicBufferWarningEnv || tc.preset == nil {
					return "", false
				}
				return *tc.preset, true
			}
			set := func(k, v string) error {
				wrote = append(wrote, k+"="+v)
				return nil
			}
			quietQuicBufferWarning(tc.goos, lookup, set)
			if tc.wantSet {
				if len(wrote) != 1 || wrote[0] != quicBufferWarningEnv+"=true" {
					t.Fatalf("wrote %v, want [%s=true]", wrote, quicBufferWarningEnv)
				}
				return
			}
			if len(wrote) != 0 {
				t.Fatalf("wrote %v, want nothing", wrote)
			}
		})
	}
}

func strp(s string) *string { return &s }
