/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package tdns

import (
	"bufio"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// johanix/tdns#981 review: whether a zone signs is one question with two
// options behind it, online-signing and inline-signing. Every zd.Option is a
// look at the zone's options of its own, so a decision that makes two of them
// can answer from two maps: a config reload that switches the zone from inline
// to online signing between the looks gives false for both. The caller then
// takes the zone for one that does not sign, and a child update stages a DS
// without a signature, a transport signal goes out unsigned, a signing pass
// returns without signing.
//
// signsHere reads both from one map (TestSignsHereReadsBothSigningOptionsFromOneMap
// holds it to that), so the way to ask is signsHere, or signsFrom on a map the
// caller reads other options from too. This test keeps the two-looks form from
// coming back: no line of the daemon's code asks for both options with a
// Option call each. It reads the source because the window is a few
// instructions wide, and a race test of every path that asks would be a test
// of the scheduler.
func TestNoCodeAsksForTheTwoSigningOptionsWithOneLookEach(t *testing.T) {
	twoLooks := regexp.MustCompile(
		`Option\(OptOnlineSigning\).*Option\(OptInlineSigning\)|Option\(OptInlineSigning\).*Option\(OptOnlineSigning\)`)
	files, err := filepath.Glob("*.go")
	if err != nil || len(files) == 0 {
		t.Fatalf("no source files to read: %v", err)
	}
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := os.Open(name)
		if err != nil {
			t.Fatal(err)
		}
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
		for line := 1; sc.Scan(); line++ {
			text := sc.Text()
			if strings.HasPrefix(strings.TrimSpace(text), "//") {
				continue
			}
			if twoLooks.MatchString(text) {
				t.Errorf("%s:%d asks for online-signing and inline-signing in two looks at the zone's options; use zd.signsHere() (or signsFrom on the map already read): %s",
					name, line, strings.TrimSpace(text))
			}
		}
		f.Close()
		if err := sc.Err(); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
}
