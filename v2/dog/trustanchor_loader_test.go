package dog

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// dog's standalone lookup must honour the same three settings the IMR does.
func TestImrConfigAnchorsReadsAllThree(t *testing.T) {
	dir := t.TempDir()
	kf := filepath.Join(dir, "root.key")
	os.WriteFile(kf, []byte("; comment\n. IN DNSKEY 257 3 15 dem0H2M22a8CDAe0PDZoGBBCBB2fHJ1fe39FkhNToAA=\n"), 0o644)

	cases := []struct {
		name, body string
		wantDS     int
		wantKeys   int
	}{
		{"ds only", "imrengine:\n   trust-anchor-ds: \". IN DS 56910 15 2 0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20\"\n", 1, 0},
		{"dnskey only", "imrengine:\n   trust-anchor-dnskey: \". IN DNSKEY 257 3 15 dem0H2M22a8CDAe0PDZoGBBCBB2fHJ1fe39FkhNToAA=\"\n", 0, 1},
		{"file only", "imrengine:\n   trust-anchor-file: " + kf + "\n", 0, 1},
		{"all three additive", "imrengine:\n   trust-anchor-ds: \". IN DS 56910 15 2 0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20\"\n   trust-anchor-dnskey: \". IN DNSKEY 257 3 15 dem0H2M22a8CDAe0PDZoGBBCBB2fHJ1fe39FkhNToAA=\"\n   trust-anchor-file: " + kf + "\n", 1, 2},
		{"none", "imrengine:\n   verbose: true\n", 0, 0},
	}
	for _, tc := range cases {
		cf := filepath.Join(dir, "imr-"+tc.name+".yaml")
		os.WriteFile(cf, []byte(tc.body), 0o644)
		ds, keys, src := imrConfigAnchors(cf, func(string, ...any) {})
		if len(ds) != tc.wantDS || len(keys) != tc.wantKeys {
			t.Errorf("%-20s: got %d DS / %d DNSKEY, want %d / %d", tc.name, len(ds), len(keys), tc.wantDS, tc.wantKeys)
			continue
		}
		t.Logf("%-20s: %d DS, %d DNSKEY, source=%q", tc.name, len(ds), len(keys), src)
	}
}

// An IMR config still using the pre-rename spelling yields no anchors here,
// and LoadDefaultTrustAnchors then falls through to the compiled-in IANA root
// DS records — so dog would call any other root bogus. The daemon's config
// loader reports the rename; this loader must too, or the parity this file
// exists to provide is gone for the length of the migration.
func TestImrConfigAnchorsReportsOldSpelling(t *testing.T) {
	f := filepath.Join(t.TempDir(), "imr.yaml")
	os.WriteFile(f, []byte("imrengine:\n   trust_anchor_ds: \". IN DS 56910 15 2 0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20\"\n"), 0o644)

	var logged []string
	ds, keys, src := imrConfigAnchors(f, func(format string, args ...any) {
		logged = append(logged, fmt.Sprintf(format, args...))
	})

	if len(ds) != 0 || len(keys) != 0 || src != "" {
		t.Fatalf("old spelling must not decode: got %d DS, %d DNSKEY, source %q", len(ds), len(keys), src)
	}
	joined := strings.Join(logged, "\n")
	if !strings.Contains(joined, "trust_anchor_ds") || !strings.Contains(joined, "trust-anchor-ds") {
		t.Errorf("expected advice naming both the old and new spelling, got:\n%s", joined)
	} else {
		t.Logf("reported: %s", joined)
	}
}

// dog reads the IMR config the way the IMR does: two DS records in
// trust-anchor-ds are two anchors, and a value the IMR refuses is ignored
// whole.
func TestImrConfigAnchorsReadsSeveralDS(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) string {
		f := filepath.Join(dir, name)
		if err := os.WriteFile(f, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		return f
	}

	f := write("two.yaml", "imrengine:\n   trust-anchor-ds: |\n      "+rootDS20326+"\n      "+rootDS38696+"\n")
	ds, keys, src := imrConfigAnchors(f, func(string, ...any) {})
	if got, want := dsKeyTags(ds), []uint16{20326, 38696}; !slices.Equal(got, want) || len(keys) != 0 {
		t.Fatalf("got DS key tags %v and %d DNSKEY, want %v and none", got, len(keys), want)
	}
	if !strings.Contains(src, "trust-anchor-ds") {
		t.Errorf("source %q does not name trust-anchor-ds", src)
	}

	f = write("bad.yaml", "imrengine:\n   trust-anchor-ds: |\n      "+rootDS20326+"\n      www.example. IN A 192.0.2.1\n")
	var logged []string
	ds, keys, src = imrConfigAnchors(f, func(format string, args ...any) {
		logged = append(logged, fmt.Sprintf(format, args...))
	})
	if len(ds) != 0 || len(keys) != 0 || src != "" {
		t.Errorf("a trust-anchor-ds with a non-DS in it: got %d DS, %d DNSKEY, source %q; want it ignored", len(ds), len(keys), src)
	}
	if !strings.Contains(strings.Join(logged, "\n"), "trust-anchor-ds") {
		t.Errorf("the ignored setting was not reported: %v", logged)
	}
}
