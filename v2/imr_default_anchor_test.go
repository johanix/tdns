/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */
package tdns

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	imrcore "github.com/johanix/tdns/v2/imr"

	"github.com/spf13/viper"
)

// A block scalar reaches the field intact through viper, the daemons' path,
// and both its records load.
func TestViperTrustAnchorDSBlockScalar(t *testing.T) {
	doc := "imrengine:\n   trust-anchor-ds: |\n      " + rootDS20326 + "\n      " + rootDS38696 + "\n"
	f := filepath.Join(t.TempDir(), "imr.yaml")
	if err := os.WriteFile(f, []byte(doc), 0o644); err != nil {
		t.Fatal(err)
	}
	v := viper.New()
	v.SetConfigFile(f)
	if err := v.ReadInConfig(); err != nil {
		t.Fatalf("ReadInConfig: %v", err)
	}
	var c Config
	if err := v.Unmarshal(&c); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	dss, err := imrcore.ParseInlineDSAnchors(c.Imr.TrustAnchorDS)
	if err != nil {
		t.Fatalf("imrcore.ParseInlineDSAnchors(%q): %v", c.Imr.TrustAnchorDS, err)
	}
	if got, want := dsKeyTags(dss), []uint16{20326, 38696}; !slices.Equal(got, want) {
		t.Errorf("key tags = %v, want %v", got, want)
	}
}

// The daemons load Config through viper, so the mapstructure tags are what
// decide whether a configured trust anchor reaches the resolver at all.
func TestViperMapsTrustAnchorKeys(t *testing.T) {
	doc := `
imrengine:
   trust-anchor-ds: ". IN DS 56910 15 2 0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
   trust-anchor-dnskey: ". IN DNSKEY 257 3 15 dem0H2M22a8CDAe0PDZoGBBCBB2fHJ1fe39FkhNToAA="
   trust-anchor-file: /etc/domain/keys/root.trusted-keys
`
	f := filepath.Join(t.TempDir(), "imr.yaml")
	os.WriteFile(f, []byte(doc), 0o644)
	// An isolated instance, not viper.Reset() on the package global: other
	// tests in this package drive that global, and resetting it here would
	// reach into them. The global merely delegates to a singleton built the
	// same way, so this exercises the identical mapping path.
	v := viper.New()
	v.SetConfigFile(f)
	if err := v.ReadInConfig(); err != nil {
		t.Fatalf("ReadInConfig: %v", err)
	}
	var c Config
	if err := v.Unmarshal(&c); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	for name, got := range map[string]string{
		"trust-anchor-ds":     c.Imr.TrustAnchorDS,
		"trust-anchor-dnskey": c.Imr.TrustAnchorDNSKEY,
		"trust-anchor-file":   c.Imr.TrustAnchorFile,
	} {
		if got == "" {
			t.Errorf("%s: viper did not populate the field", name)
		} else {
			t.Logf("%-20s -> %.40q", name, got)
		}
	}
}
