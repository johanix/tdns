package xfr

import (
	"strings"
	"testing"
)

// A file name holds 255 octets; a zone name, escaped, may be longer.
func TestFileSerialsBoundsTheFileName(t *testing.T) {
	a := func(n int) string { return strings.Repeat("a", n) }
	store := FileSerials{Dir: t.TempDir()}
	zones := []string{
		a(63) + "." + a(63) + "." + a(63) + "." + a(61) + ".",
		a(63) + "." + a(63) + "." + a(63) + "." + a(60) + "b.",
		strings.Repeat("/", 63) + "." + strings.Repeat("/", 63) + ".example.",
		"example.",
	}
	for i, zone := range zones {
		if err := store.Save(zone, uint32(i+1)); err != nil {
			t.Errorf("zone %d: %v", i, err)
		}
	}
	for i, zone := range zones {
		if serial, ok, err := store.Load(zone); err != nil || !ok || serial != uint32(i+1) {
			t.Errorf("zone %d: serial %d, %v, %v; want %d", i, serial, ok, err, i+1)
		}
	}
}
