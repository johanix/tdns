package tdns

import (
	"sort"
	"testing"

	"github.com/miekg/dns"
)

func dsIntentKeytags(t *testing.T, kdb *KeyDB, zone string) (known bool, tags []uint16) {
	t.Helper()
	intent, err := DSIntentForZone(kdb, zone, dns.SHA256)
	if err != nil {
		t.Fatalf("DSIntentForZone: %v", err)
	}
	for _, rr := range intent.Set {
		tags = append(tags, rr.(*dns.DS).KeyTag)
	}
	sort.Slice(tags, func(i, j int) bool { return tags[i] < tags[j] })
	return intent.Known, tags
}
