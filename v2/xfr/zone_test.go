package xfr

import (
	"testing"

	"github.com/miekg/dns"
)

// A notify peer configured by name is signed for under its key; an address with
// another port still finds its peer by IP.
func TestNotifyKeyFor(t *testing.T) {
	zd := &Zone{Notify: []PeerConf{
		{Addr: "192.0.2.1:53", Key: "first."},
		{Addr: "ns.example.:53", Key: "byname."},
		{Addr: "192.0.2.1:5353", Key: "second."},
	}}
	for target, want := range map[string]string{
		"ns.example.:53":    "byname.",
		"192.0.2.1:5353":    "second.",
		"192.0.2.1:53":      "first.",
		"192.0.2.1:999":     "first.",
		"other.example.:53": NOKEY,
		"192.0.2.9:53":      NOKEY,
	} {
		if got := zd.NotifyKeyFor(target); got != want {
			t.Errorf("%s: key %s, want %s", target, got, want)
		}
	}
}

// No Security is one with no keys: unsigned goes through, a key name is an error.
func TestSignForPeerWithoutSecurity(t *testing.T) {
	msg := new(dns.Msg)
	msg.SetNotify("example.")
	if provider, err := SignForPeer(msg, NOKEY, nil); err != nil || provider != nil {
		t.Errorf("NOKEY: %v, %v", provider, err)
	}
	if _, err := SignForPeer(msg, "k.", nil); err == nil {
		t.Error("a key name with no Security was not an error")
	}
}
