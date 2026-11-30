package tdns

import (
	"testing"

	"github.com/miekg/dns"
)

func TestDigStyleServer(t *testing.T) {
	cases := []struct {
		host, port, remote, want string
	}{
		// No remote address known: the server as asked for.
		{"127.0.0.1", "5354", "", "127.0.0.1#5354(127.0.0.1)"},
		{"127.0.0.1", "53", "", "127.0.0.1#53(127.0.0.1)"},
		{"127.0.0.1", "", "", "127.0.0.1#53(127.0.0.1)"},
		{"::1", "5354", "", "[::1]#5354([::1])"},
		{"https://example.com/dns-query", "443", "", "https://example.com/dns-query"},
		// Remote address known: the address that was used, then the name.
		{"i.root-servers.net", "53", "192.36.148.17:53", "192.36.148.17#53(i.root-servers.net)"},
		{"i.root-servers.net", "53", "[2001:7fe::53]:53", "[2001:7fe::53]#53(i.root-servers.net)"},
		{"i.root-servers.net", "", "192.36.148.17:53", "192.36.148.17#53(i.root-servers.net)"},
		// The connection's port wins over the configured one.
		{"example.com", "53", "192.0.2.1:5353", "192.0.2.1#5353(example.com)"},
		// An address as asked for is shown twice, as dig does.
		{"192.0.2.1", "53", "192.0.2.1:53", "192.0.2.1#53(192.0.2.1)"},
		{"::1", "53", "[::1]:53", "[::1]#53([::1])"},
		{"fe80::1%en0", "53", "[fe80::1%en0]:53", "[fe80::1%en0]#53([fe80::1%en0])"},
		// DoH: the URL stays as the name.
		{"https://example.com/dns-query", "443", "203.0.113.1:443", "203.0.113.1#443(https://example.com/dns-query)"},
		// A remote that is not ip:port is ignored.
		{"example.com", "53", "garbage", "example.com#53(example.com)"},
	}
	for _, c := range cases {
		if got := digStyleServer(c.host, c.port, c.remote); got != c.want {
			t.Errorf("digStyleServer(%q, %q, %q) = %q, want %q", c.host, c.port, c.remote, got, c.want)
		}
	}
}

func TestPaddingOptionString(t *testing.T) {
	cases := []struct {
		name string
		pad  []byte
		want string
	}{
		{"empty", nil, "PADDING: 0 octets"},
		{"zeros", make([]byte, 365), "PADDING: 365 octets"},
		{"non-zero", []byte{0, 0, 7, 0}, "PADDING: 4 octets (not all zero)"},
	}
	for _, c := range cases {
		got := paddingOptionString(&dns.EDNS0_PADDING{Padding: c.pad})
		if got != c.want {
			t.Errorf("%s: paddingOptionString = %q, want %q", c.name, got, c.want)
		}
	}
}
