package tdns

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// A ping on the local admin socket has no remote address; the reply says the
// socket instead of an empty client.
func TestPingClientOnAdminSocket(t *testing.T) {
	for _, tc := range []struct{ remote, want string }{
		{"", "admin socket"},
		{"@", "admin socket"},
		{"192.0.2.1:54321", "192.0.2.1:54321"},
	} {
		r := httptest.NewRequest("POST", "/api/v1/ping", strings.NewReader(`{"Pings":0}`))
		r.RemoteAddr = tc.remote
		w := httptest.NewRecorder()
		APIping(nil)(w, r)
		var pr PingResponse
		if err := json.Unmarshal(w.Body.Bytes(), &pr); err != nil {
			t.Fatal(err)
		}
		if pr.Client != tc.want {
			t.Errorf("remote %q: client %q, want %q", tc.remote, pr.Client, tc.want)
		}
	}
}

// The reply carries service.name, which tells apart several daemons on one
// host, and leaves it out when the config has none.
func TestPingServiceName(t *testing.T) {
	named := &Config{}
	named.Service.Name = "ns2.example."
	for _, tc := range []struct {
		conf *Config
		want string
	}{
		{named, "ns2.example."},
		{&Config{}, ""},
		{nil, ""},
	} {
		r := httptest.NewRequest("POST", "/api/v1/ping", strings.NewReader(`{"Pings":0}`))
		w := httptest.NewRecorder()
		APIping(tc.conf)(w, r)
		var pr PingResponse
		if err := json.Unmarshal(w.Body.Bytes(), &pr); err != nil {
			t.Fatal(err)
		}
		if pr.ServiceName != tc.want {
			t.Errorf("service name %q, want %q", pr.ServiceName, tc.want)
		}
		if tc.want == "" && strings.Contains(w.Body.String(), "ServiceName") {
			t.Errorf("an empty service name is in the reply: %s", w.Body.String())
		}
	}
}

// Pings can come at the same time: each gets a count of its own.
func TestPingCountsConcurrentPings(t *testing.T) {
	const n = 50
	h := APIping(nil)
	counts := make(chan int, n)
	var wg sync.WaitGroup
	for range n {
		wg.Go(func() {
			w := httptest.NewRecorder()
			h(w, httptest.NewRequest("POST", "/api/v1/ping", strings.NewReader(`{"Pings":1}`)))
			var pr PingResponse
			if err := json.Unmarshal(w.Body.Bytes(), &pr); err != nil {
				t.Errorf("reply: %v", err)
			}
			counts <- pr.Pongs
		})
	}
	wg.Wait()
	close(counts)
	seen := map[int]bool{}
	for c := range counts {
		if seen[c] {
			t.Errorf("two pings were given the count %d", c)
		}
		seen[c] = true
	}
}
