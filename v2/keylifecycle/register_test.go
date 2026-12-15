package keylifecycle

import (
	"testing"

	"github.com/gorilla/mux"
	tdns "github.com/johanix/tdns/v2"
)

// The rollover routes are the key lifecycle's, and Register gives them their
// roles: reading needs read-only, changing a rollover read-write.
func TestRegisterGivesTheRolloverRoutesTheirRoles(t *testing.T) {
	Register()
	for _, tc := range []struct {
		route, cmd string
		want       tdns.ApiRole
	}{
		{"/api/v1/rollover/status", "", tdns.RoleReadOnly},
		{"/api/v1/rollover/when", "", tdns.RoleReadOnly},
		{"/api/v1/rollover/asap", "", tdns.RoleReadWrite},
		{"/api/v1/rollover/cancel", "", tdns.RoleReadWrite},
		{"/api/v1/rollover/reset", "anything", tdns.RoleReadWrite},
		{"/api/v1/rollover/unstick", "", tdns.RoleReadWrite},
	} {
		if got := tdns.RequiredApiRole(tc.route, tc.cmd); got != tc.want {
			t.Errorf("RequiredApiRole(%q, %q) = %s, want %s", tc.route, tc.cmd, got, tc.want)
		}
	}
}

// Every route rolloverRoutes registers has its roles, and every route with
// roles is registered: a route without would need admin, and a role without
// a route is a stale entry.
func TestEveryRolloverRouteHasItsRoles(t *testing.T) {
	old := tdns.Globals.App.Type
	tdns.Globals.App.Type = tdns.AppTypeAuth
	t.Cleanup(func() { tdns.Globals.App.Type = old })

	rtr := mux.NewRouter()
	if err := rolloverRoutes(rtr); err != nil {
		t.Fatalf("rolloverRoutes: %v", err)
	}
	registered := map[string]bool{}
	if err := rtr.Walk(func(route *mux.Route, _ *mux.Router, _ []*mux.Route) error {
		path, err := route.GetPathTemplate()
		if err != nil {
			return err
		}
		registered[path] = true
		if _, ok := rolloverRouteRoles[path]; !ok {
			t.Errorf("%s is registered without roles", path)
		}
		return nil
	}); err != nil {
		t.Fatalf("walk: %v", err)
	}
	for path := range rolloverRouteRoles {
		if !registered[path] {
			t.Errorf("%s has roles but is not registered", path)
		}
	}
}
