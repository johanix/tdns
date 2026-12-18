/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

// Package keylifecycle is tdns's own key lifecycle: the key state worker and
// the KSK and ZSK rollover engines. For each zone one owner decides the keys'
// states and the signer signs with whatever they say; this package is that
// owner for every zone a claiming owner (tdns.KeyLifecycleOwner) does not
// take. It imports tdns, and tdns reaches it only through tdns.KeyLifecycle,
// which Register installs.
package keylifecycle

import (
	"github.com/gorilla/mux"

	tdns "github.com/johanix/tdns/v2"
)

// Register installs this package as tdns's default key lifecycle and adds its
// rollover API routes. An application that signs calls it before MainInit:
// loading a zone already asks the lifecycle, and the routes are added in
// SetupAPIRouter.
func Register() {
	tdns.RegisterKeyLifecycle(tdnsKeyLifecycle{})
	for route, roles := range rolloverRouteRoles {
		tdns.RegisterApiRouteRoles(route, roles)
	}
	tdns.RegisterAPIRoute(rolloverRoutes)
}

var rolloverRouteRoles = map[string]map[string]tdns.ApiRole{
	"/api/v1/rollover/status":  {"": tdns.RoleReadOnly},
	"/api/v1/rollover/when":    {"": tdns.RoleReadOnly},
	"/api/v1/rollover/asap":    {"*": tdns.RoleReadWrite, "": tdns.RoleReadWrite},
	"/api/v1/rollover/cancel":  {"*": tdns.RoleReadWrite, "": tdns.RoleReadWrite},
	"/api/v1/rollover/reset":   {"*": tdns.RoleReadWrite, "": tdns.RoleReadWrite},
	"/api/v1/rollover/unstick": {"*": tdns.RoleReadWrite, "": tdns.RoleReadWrite},
}

// rolloverRoutes are the rollover read and write endpoints. Only the auth
// daemon hosts them: the rollover tick runs there. Mutating handlers acquire
// the per-zone rollover lock so they serialize against the tick.
func rolloverRoutes(rtr *mux.Router) error {
	if tdns.Globals.App.Type != tdns.AppTypeAuth {
		return nil
	}
	conf := &tdns.Conf
	rtr.HandleFunc("/api/v1/rollover/status", APIRolloverStatus(conf)).Methods("GET")
	rtr.HandleFunc("/api/v1/rollover/when", APIRolloverWhen(conf)).Methods("GET")
	rtr.HandleFunc("/api/v1/rollover/asap", APIRolloverAsap(conf)).Methods("POST")
	rtr.HandleFunc("/api/v1/rollover/cancel", APIRolloverCancel(conf)).Methods("POST")
	rtr.HandleFunc("/api/v1/rollover/reset", APIRolloverReset(conf)).Methods("POST")
	rtr.HandleFunc("/api/v1/rollover/unstick", APIRolloverUnstick(conf)).Methods("POST")
	return nil
}
