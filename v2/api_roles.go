/*
 * Copyright (c) Johan Stenstam, johani@johani.org
 *
 * Which role each management API command needs. Design:
 * docs/2026-11-20-api-pinning-mtls-roles-design.md section 3.4.
 */
package tdns

import (
	"strings"
	"sync"
)

// apiRouteRoles maps a route (its mux path template) to the role each command
// on it needs. The command is the request body's Command field, lower-cased;
// "" is a request without one (a GET route, an empty body), and "*" stands for
// every command of the route.
//
// DEFAULT DENY: a route or a command that is not here needs admin, which only
// the local socket has. A forgotten entry makes something too strict, never
// too open. TestApiRoleTableMatchesTheHandlers parses the handlers and fails
// when one of them has a command that is not listed here, or when a command
// listed here is gone, so a new command is a decision rather than an accident.
//
// The rule for "keys": whatever reads, writes or deletes stored key material,
// or decides what is trusted, is admin. Whatever runs the key lifecycle
// through the zone machinery (rollover, roll-key) is an operation, and
// read-write.
var apiRouteRoles = map[string]map[string]ApiRole{
	"/api/v1/ping": {"*": RoleReadOnly, "": RoleReadOnly},

	"/api/v1/command": {
		"status": RoleReadOnly,
		"api":    RoleReadOnly,
		"stop":   RoleAdmin, // cannot be undone through the API
	},
	"/api/v1/config": {
		"status":                   RoleReadOnly,
		"identity":                 RoleReadOnly, // which daemon this is
		"transport-signal":         RoleReadOnly, // a preview
		"reload":                   RoleReadWrite,
		"reload-zones":             RoleReadWrite,
		"transport-signal-release": RoleReadWrite,
		"reload-tsig":              RoleAdmin, // reconciles TSIG secrets into the keystore
	},
	"/api/v1/config/paths": {"": RoleReadOnly},
	"/api/v1/stats": {
		// --reset clears counters, as imr-client-stats's does: read-only, as there.
		"queries":           RoleReadOnly,
		"client-transports": RoleReadOnly,
		"level":             RoleReadOnly,
		"set-level":         RoleReadWrite, // what the server collects
		"notify-received":   RoleReadOnly,  // the NOTIFY record; changes nothing
		"zone-sizes":        RoleReadOnly,  // record counts and refused transfers; changes nothing
		"summary":           RoleReadOnly,  // memory, zones and records, or the cache; changes nothing
	},
	"/api/v1/debug": {
		"rrset":           RoleReadOnly,
		"validate-rrset":  RoleReadOnly,
		"lav":             RoleReadOnly,
		"show-ta":         RoleReadOnly,
		"show-rrsetcache": RoleReadOnly,
		"zone-txlog":      RoleReadOnly, // the zone's pending changes
	},
	"/api/v1/zone": {
		"list-zones":      RoleReadOnly,
		"get-name":        RoleReadOnly,
		"get-delegation":  RoleReadOnly,
		"journal":         RoleReadOnly,
		"show-nsec-chain": RoleReadOnly,
		"zonemd":          RoleReadOnly,
		"proxy-key":       RoleReadOnly, // the proxy key's status, not the key
		"list-dynamic":    RoleReadOnly,
		"bump":            RoleReadWrite,
		"write-zone":      RoleReadWrite,
		"sync":            RoleReadWrite,
		"update":          RoleReadWrite,
		"sign-zone":       RoleReadWrite,
		"resign-zone":     RoleReadWrite,
		"policy-set":      RoleReadWrite,
		"change-policy":   RoleReadWrite,
		"policy-reset":    RoleReadWrite,
		"freeze":          RoleReadWrite,
		"thaw":            RoleReadWrite,
		"reload":          RoleReadWrite,
		"add":             RoleReadWrite,
		"delete":          RoleReadWrite,
		"modify":          RoleReadWrite,
		// Hands a zone to an application or takes it back: the operator
		// decides that (docs/2026-11-23-tdns-api-ownership-design.md 4.8).
		"setowner": RoleAdmin,
	},
	"/api/v1/zone/parentsync": {
		"status":    RoleReadOnly,
		"inquire":   RoleReadOnly,
		"bootstrap": RoleReadWrite,
		"roll-key":  RoleReadWrite,
	},
	"/api/v1/zone/childsync": {
		"proxy-status": RoleReadOnly,
		"publish":      RoleReadWrite,
		"unpublish":    RoleReadWrite,
		"advert":       RoleReadWrite,
		"reconcile":    RoleReadWrite,
	},
	"/api/v1/delegation": {
		"status": RoleReadOnly,
		"export": RoleReadOnly,
		"sync":   RoleReadWrite,
	},
	"/api/v1/catalog": {
		"zone-list":         RoleReadOnly,
		"group-list":        RoleReadOnly,
		"notify-list":       RoleReadOnly,
		"create":            RoleReadWrite,
		"delete":            RoleReadWrite,
		"zone-add":          RoleReadWrite,
		"zone-delete":       RoleReadWrite,
		"group-add":         RoleReadWrite,
		"group-delete":      RoleReadWrite,
		"zone-group-add":    RoleReadWrite,
		"zone-group-delete": RoleReadWrite,
		"notify-add":        RoleReadWrite,
		"notify-remove":     RoleReadWrite,
	},
	"/api/v1/rollover/status":  {"": RoleReadOnly},
	"/api/v1/rollover/when":    {"": RoleReadOnly},
	"/api/v1/rollover/asap":    {"*": RoleReadWrite, "": RoleReadWrite},
	"/api/v1/rollover/cancel":  {"*": RoleReadWrite, "": RoleReadWrite},
	"/api/v1/rollover/reset":   {"*": RoleReadWrite, "": RoleReadWrite},
	"/api/v1/rollover/unstick": {"*": RoleReadWrite, "": RoleReadWrite},
	"/api/v1/scanner/poll": {
		"":              RoleReadOnly, // an empty body is "status"
		"status":        RoleReadOnly,
		"on":            RoleReadWrite,
		"off":           RoleReadWrite,
		"follow-config": RoleReadWrite,
	},
	"/api/v1/scanner": {
		"status": RoleReadOnly,
		"scan":   RoleReadWrite,
	},
	"/api/v1/scanner/delete": {"": RoleReadWrite},
	"/api/v1/imr": {
		"imr-query":              RoleReadOnly,
		"imr-show":               RoleReadOnly,
		"imr-dump-tuning":        RoleReadOnly,
		"imr-dump-zone-backoffs": RoleReadOnly,
		"imr-resolve":            RoleReadOnly,
		"imr-forward-list":       RoleReadOnly,
		"imr-forward-status":     RoleReadOnly,
		"imr-forward-probe":      RoleReadOnly,
		"imr-stub-list":          RoleReadOnly,
		"imr-stub-status":        RoleReadOnly,
		"imr-stub-probe":         RoleReadOnly,
		"imr-client-stats":       RoleReadOnly,
		"imr-auth-transports":    RoleReadOnly,
		"imr-transport-stats":    RoleReadOnly,
		"imr-flush":              RoleReadWrite,
		"imr-reset":              RoleReadWrite,
	},
	"/api/v1/scanner/status": {"": RoleReadOnly},

	// Admin, said out loud: key material, trust, and credentials. The
	// keystore has three exceptions, by subcommand, in apiSubCommandRoles.
	"/api/v1/keystore":                  {"*": RoleAdmin, "": RoleAdmin},
	"/api/v1/truststore":                {"*": RoleAdmin, "": RoleAdmin},
	"/api/v1/dsync-api/credential":      {"*": RoleAdmin, "": RoleAdmin},
	"/api/v1/dsync-api/cert-credential": {"*": RoleAdmin, "": RoleAdmin},
	// The access file, which the daemon writes: admin for every command,
	// list included, so the local socket only (authenticateApiRequest).
	"/api/v1/access": {"*": RoleAdmin, "": RoleAdmin},
}

var (
	extraRolesMu sync.RWMutex
	extraRoles   = map[string]map[string]ApiRole{}
)

// RegisterApiRouteRoles declares the roles of routes added outside this
// package (tdns-mp's management routes, for one). Without it such a route
// needs admin, which only the local socket has. Call it before the API
// serves; a route of this package cannot be redeclared.
func RegisterApiRouteRoles(route string, roles map[string]ApiRole) {
	extraRolesMu.Lock()
	defer extraRolesMu.Unlock()
	if _, ok := apiRouteRoles[route]; ok {
		return
	}
	m := map[string]ApiRole{}
	for k, v := range roles {
		m[strings.ToLower(strings.TrimSpace(k))] = v
	}
	extraRoles[route] = m
}

// apiSubCommandRoles lowers the role of a few subcommands below the role
// apiRouteRoles gives their command. route -> command -> subcommand -> role.
// The match is exact, as the handlers' switches are: "TSIG-MGMT" or "Delete"
// is not here, so it needs the command's role (and the handler does not know
// it either).
//
// TSIG keys for a provisioning application (dnssvcd) with a read-write
// certificate: it adds its customers' keys and deletes them when they are no
// longer used. list shows no secrets. delete refuses a key from the config
// file and a key that a zone still uses (TsigKeyMgmt), and a read-write
// client may delete only a key it owns (tsigDeleteRefusal). add creates a key
// owned by the caller, or re-adds an identical one; overwriting a key
// (--force) and naming its owner need admin (APIkeystore). Everything else
// on the keystore stays admin:
// export, import, generate, purge, setowner, and every SIG(0) and DNSSEC
// command.
var apiSubCommandRoles = map[string]map[string]map[string]ApiRole{
	"/api/v1/keystore": {
		"tsig-mgmt": {
			"list":   RoleReadWrite,
			"add":    RoleReadWrite,
			"delete": RoleReadWrite,
		},
	},
}

// hasSubCommandRoles says that some command on route has a role by
// subcommand.
func hasSubCommandRoles(route string) bool {
	_, ok := apiSubCommandRoles[route]
	return ok
}

// RequiredApiRoleSub is RequiredApiRole for a request that may carry a
// subcommand: the role apiSubCommandRoles gives it, else its command's.
func RequiredApiRoleSub(route, cmd, sub string) ApiRole {
	if r, ok := apiSubCommandRoles[route][cmd][sub]; ok {
		return r
	}
	return RequiredApiRole(route, cmd)
}

// RequiredApiRole is the role a request needs: route is the matched mux path
// template, cmd the body's Command (any case). Anything not declared needs
// admin.
func RequiredApiRole(route, cmd string) ApiRole {
	cmd = strings.ToLower(strings.TrimSpace(cmd))
	cmds, ok := apiRouteRoles[route]
	if !ok {
		extraRolesMu.RLock()
		cmds, ok = extraRoles[route]
		extraRolesMu.RUnlock()
	}
	if !ok {
		return RoleAdmin
	}
	if r, ok := cmds[cmd]; ok {
		return r
	}
	if cmd != "" {
		if r, ok := cmds["*"]; ok {
			return r
		}
	}
	return RoleAdmin
}
