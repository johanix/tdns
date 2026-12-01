/*
 * Copyright (c) Johan Stenstam, johani@johani.org
 *
 * Application clients: what each management API command lets one do, and
 * the zone-scope checks the handlers make for them. Design:
 * docs/2026-11-23-tdns-api-ownership-design.md sections 4.2, 4.5 and 4.10.
 */
package tdns

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"
	"sync"

	core "github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
)

// AppScope is how a command is scoped for an application client (an
// access-file client that apiserver.app-clients names).
type AppScope int

const (
	// AppRefused: not available to application clients. The zero value,
	// so that a missing entry and an explicit refusal are the same thing.
	AppRefused AppScope = iota
	// AppOpen: touches no zone and no key (ping).
	AppOpen
	// AppOwnZone: the handler resolves the zone it will act on and refuses
	// unless its API owner is the caller.
	AppOwnZone
	// AppOwnList: a listing the handler filters to the caller's zones.
	AppOwnList
	// AppNewZone: creates a zone that does not exist yet (zone add,
	// catalog create); the caller becomes its API owner.
	AppNewZone
	// AppOwnCatalog: the catalog zone must be the caller's.
	AppOwnCatalog
	// AppMemberAndCatalog: the member zone and the catalog zone must both
	// be the caller's.
	AppMemberAndCatalog
	// AppOwnKey: a keystore command on one key, which the handler refuses
	// unless the key is the caller's: a TSIG key of that API owner, a
	// SIG(0) or DNSSEC key of a zone of that API owner (design 4.4).
	AppOwnKey
	// AppNewKey: adds keys, each the caller's: a TSIG key takes the
	// caller as its API owner, a SIG(0) or DNSSEC key must be for a zone
	// of the caller's (design 4.7).
	AppNewKey
	// AppBySubCommand: the command is scoped by the body's SubCommand too,
	// in apiAppSubScopes.
	AppBySubCommand
)

func (s AppScope) String() string {
	switch s {
	case AppOpen:
		return "open"
	case AppOwnZone:
		return "own zone"
	case AppOwnList:
		return "filtered list"
	case AppNewZone:
		return "new zone"
	case AppOwnCatalog:
		return "own catalog zone"
	case AppMemberAndCatalog:
		return "own member and catalog zone"
	case AppOwnKey:
		return "own key"
	case AppNewKey:
		return "new key"
	case AppBySubCommand:
		return "by subcommand"
	}
	return "refused"
}

// apiAppScopes is the application table: for each route and command (as in
// apiRouteRoles, whose keys it has), how an application client is scoped.
//
// FAIL CLOSED: the middleware refuses an application client anything that
// has no entry here, as RequiredApiRole does for roles. An entry that is not
// AppRefused only lets the request reach its handler; the handler then checks
// the zone it resolved (appZoneRefusal), never a field the middleware peeked
// at. TestApiAppTableMatchesTheRoleTable fails when a route or command of
// apiRouteRoles, or one the handlers switch on, has no entry here, so a new
// command is refused for applications until someone decides otherwise.
//
// Refused because they act on the whole server (design 4.5), or because
// they say things about it beyond the caller's zones: command status/api,
// config *, debug *, scanner *, imr *. Refused because they are trust or
// credentials: truststore (list-dnskey included: it lists the DNSKEYs the
// server holds for other zones, not keys an application owns), the DSYNC
// credentials. The keystore is split by SubCommand (apiAppSubScopes). zone
// setowner is the operator's.
var apiAppScopes = map[string]map[string]AppScope{
	"/api/v1/ping": {"*": AppOpen, "": AppOpen},

	"/api/v1/command": {"status": AppRefused, "api": AppRefused, "stop": AppRefused},
	"/api/v1/config": {
		"status":                   AppRefused,
		"identity":                 AppRefused,
		"transport-signal":         AppRefused,
		"reload":                   AppRefused,
		"reload-zones":             AppRefused,
		"transport-signal-release": AppRefused,
		"reload-tsig":              AppRefused,
	},
	"/api/v1/config/paths": {"": AppRefused},
	"/api/v1/debug": {
		"rrset":           AppRefused,
		"validate-rrset":  AppRefused,
		"lav":             AppRefused,
		"show-ta":         AppRefused,
		"show-rrsetcache": AppRefused,
		"zone-txlog":      AppRefused,
	},
	"/api/v1/zone": {
		// list-zones with a zone named is `zone desc` of that zone: own
		// zone only; without one, the caller's zones.
		"list-zones":      AppOwnList,
		"list-dynamic":    AppOwnList,
		"get-name":        AppOwnZone,
		"get-delegation":  AppOwnZone,
		"journal":         AppOwnZone,
		"show-nsec-chain": AppOwnZone,
		"zonemd":          AppOwnZone,
		"proxy-key":       AppOwnZone,
		"bump":            AppOwnZone,
		"write-zone":      AppOwnZone,
		"sync":            AppOwnZone,
		"update":          AppOwnZone, // and every RR at or below the apex
		"sign-zone":       AppOwnZone,
		"resign-zone":     AppOwnZone,
		"policy-set":      AppOwnZone,
		"change-policy":   AppOwnZone,
		"policy-reset":    AppOwnZone,
		"freeze":          AppOwnZone,
		"thaw":            AppOwnZone,
		"reload":          AppOwnZone,
		"add":             AppNewZone,
		"delete":          AppOwnZone, // never --keep-keys
		"modify":          AppOwnZone,
		"setowner":        AppRefused,
	},
	"/api/v1/zone/parentsync": {
		"status":    AppOwnZone,
		"inquire":   AppOwnZone,
		"bootstrap": AppOwnZone,
		"roll-key":  AppOwnZone,
	},
	"/api/v1/zone/childsync": {
		"proxy-status": AppOwnZone,
		"publish":      AppOwnZone,
		"unpublish":    AppOwnZone,
		"advert":       AppOwnZone,
		"reconcile":    AppOwnZone,
	},
	"/api/v1/delegation": {
		"status": AppOwnZone,
		// export writes a file at a path the caller names, on the server:
		// not an application's to do, whatever the zone.
		"export": AppRefused,
		"sync":   AppOwnZone,
		// The log of every child's delegation syncs, answered before the
		// handler resolves a zone: it is not scoped to the caller's zones.
		"sync-log": AppRefused,
	},
	"/api/v1/catalog": {
		// A catalog zone the caller owns is shown whole: its members are
		// that zone's data.
		"zone-list":   AppOwnCatalog,
		"group-list":  AppOwnCatalog,
		"notify-list": AppOwnCatalog,
		"create":      AppNewZone,
		"delete":      AppOwnCatalog,
		"zone-add":    AppMemberAndCatalog,
		// The catalog zone's owner may remove any member (Johan,
		// 2026-11-24): the entry is the catalog zone's data, and a member
		// zone the removal also deletes (catalog-member-auto-delete) is
		// one this catalog created, which has the catalog zone's owner.
		"zone-delete":       AppOwnCatalog,
		"zone-group-add":    AppMemberAndCatalog,
		"zone-group-delete": AppOwnCatalog,
		"group-add":         AppOwnCatalog,
		"group-delete":      AppOwnCatalog,
		"notify-add":        AppOwnCatalog,
		"notify-remove":     AppOwnCatalog,
	},
	"/api/v1/rollover/status":  {"": AppOwnZone},
	"/api/v1/rollover/when":    {"": AppOwnZone},
	"/api/v1/rollover/asap":    {"*": AppOwnZone, "": AppOwnZone},
	"/api/v1/rollover/cancel":  {"*": AppOwnZone, "": AppOwnZone},
	"/api/v1/rollover/reset":   {"*": AppOwnZone, "": AppOwnZone},
	"/api/v1/rollover/unstick": {"*": AppOwnZone, "": AppOwnZone},
	"/api/v1/scanner/poll": {
		"":              AppRefused,
		"status":        AppRefused,
		"on":            AppRefused,
		"off":           AppRefused,
		"follow-config": AppRefused,
	},
	"/api/v1/scanner":        {"status": AppRefused, "scan": AppRefused},
	"/api/v1/scanner/delete": {"": AppRefused},
	"/api/v1/imr": {
		"imr-query":              AppRefused,
		"imr-show":               AppRefused,
		"imr-dump-tuning":        AppRefused,
		"imr-dump-zone-backoffs": AppRefused,
		"imr-resolve":            AppRefused,
		"imr-forward-list":       AppRefused,
		"imr-forward-status":     AppRefused,
		"imr-forward-probe":      AppRefused,
		"imr-stub-list":          AppRefused,
		"imr-stub-status":        AppRefused,
		"imr-stub-probe":         AppRefused,
		"imr-client-stats":       AppRefused,
		"imr-auth-transports":    AppRefused,
		"imr-transport-stats":    AppRefused,
		"imr-flush":              AppRefused,
		"imr-reset":              AppRefused,
	},
	"/api/v1/scanner/status": {"": AppRefused},

	"/api/v1/keystore":                  {"*": AppBySubCommand, "": AppRefused},
	"/api/v1/truststore":                {"*": AppRefused, "": AppRefused},
	"/api/v1/dsync-api/credential":      {"*": AppRefused, "": AppRefused},
	"/api/v1/dsync-api/cert-credential": {"*": AppRefused, "": AppRefused},
	// The access file: credentials, admin on the local socket alone.
	"/api/v1/access": {"*": AppRefused, "": AppRefused},
}

// apiAppSubScopes splits the commands that apiAppScopes marks
// AppBySubCommand by the body's SubCommand: route, then Command, then
// SubCommand, with "*" and "" as in apiAppScopes. It fails closed in the
// same way: a command or subcommand with no entry is refused.
// TestApiAppKeystoreTableMatchesTheHandlers fails when the keystore handler
// or one of its *KeyMgmt functions has a command or subcommand that is not
// here, or when one listed here is gone.
//
// The keystore for application clients (design 4.6): its own keys only.
// Lists and exports are filtered to them in the DB query, adds take the
// caller as the key's API owner (TSIG) or need a zone of its own (SIG(0),
// DNSSEC), and a key command on one key needs a key of its own. Refused
// because they act across API owners: setowner, purge, clear,
// policy-cleanup, check. The handler checks the key or zone once it has
// resolved it (appKeystoreRefusal and its callers in keystore.go and
// tsig_keystore_mgmt.go); this table only lets the request reach it.
var apiAppSubScopes = map[string]map[string]map[string]AppScope{
	"/api/v1/keystore": {
		"tsig-mgmt": {
			"list":        AppOwnList,
			"bulk-export": AppOwnList,
			"export":      AppOwnKey,
			"delete":      AppOwnKey,
			"add":         AppNewKey,
			"generate":    AppNewKey,
			"import":      AppNewKey,
			"bulk-import": AppNewKey,
			"setowner":    AppRefused,
			"purge":       AppRefused,
		},
		"sig0-mgmt": {
			"list":           AppOwnList,
			"bulk-export":    AppOwnList,
			"export":         AppOwnKey,
			"delete":         AppOwnKey,
			"setstate":       AppOwnKey,
			"setparentstate": AppOwnKey,
			"add":            AppNewKey,
			"generate":       AppNewKey,
			"bulk-import":    AppNewKey,
		},
		"dnssec-mgmt": {
			"list":           AppOwnList,
			"bulk-export":    AppOwnList,
			"export":         AppOwnKey,
			"delete":         AppOwnKey,
			"setstate":       AppOwnKey,
			"rollover":       AppOwnKey,
			"add":            AppNewKey,
			"generate":       AppNewKey,
			"bulk-import":    AppNewKey,
			"clear":          AppRefused,
			"policy-cleanup": AppRefused,
			"purge":          AppRefused,
			"check":          AppRefused,
		},
		// No key material: what this server can sign with and the
		// policies it has loaded.
		"list-algorithms": {"*": AppOpen, "": AppOpen},
		"list-policies":   {"*": AppOpen, "": AppOpen},
	},
}

// ApiAppScopeOf is how the command cmd with the subcommand sub (any case)
// on route is scoped for an application client. sub matters only where the
// command is AppBySubCommand. A route or command with no entry is
// AppRefused, routes added outside this package (RegisterApiRouteRoles)
// included.
func ApiAppScopeOf(route, cmd, sub string) AppScope {
	cmd = strings.ToLower(strings.TrimSpace(cmd))
	s := lookupAppScope(apiAppScopes[route], cmd)
	if s != AppBySubCommand {
		return s
	}
	subs, ok := apiAppSubScopes[route][cmd]
	if !ok {
		return AppRefused
	}
	s = lookupAppScope(subs, strings.ToLower(strings.TrimSpace(sub)))
	if s == AppBySubCommand {
		return AppRefused // a subcommand is not split again
	}
	return s
}

// lookupAppScope is key's entry in m: its own, else "*" for a non-empty
// key, else AppRefused.
func lookupAppScope(m map[string]AppScope, key string) AppScope {
	if s, ok := m[key]; ok {
		return s
	}
	if key != "" {
		if s, ok := m["*"]; ok {
			return s
		}
	}
	return AppRefused
}

// splitBySubCommand says whether some command on route is scoped by the
// body's SubCommand for application clients.
func splitBySubCommand(route string) bool {
	_, ok := apiAppSubScopes[route]
	return ok
}

// apiCommandName is route, cmd and (where it decides) sub as an operator
// knows the command: "zone bump", "rollover asap", "keystore tsig-mgmt
// purge".
func apiCommandName(route, cmd, sub string) string {
	name := strings.ReplaceAll(strings.Trim(strings.TrimPrefix(route, "/api/v1"), "/"), "/", " ")
	cmd = strings.ToLower(strings.TrimSpace(cmd))
	switch {
	case cmd == unknownCommand:
		return name + " (a command that cannot be read)"
	case cmd != "":
		// "imr imr-flush" reads "imr flush": some routes repeat their
		// own name in their commands.
		cmd = strings.TrimPrefix(cmd, name[strings.LastIndex(name, " ")+1:]+"-")
		return name + " " + apiCommandLabel(route, cmd, strings.ToLower(sub))
	}
	return name
}

// AppClientOf is the name of the application client the request in ctx
// runs for, or "" for every other caller: an operator's certificate, the
// socket, or a path inside the daemon.
func AppClientOf(ctx context.Context) string {
	if id, ok := ApiIdentityFrom(ctx); ok && id.App && id.Via == ApiViaCertificate {
		return id.Name
	}
	return ""
}

// appRefusal is a refusal of an application client's request: the verdict,
// then what can be done about it on a line of its own, so that a CLI that
// prints it after a prefix keeps both readable.
func appRefusal(verdict, hint string) error {
	if hint == "" {
		return &appRefusedError{verdict}
	}
	return &appRefusedError{fmt.Sprintf("%s\n  %s", verdict, hint)}
}

// appRefusedError is an application client's request refused because of
// what it may do (appRefusal): the client's doing, not the server's
// failure, so the keystore logs it at Info, not at Error.
type appRefusedError struct{ msg string }

func (e *appRefusedError) Error() string { return e.msg }

// logKeyMgmtFailure logs a failed keystore command: at Info when it was an
// application client's request refused (appRefusedError), else at Error.
func logKeyMgmtFailure(what string, err error) {
	var refused *appRefusedError
	if errors.As(err, &refused) {
		lgApi.Info(what+": refused to an application client", "err", err)
		return
	}
	lgApi.Error(what+" failed", "err", err)
}

// appOwnsZone says whether app may see and manage zd: when app is "" (not an
// application client), or when zd's effective API owner is cert:<app>.
func appOwnsZone(app string, zd *ZoneData) bool {
	if app == "" {
		return true
	}
	return zd != nil && zd.EffectiveApiOwner() == ApiOwnerCertPrefix+app
}

// appZoneRefusal is why the application client app may not act on the zone
// called name, which the handler resolved to zd (nil when no zone of that
// name is served here), or nil when it may (app "" is no application
// client, and may).
//
// A zone that is not served here and a zone of another certificate client
// get the same answer, which names neither, so that an application cannot
// probe for other applications' zones. An api or config zone says how an
// operator can hand it over (design R7); the DNS answers for those anyway.
func appZoneRefusal(app, name string, zd *ZoneData) error {
	if appOwnsZone(app, zd) {
		return nil
	}
	me := ApiOwnerCertPrefix + app
	owner := ""
	if zd != nil {
		owner = zd.EffectiveApiOwner()
	}
	switch owner {
	case ApiOwnerApi:
		return appRefusal(fmt.Sprintf("zone %s: API owner is api, not %s", name, me),
			"an operator can hand it over with zone setowner")
	case ApiOwnerConfig:
		return appRefusal(fmt.Sprintf("zone %s: API owner is config, not %s", name, me),
			fmt.Sprintf("an operator grants it with api-owner: %s in the config", me))
	}
	return appRefusal(fmt.Sprintf("zone %s: not a zone of API owner %s", name, me), "")
}

// appZoneRefusalByName is appZoneRefusal for a handler that names its zone
// and looks it up as Zones.Get(name): the name it acts on, resolved the way
// it resolves it.
func appZoneRefusalByName(app, name string) error {
	if app == "" {
		return nil
	}
	zd, _ := Zones.Get(name)
	return appZoneRefusal(app, name, zd)
}

// appZoneRecheck is appZoneRefusal again for zd, the zone the handler
// resolved for name and checked before it did what while says: refused
// also when zd is no longer the zone served under name (removed, or
// replaced by a modify or a delete and re-add). A read by the zone's name
// may then have read another zone, and a change to zd would change a zone
// that is served no more. zone setowner gives a zone its new owner on the
// same ZoneData, so the owner is checked again too. For any other caller
// it refuses nothing.
func appZoneRecheck(app, name string, zd *ZoneData, while string) error {
	if app == "" {
		return nil
	}
	if cur, _ := Zones.Get(name); cur != zd {
		return appRefusal(fmt.Sprintf("zone %s was removed or replaced while %s", name, while),
			"ask again")
	}
	return appZoneRefusal(app, name, zd)
}

// appAnswerRefusal is appZoneRecheck for the answer to an application
// client's request on zd, the zone the handler resolved for name and
// checked, made right before the handler writes it. An answer may hold
// what was read by the zone's name (keys, journal, policy records, the
// parent's view of them), or what an engine did and found under the name
// after the hold was released (zone reload, delegation sync). By then a
// modify, or a delete and re-add, may have put another zone under the
// name, or a setowner given zd another owner: the answer is refused then,
// whatever it says. Every handler of a single-zone command that an
// application may run calls it, so a new command is checked too.
//
// selfChecked is for a command whose zone is checked through its change
// (under appZoneHold, or zd.mu for zone update: its answer says what it
// did, which a handover after it does not undo) or that checks its answer
// itself (the listings, zone desc, add, modify, delete). zd nil (no zone
// resolved) refuses nothing: the handler has answered that already.
func appAnswerRefusal(app, name string, zd *ZoneData, selfChecked bool) error {
	if app == "" || zd == nil || selfChecked {
		return nil
	}
	if testHookAppRecheck != nil {
		testHookAppRecheck()
	}
	return appZoneRecheck(app, name, zd, "the request ran")
}

// appSyncRecheck is, for a delegation sync that an application client
// asked for (ds.AppClient), appZoneRecheck of its zone, which the syncher
// makes right before it sends a difference to the parent
// (runExplicitSyncWith). The request was checked and queued under
// appZoneHold, released before the syncher reached it: a zone removed,
// replaced or handed over meanwhile is not the client's to change at the
// parent, and nothing is sent. nil for any other request: an operator's
// sync and the engines' are not checked.
//
// The send itself is not ordered with a setowner, modify or delete: one
// that comes during the parent exchange does not wait for it, as for a
// parent-first NS removal (#1226).
func appSyncRecheck(ds DelegationSyncRequest) func() error {
	if ds.AppClient == "" {
		return nil
	}
	return func() error {
		return appZoneRecheck(ds.AppClient, ds.ZoneName, ds.ZoneData, "the sync waited for its turn")
	}
}

// appRowKept says whether a listing row made from zd, the zone listed under
// name, goes to the application client app: appZoneRecheck once the row's
// reads are done, as appAnswerRefusal for an answer. Another caller's rows
// are all kept.
func appRowKept(app, name string, zd *ZoneData) bool {
	if app == "" {
		return true
	}
	if testHookAppRecheck != nil {
		testHookAppRecheck()
	}
	return appZoneRecheck(app, name, zd, "it was listed") == nil
}

// testHookAppRecheck, when set, runs right before an application client's
// answer or listing row is checked again (appAnswerRefusal, appRowKept).
// Tests only.
var testHookAppRecheck func()

// appZoneHold is, for an application client, templateApplyMu taken and
// its ownership of zd, the zone the handler resolved for name, checked
// again under it, as a rollover write does (resolveRolloverWriteRequest):
// zone setowner, modify and delete and a zone reload hold it, so the zone
// stays the client's, and the one served under name, until unlock. A zone
// replaced while the command waited for the lock is refused: the command
// would change the ZoneData that is served no more. For any other caller
// it takes nothing and refuses nothing. The caller takes zd.mu, the
// rollover lock and policyApplyMu, if at all, after it.
func appZoneHold(app, name string, zd *ZoneData) (unlock func(), err error) {
	if app == "" {
		return func() {}, nil
	}
	templateApplyMu.Lock()
	if err := appZoneRecheck(app, name, zd, "the command waited"); err != nil {
		templateApplyMu.Unlock()
		return nil, err
	}
	return templateApplyMu.Unlock, nil
}

// parentExchangeGate is an application client's hold on its zone through
// a parentsync bootstrap or roll-key (appParentExchangeGate). The handler
// takes it as appZoneHold; the command gives it back before its first
// exchange with the parent, takes it again for a local step that needs it
// (rehold), and checks the zone again right before each send (check).
// The DSYNC and SVCB lookups and the UPDATEs can each take a network
// timeout, and zone add, modify, delete and setowner, the catalog
// commands and a reload all wait for templateApplyMu.
//
// A nil gate, for every other caller, holds nothing and checks nothing.
//
// The send itself is not ordered with a setowner, modify or delete: one
// that comes after the last check does not wait for the parent's answer,
// as for a delegation sync (appSyncRecheck) and a parent-first NS removal
// (#1226).
type parentExchangeGate struct {
	once    sync.Once
	unhold  func()
	hold    func() (unlock func(), err error)
	recheck func() error
}

// appParentExchangeGate is, for an application client, appZoneHold of zd,
// the zone the handler resolved for name, as a parentExchangeGate. For any
// other caller it is nil, and takes and refuses nothing.
func appParentExchangeGate(app, name string, zd *ZoneData) (*parentExchangeGate, error) {
	if app == "" {
		return nil, nil
	}
	unlock, err := appZoneHold(app, name, zd)
	if err != nil {
		return nil, err
	}
	return &parentExchangeGate{
		unhold: unlock,
		hold:   func() (func(), error) { return appZoneHold(app, name, zd) },
		recheck: func() error {
			return appZoneRecheck(app, name, zd, "the parent was looked up")
		},
	}, nil
}

// release gives the handler's hold back, once; the handler calls it again
// when it returns, for a command that ended before it got that far.
func (g *parentExchangeGate) release() {
	if g == nil {
		return
	}
	g.once.Do(func() {
		g.unhold()
		if testHookParentExchangeReleased != nil {
			testHookParentExchangeReleased()
		}
	})
}

// rehold takes templateApplyMu again, with the zone checked again under
// it (appZoneHold), for a local step after release: a roll-key's new key.
// The caller calls unlock when the step is done.
func (g *parentExchangeGate) rehold() (unlock func(), err error) {
	if g == nil {
		return func() {}, nil
	}
	return g.hold()
}

// check is the zone checked again right before a send to the parent
// (appZoneRecheck): nothing is sent for a zone that was removed, replaced
// or handed over once the hold was given back.
func (g *parentExchangeGate) check() error {
	if g == nil {
		return nil
	}
	return g.recheck()
}

// testHookParentExchangeReleased, when set, runs right after an
// application client's parentsync bootstrap or roll-key has given its
// hold back (parentExchangeGate.release). Tests only.
var testHookParentExchangeReleased func()

// appHeldZoneCommands are the /zone commands that change a zone, or what is
// stored about it, and do so in the handler: for an application client
// APIzone runs them under appZoneHold, from the ownership check until they
// are done. Not here: update, checked again under zd.mu where it is applied
// (appUpdateTargetRefusalLocked); reload, which queues its work for the
// refresh engine (reloadZone); add, modify and delete, checked in their
// cores under templateApplyMu.
var appHeldZoneCommands = map[string]bool{
	"bump":          true,
	"write-zone":    true,
	"sync":          true,
	"sign-zone":     true,
	"resign-zone":   true,
	"policy-set":    true,
	"change-policy": true,
	"policy-reset":  true,
	"freeze":        true,
	"thaw":          true,
}

// appHeldZoneCommand says whether APIzone runs zp under appZoneHold: one of
// appHeldZoneCommands, or a journal truncate or purge (its other
// subcommands only read).
func appHeldZoneCommand(zp ZonePost) bool {
	if zp.Command == "journal" {
		return zp.SubCommand == "truncate" || zp.SubCommand == "purge"
	}
	return appHeldZoneCommands[zp.Command]
}

// appUpdateRefusal checks that every RR of a zone update is at or below the
// apex of the zone it goes to. BuildZoneUpdateActions checks the same for
// every verb it knows; this is the application's own check, on what is
// about to be applied, so that a verb added later without one cannot write
// into another zone on an application's behalf.
func appUpdateRefusal(app, zone string, actions []dns.RR) error {
	if app == "" {
		return nil
	}
	for _, rr := range actions {
		if !dns.IsSubDomain(zone, rr.Header().Name) {
			return appRefusal(fmt.Sprintf("zone %s: update refused: %s is not in the zone", zone, rr.Header().Name),
				"every RR of an update must be at or below the apex; nothing was applied")
		}
	}
	return nil
}

// errKeepKeysForApp refuses `zone delete --keep-keys` to an application
// client (design 4.10): it could not re-add the zone while the kept keys
// remain, so they would only be left for an operator to clean up.
var errKeepKeysForApp = appRefusal("zone delete --keep-keys: not available to application clients",
	"kept keys would block your own re-add of the zone")

// appAddRefusal is why the application client app may not add the zone
// name, checked under templateApplyMu, where a delete removes a zone's keys
// and an add registers it: the zone appeared since the add looked, or a
// previous zone of that name left SIG(0) or DNSSEC keys in the keystore
// (design 4.10, R3), which the new zone would inherit by its name, or
// zones that a previous catalog zone of that name created are still served
// (catalogMembersLeft), and would follow the new zone's owner. An
// operator's add is never refused for either.
func (conf *Config) appAddRefusal(app, name string) error {
	if app == "" {
		return nil
	}
	if _, exists := Zones.Get(name); exists {
		return fmt.Errorf("zone %s already exists", name)
	}
	if n := catalogMembersLeft(name); n > 0 {
		return appRefusal(fmt.Sprintf("zone %s: not added: %d zone(s) of an earlier catalog zone of that name remain", name, n),
			"an operator deletes them, or adds the zone and uses zone setowner")
	}
	kdb := conf.Internal.KeyDB
	if kdb == nil {
		return nil
	}
	dnssec, sig0, err := kdb.countZoneKeys(core.CanonicalizeName(name))
	if err != nil {
		return fmt.Errorf("zone %s not added: the keystore could not be checked for keys of an earlier zone of that name: %v", name, err)
	}
	if n := dnssec + sig0; n > 0 {
		return appRefusal(fmt.Sprintf("zone %s: not added: %d key(s) of an earlier zone remain", name, n),
			"an operator deletes them, or re-adds the zone and uses zone setowner")
	}
	return nil
}

// catalogMembersLeft is how many served zones name the zone name as the
// catalog zone that created them (SourceCatalog) and take their API owner
// from it (EffectiveApiOwner): a catalog zone of that name was deleted,
// and they were not deleted with it. A zone of that name, added again,
// would be their owner's: another owner's zones, handed over by a name.
// A member the config file has taken over has its own owner.
func catalogMembersLeft(name string) int {
	n := 0
	for item := range Zones.IterBuffered() {
		zd := item.Val
		if zd != nil && zd.SourceCatalog != "" && !zd.fromStaticConfig.Load() && core.EqualNames(zd.SourceCatalog, name) {
			n++
		}
	}
	return n
}

// appZoneFileRefusal is why the application client app may not add the
// zone name whose zone file is path: the file is there before the add has
// made one. It may be an earlier zone's of that name, whose delete could
// not remove it, and another owner's: the new zone would load it and serve
// its records. Checked under templateApplyMu, which a delete holds while
// it removes the file. An operator's add uses the file as before (design
// 4.10, as for leftover keys). path "" (no file) refuses nothing.
func appZoneFileRefusal(app, name, path string) error {
	if app == "" || path == "" {
		return nil
	}
	_, err := os.Stat(path)
	switch {
	case err == nil:
		return appRefusal(fmt.Sprintf("zone %s: not added: a zone file for it exists, which this add did not make", name),
			"an operator removes it, or adds the zone and uses zone setowner")
	case errors.Is(err, fs.ErrNotExist):
		return nil
	}
	return fmt.Errorf("zone %s: not added: whether a zone file for it exists could not be checked", name)
}

// inlineTsigKeyOf is the inline TSIG key of in, by its name alone, as an add
// or a modify passes it to appTsigKeyRefusal before stageInlineTsigKey, or
// nil when in gives none. Staging refuses an existing key with another
// secret: checked after it, another owner's key would get that answer for a
// wrong secret and the ownership refusal for the right one, and so tell an
// application whether a guess matches. Checked first, it gets the ownership
// refusal whatever the secret. The keyless primaries that staging points at
// the inline key are passed over before it as after it.
func inlineTsigKeyOf(in *DynamicZoneInput) *TsigDetails {
	if in.TsigName == "" {
		return nil
	}
	return &TsigDetails{Name: in.TsigName}
}

// appTsigKeyRefusal checks the TSIG keys that an application client's zone
// add or modify names for its primaries: each must be the caller's own key,
// or the inline key of the same request (whose secret the caller has just
// shown it knows). Otherwise the server would transfer with someone else's
// secret on the application's behalf.
//
// An add checks twice: once before it takes templateApplyMu, so that a key
// it does not own gets one answer whether or not the key exists, and again
// under the lock, where every add and modify commits its inline key
// (commitStagedTsigKey). Another application's add may register the same
// key name and secret in between, and commitStagedTsigKey takes an
// identical existing key as it is, whoever owns it.
func (conf *Config) appTsigKeyRefusal(app, zone string, primaries []PeerConf, staged *TsigDetails) error {
	if app == "" {
		return nil
	}
	me := ApiOwnerCertPrefix + app
	// An inline key that exists under another API owner is refused, even
	// when identical (Johan, 2026-11-24): the add would be a no-op that
	// keeps the other owner, attach the key to the application's zone,
	// and then block the owner's own delete of the key ("in use").
	// Only "no such key" lets it through: a lookup that fails says nothing
	// about who has the key, and the commit would take an identical one in
	// the key store as it is.
	if staged != nil {
		if kdb := conf.Internal.KeyDB; kdb != nil {
			row, err := getTsigKeystoreByName(kdb, staged.Name)
			switch {
			case errors.Is(err, sql.ErrNoRows):
			case err != nil:
				return fmt.Errorf("zone %s: TSIG key %s: the keystore could not be checked for a key of that name: %v", zone, staged.Name, err)
			case tsigKeystoreEffectiveOwner(row) != me:
				return appRefusal(fmt.Sprintf("zone %s: TSIG key %s exists and is not a key of API owner %s", zone, staged.Name, me),
					"give the key another name")
			}
		}
	}
	for _, p := range primaries {
		if p.Key == "" || p.Key == NOKEY {
			continue
		}
		if staged != nil && tsigKeyKey(p.Key) == tsigKeyKey(staged.Name) {
			continue
		}
		owner := ""
		if kdb := conf.Internal.KeyDB; kdb != nil {
			if row, err := getTsigKeystoreByName(kdb, p.Key); err == nil {
				owner = row.Owner
			}
		}
		if owner != me {
			return appRefusal(fmt.Sprintf("zone %s: TSIG key %s is not a key of API owner %s", zone, p.Key, me),
				"name a key of your own, or give the key inline")
		}
	}
	return nil
}
