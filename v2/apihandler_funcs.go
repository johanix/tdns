/*
 * Copyright (c) 2024 Johan Stenstam, johani@johani.org
 */
package tdns

import (
	"encoding/json"
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
	"time"

	"github.com/gorilla/mux"
	algorithms "github.com/johanix/tdns/v2/algorithms"
	cache "github.com/johanix/tdns/v2/cache"
	core "github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
)

// commitKeystoreTx is (*Tx).Commit, a variable so that a test can make the
// keystore handler's commit fail.
var commitKeystoreTx = (*Tx).Commit

// dropUncommittedResults takes out of a keystore answer what its
// transaction would have written, when the transaction did not commit:
// the import dispositions and the summary. Nothing was written, so no key
// may read as imported, as the Sig0KeyMgmt commit failure answers. A
// commit that succeeds keeps them, a failed republish or cache refresh
// after it included: those keys did land.
func dropUncommittedResults(resp *KeystoreResponse) {
	if resp == nil {
		return
	}
	resp.BulkDispositions = nil
	resp.TsigImport = nil
	resp.Msg = ""
}

// testHookKeystoreAppChecked, when set, runs in an application client's
// keystore request once its check (appKeystoreGate) has let it through,
// with templateApplyMu held, before its transaction begins. Tests only.
var testHookKeystoreAppChecked func()

func (kdb *KeyDB) APIkeystore(conf *Config) func(w http.ResponseWriter, r *http.Request) {

	return func(w http.ResponseWriter, r *http.Request) {

		decoder := json.NewDecoder(r.Body)
		var kp KeystorePost
		err := decoder.Decode(&kp)
		if err != nil {
			// Do NOT continue on a failed decode. json.Decode populates
			// fields up to the point of failure, so carrying on here meant
			// operating on a half-built request — which is how a partially
			// decoded key ended up being handed to the PKCS#8 marshaller.
			//
			// Answer with a KeystoreResponse, not http.Error: every other
			// path out of this handler writes application/json, so a client
			// that decodes JSON unconditionally (as it must for all of them)
			// would choke on a text/plain body.
			lgApi.Error("error decoding keystore post", "err", err)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			json.NewEncoder(w).Encode(&KeystoreResponse{
				Error:    true,
				ErrorMsg: fmt.Sprintf("malformed keystore request: %v", err),
			})
			return
		}

		lgApi.Debug("received /keystore request", "cmd", kp.Command, "subcmd", kp.SubCommand, "from", r.RemoteAddr)

		// An application client gets its own keys only (design 4.6): the
		// *KeyMgmt functions check each key or zone they resolve against
		// kp.appClient.
		kp.appClient = AppClientOf(r.Context())
		kp.appID, _ = ApiIdentityFrom(r.Context())

		// An application client's check and command under one hold of
		// templateApplyMu, which zone setowner, add, modify and delete and
		// a zone reload hold too: the zones it was checked for (the gate's
		// and each *KeyMgmt function's checks) stay its own, and served,
		// until its transaction has committed or rolled back, as for its
		// catalog commands and rollover writes. Taken before the gate, and
		// before confMu (tsig-mgmt): templateApplyMu's holders take confMu
		// inside it, never the other way round. Under it this path takes
		// confMu, the KeyDB transaction, and leaf locks only (the SIG(0)
		// caches, Zones' shards); never the rollover lock, the zone keys
		// lock, zd.mu, dynamicConfigMutex or templateApplyMu again. It is
		// let go once the transaction has ended (releaseApp in the defer
		// below), before the republish, the re-signs, the SIG(0) cache drops
		// and the TSIG cache refresh: they act on what was committed,
		// whoever owns the zone by then, and a zone add, delete or setowner
		// need not wait while they read the keystore again.
		//
		// An operator's command does not take it: it has no API owner
		// check to keep, and no keystore command changes a zone's API owner
		// or the zones served, so it cannot come between an application's
		// check and its change either.
		releaseApp := func() {}
		if kp.appClient != "" {
			templateApplyMu.Lock()
			held := true
			releaseApp = func() {
				if held {
					held = false
					templateApplyMu.Unlock()
				}
			}
			defer releaseApp() // on a panic too; a no-op once let go
		}
		if err := appKeystoreGate(kp.appClient, kp); err != nil {
			releaseApp()
			lgApi.Info("keystore request refused: not available to application clients", "client", kp.appClient, "cmd", kp.Command, "subcmd", kp.SubCommand)
			writeKeystoreRefusal(w, err)
			return
		}
		if kp.appClient != "" && testHookKeystoreAppChecked != nil {
			testHookKeystoreAppChecked()
		}

		var resp *KeystoreResponse
		var tsigCacheDelta *TsigCacheDelta
		tsigMgmt := kp.Command == "tsig-mgmt"
		if tsigMgmt {
			confMu.Lock()
		}

		var dnssecRepublishZone string
		var dnssecResignZone string
		var dnssecBulkRepublishZones []string
		var sig0InvalidateZones []string
		var dnssecStrip *stagedStrip
		var committed bool
		var republishErr error

		tx, err := kdb.Begin("APIkeystore")

		defer func() {
			if tx != nil {
				if err != nil {
					tx.Rollback()
					releaseApp()
					dropUncommittedResults(resp)
					dnssecStrip.finish(false)
				} else {
					// The change is in, or not made: an application
					// client's check has kept its zones its own until now.
					commitErr := commitKeystoreTx(tx)
					releaseApp()
					if commitErr != nil {
						err = commitErr
						if resp != nil {
							dropUncommittedResults(resp)
							resp.Error = true
							resp.ErrorMsg = commitErr.Error()
						}
						dnssecStrip.finish(false)
					} else {
						committed = true
						// R1: DnssecKeyMgmt always receives this external tx, so its
						// localtx republish path never runs. Republish here after
						// Commit, before triggerResign, so SignZone sees the new set.
						//
						// A republish that fails is reported in the answer
						// below, and the re-sign still goes: the failure marks
						// the zone's snapshot unbuilt, so the re-sign takes
						// the signing keys from the keystore (activeKeysCAS),
						// or fails and stays owed, and never signs with the
						// keys from before the change. republishSigningKeysForZone
						// asks for a re-sign itself only for a zone that serves
						// a signed DNSKEY RRset; this one covers the rest, and
						// a second request for a queued re-sign is dropped.
						if dnssecRepublishZone != "" {
							if rerr := republishSigningKeysForZone(kdb, dnssecRepublishZone); rerr != nil {
								lgApi.Error("APIkeystore: post-commit signing-keys republish failed",
									"zone", dnssecRepublishZone, "err", rerr)
								republishErr = rerr
							}
						}
						// The strip clear and policy-cleanup staged goes out
						// now, after the republish, so the publish signs with
						// the new keys (#985).
						dnssecStrip.finish(true)
						// A bulk import touches many zones at once, so it gets
						// its own plural republish rather than trying to squeeze
						// through the single-zone field above. Re-sign each one
						// too: a bulk import changes the active key set exactly
						// like setstate/rollover/delete do, and those all
						// re-sign. Without it a forced key replacement would
						// leave the zone's RRSIGs made by the superseded key
						// until the resigner's next scheduled pass.
						//
						// As for the single zone above, a zone whose republish
						// fails is re-signed all the same: the failure leaves
						// its snapshot unbuilt, so the re-sign reads the
						// signing keys from the keystore, or fails and stays
						// owed, and cannot sign with the pre-import keys. The
						// republish asks for that re-sign itself only for a
						// zone serving a signed DNSKEY RRset; this request
						// covers the others.
						var republishFailed []string
						for _, z := range dnssecBulkRepublishZones {
							if rerr := republishSigningKeysForZone(kdb, z); rerr != nil {
								lgApi.Error("APIkeystore: post-commit signing-keys republish failed after bulk import",
									"zone", z, "err", rerr,
									"consequence", "the zone serves its old signing keys until a re-sign can read the new ones from the keystore")
								republishFailed = append(republishFailed, z)
							}
							triggerResign(conf, z)
						}
						// Say so on the response, not only in the log. The
						// transaction committed, so the keys ARE in the
						// keystore -- but a zone whose republish failed does
						// not serve them yet, and reporting unqualified
						// success lets a restore script tick the box and move
						// on. The dispositions are deliberately left in place:
						// the database write did happen, and the caller needs
						// to know which keys landed.
						if len(republishFailed) > 0 && resp != nil {
							resp.Error = true
							resp.ErrorMsg = fmt.Sprintf(
								"keys were imported and committed, but %d zone(s) could not be "+
									"republished and do not serve them yet: %s; each serves the keys "+
									"it had until a re-sign can read them from the keystore",
								len(republishFailed), strings.Join(republishFailed, ", "))
						}
						if dnssecResignZone != "" {
							triggerResign(conf, dnssecResignZone)
						}
						// The change is committed: the answer says so, and
						// that the zone does not serve it yet.
						if republishErr != nil && resp != nil && !resp.Error {
							resp.Error = true
							resp.ErrorMsg = fmt.Sprintf("the change is committed, but the signing keys of zone %s "+
								"could not be republished (%v); the zone serves the keys it had until a re-sign "+
								"can read them from the keystore", dnssecRepublishZone, republishErr)
						}
						// SIG(0) bulk import owns no transaction of its own on
						// this path, so it cannot drop its own cache entries --
						// the commit that makes the new rows visible is the one
						// just above. Doing it here closes the window in which a
						// read-through GetSig0Keys would repopulate the cache
						// from pre-commit rows and keep signing UPDATEs with the
						// superseded key until restart.
						for _, zone := range sig0InvalidateZones {
							kdb.invalidateSig0Cache(zone)
						}
						if tsigCacheDelta != nil {
							if !tsigMgmt {
								confMu.Lock()
							}
							if applyErr := ApplyTsigCacheDelta(conf.Internal.TsigKeyStore, kdb, tsigCacheDelta); applyErr != nil {
								lgApi.Error("ApplyTsigCacheDelta failed", "err", applyErr)
								if resp == nil {
									resp = &KeystoreResponse{Time: time.Now()}
								}
								resp.Error = true
								resp.ErrorMsg = fmt.Sprintf("TSIG keystore committed, but runtime cache refresh failed: %v", applyErr)
							}
							if !tsigMgmt {
								confMu.Unlock()
							}
						}
					}
				}
			}
			releaseApp() // no transaction: Begin failed
			if tsigMgmt {
				confMu.Unlock()
			}
			// An export whose request failed (its commit included) hands
			// out nothing; one that succeeded logs each key it hands out,
			// once, right before the answer goes (design R9).
			if resp != nil && resp.Error {
				withholdKeyExports(kp, resp)
			} else if committed {
				logKeyExports(r.Context(), kp, resp)
			}
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(resp)
		}()

		if err != nil {
			lgApi.Error("kdb.Begin failed", "err", err)
			resp = &KeystoreResponse{
				Error:    true,
				ErrorMsg: err.Error(),
			}
			return
		}

		// A zone's SIG(0) and DNSSEC key rows are stored under its
		// canonical name, by which the signing and the other readers look
		// them up: the names a request gives are made canonical here. The
		// commands that manage one key find a row stored in another case
		// before writes were canonical (storedKeyName).
		canonicalKeystoreNames(&kp)

		switch kp.Command {
		case "sig0-mgmt":
			resp, err = kdb.Sig0KeyMgmt(tx, kp)
			if err != nil {
				logKeyMgmtFailure("Sig0Mgmt", err)
				resp = &KeystoreResponse{
					Error:    true,
					ErrorMsg: err.Error(),
				}
			} else if resp != nil && len(resp.BulkSig0InvalidateZones) > 0 {
				sig0InvalidateZones = resp.BulkSig0InvalidateZones
			}

		case "dnssec-mgmt":
			resp, err = kdb.DnssecKeyMgmt(r.Context(), tx, kp)
			// The zone the keys changed in: for add and setstate the zone
			// the key was written under, which DnssecKeyMgmt refuses to
			// let Zone contradict. The republish and re-sign go there.
			keyZone := kp.Zone
			// Kept on a failure too, before resp is replaced: the rollback
			// in the defer puts the strip back after it.
			if resp != nil {
				dnssecStrip = resp.stagedStrip
				if resp.keyZone != "" {
					keyZone = resp.keyZone
				}
			}
			if err != nil {
				logKeyMgmtFailure("DnssecKeyMgmt", err)
				resp = &KeystoreResponse{
					Error:    true,
					ErrorMsg: err.Error(),
				}
			} else if resp != nil && resp.NeedsSigningKeysRepublish {
				dnssecRepublishZone = keyZone
			}
			if err == nil && resp != nil && len(resp.BulkRepublishZones) > 0 {
				dnssecBulkRepublishZones = resp.BulkRepublishZones
			}
			// Re-sign after state-changing ops — deferred until post-commit
			// (alongside snapshot republish) so the resigner does not race the tx.
			// add too, whatever state it gives the key: re-importing a
			// published key as active, or overwriting an active key with
			// another state, changes the signing keys while the served
			// DNSKEYs stay the same, which the republish does not see.
			if err == nil && (kp.SubCommand == "add" || kp.SubCommand == "rollover" || kp.SubCommand == "delete" || kp.SubCommand == "setstate" || kp.SubCommand == "clear" || kp.SubCommand == "policy-cleanup") {
				dnssecResignZone = keyZone
			}

		case "tsig-mgmt":
			// A new key is the caller's unless the request names its owner
			// (an admin may; an application client may not, whatever it
			// names: design 4.6). Inside TsigKeyMgmt the default is "api",
			// for the callers in the daemon, which have no request.
			switch kp.SubCommand {
			case "add", "import", "generate":
				if kp.Owner == "" || kp.appClient != "" {
					kp.Owner = CallerApiOwner(r.Context())
				}
			}
			resp, err = kdb.TsigKeyMgmt(conf, tx, kp)
			if err != nil {
				if resp == nil {
					resp = &KeystoreResponse{Time: time.Now(), Error: true, ErrorMsg: err.Error()}
				} else {
					resp.Error = true
					resp.ErrorMsg = err.Error()
				}
			} else if resp != nil {
				tsigCacheDelta = resp.TsigCacheDelta
			}

		case "list-algorithms":
			// Read-only: report the algorithms this server actually
			// supports, so the CLI can resolve names to codepoints
			// without its own hardcoded table.
			resp = &KeystoreResponse{
				AppName:    Globals.App.Name,
				Time:       time.Now(),
				Algorithms: algorithms.All(),
			}

		case "list-policies":
			// Read-only: report all DNSSEC policies the server loaded,
			// including ones rejected at parse (Error set), so the operator
			// can see why a policy is unusable.
			pols := make([]DnssecPolicyInfo, 0, len(conf.Internal.DnssecPolicies))
			for _, p := range conf.Internal.DnssecPolicies {
				pols = append(pols, DnssecPolicyToInfo(p))
			}
			resp = &KeystoreResponse{
				AppName:  Globals.App.Name,
				Time:     time.Now(),
				Policies: pols,
			}

		default:
			lgApi.Warn("unknown keystore command", "cmd", kp.Command)
			resp = &KeystoreResponse{
				Error:    true,
				ErrorMsg: fmt.Sprintf("Unknown command: %s", kp.Command),
			}
		}
	}
}

func (kdb *KeyDB) APItruststore() func(w http.ResponseWriter, r *http.Request) {

	// kdb := conf.Internal.KeyDB

	return func(w http.ResponseWriter, r *http.Request) {

		decoder := json.NewDecoder(r.Body)
		var tp TruststorePost
		err := decoder.Decode(&tp)
		if err != nil {
			lgApi.Warn("error decoding truststore post", "err", err)
		}

		lgApi.Debug("received /truststore request", "cmd", tp.Command, "subcmd", tp.SubCommand, "from", r.RemoteAddr)

		// resp := TruststoreResponse{}
		var resp *TruststoreResponse

		tx, err := kdb.Begin("APItruststore")

		defer func() {
			if tx != nil {
				if err != nil {
					tx.Rollback()
				} else {
					tx.Commit()
				}
			}
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(resp)
		}()

		if err != nil {
			lgApi.Error("kdb.Begin failed", "err", err)
			resp = &TruststoreResponse{
				Error:    true,
				ErrorMsg: err.Error(),
			}
			return
		}

		switch tp.Command {
		case "list-dnskey":
			lgApi.Debug("truststore list-dnskey inquiry")
			tmp1 := map[string]cache.CachedDnskeyRRset{}
			for _, key := range cache.DnskeyCache.Map.Keys() {
				if val, ok := cache.DnskeyCache.Map.Get(key); ok {
					tmp1[key] = val
				}
			}
			resp = &TruststoreResponse{
				ChildDnskeys: tmp1,
			}

		case "child-sig0-mgmt":
			// "add" from a client never confers trust, whatever it asked for.
			//
			// This decodes client JSON straight into a TruststorePost, so Src
			// and Trusted are both attacker-chosen here. Without this an
			// authenticated client could add a KEY for any child name with
			// trusted=true and skip verification entirely -- ApproveChildUpdate
			// would then accept that key's signature on the child's delegation
			// data.
			//
			// Manual approval is not affected: an operator trusts a key with
			// the "trust" subcommand, which UPDATEs a row that already exists
			// and is a deliberate decision about a key someone has looked at.
			// Adding a key and asserting it is trusted in one unauthenticated
			// step is the thing that has no legitimate caller -- every internal
			// producer of a trusted row (the keystore import, the verified
			// child-update, the completed DNS verification) calls
			// Sig0TrustMgmt directly and never passes through here.
			if tp.SubCommand == "add" && tp.Trusted {
				lgApi.Warn("refusing a client-supplied trusted flag on a truststore add;"+
					" the key is stored untrusted and must be trusted explicitly",
					"zone", tp.Keyname, "keyid", tp.Keyid, "src", tp.Src, "from", r.RemoteAddr)
				tp.Trusted = false
			}
			// A tombstone is the child's own word, given in a trusted UPDATE
			// (truststore_tombstone.go). An operator's delete through here
			// leaves none, whatever Src the client sent.
			if tp.SubCommand == "delete" {
				tp.Src = ""
			}
			resp, err = kdb.Sig0TrustMgmt(tx, tp)
			if err != nil {
				lgApi.Error("Sig0TrustMgmt failed", "err", err)
				resp = &TruststoreResponse{
					Error:    true,
					ErrorMsg: err.Error(),
				}
			}

		default:
			lgApi.Warn("unknown truststore command", "cmd", tp.Command)
		}
	}
}

// func APIcommand(stopCh chan struct{}) func(w http.ResponseWriter, r *http.Request) {
func APIcommand(conf *Config, rtr *mux.Router) func(w http.ResponseWriter, r *http.Request) {
	if rtr == nil {
		lgApi.Error("router is nil")
		return func(w http.ResponseWriter, r *http.Request) {
			lgApi.Error("router is nil")
			http.Error(w, "Internal server error", http.StatusInternalServerError)
		}
	}

	return func(w http.ResponseWriter, r *http.Request) {
		stopCh := conf.Internal.APIStopCh

		decoder := json.NewDecoder(r.Body)
		var cp CommandPost
		err := decoder.Decode(&cp)
		if err != nil {
			lgApi.Warn("error decoding command post", "err", err)
		}

		lgApi.Debug("received /command request", "cmd", cp.Command, "from", r.RemoteAddr, "app", Globals.App.Name)

		resp := CommandResponse{
			Time:    time.Now(),
			AppName: Globals.App.Name,
		}

		switch cp.Command {
		case "status":
			lgApi.Debug("daemon status inquiry")
			resp.Status = "ok" // only status we know, so far
			resp.Msg = fmt.Sprintf("%s: I'm happy, but send more cookies", Globals.App.Name)
			if conf.DnssecValidationNotEnforced() {
				resp.Warnings = append(resp.Warnings, DnssecValidationNotEnforcedWarning)
				if w := conf.daneZonesWarning(); w != "" {
					resp.Warnings = append(resp.Warnings, w)
				}
			}

		case "stop":
			lgApi.Info("daemon instructed to stop")
			// var done struct{}
			resp.Status = "stopping"
			resp.Msg = fmt.Sprintf("%s: Daemon was happy, but now winding down", Globals.App.Name)

			go func() {
				// Allow the HTTP response to be sent before triggering shutdown
				time.Sleep(200 * time.Millisecond)
				conf.Internal.StopOnce.Do(func() {
					close(stopCh)
				})
			}()

		case "api":
			// XXX: Here we should return the defined API endpoints, as reported by ShowAPI().
			resp.ApiEndpoints, err = ShowAPI(rtr)
			if err != nil {
				resp.Error = true
				resp.ErrorMsg = err.Error()
				break
			}

		default:
			resp.ErrorMsg = fmt.Sprintf("%s: Unknown command: %s", Globals.App.Name, cp.Command)
			resp.Error = true
		}

		w.Header().Set("Content-Type", "application/json")
		err = json.NewEncoder(w).Encode(resp)
		if err != nil {
			lgApi.Error("json encoder failed", "err", err)
		}
	}
}

// ConfigOperatorCommands are the /config commands an operator runs, per
// daemon type ("identity" is the CLI's own). Every one has a command of the
// same name under `config` in that daemon's CLI tree (design 2026-11-26,
// change 4; a test in v2/cli checks it). transport-signal-release is
// `config transport-signal --release`.
var ConfigOperatorCommands = map[AppType][]string{
	AppTypeAuth:  {"reload", "reload-zones", "reload-tsig", "status", "transport-signal"},
	AppTypeAgent: {"reload", "reload-zones", "reload-tsig", "status"},
	AppTypeImr:   {"reload", "status"},
}

func APIconfig(conf *Config) func(w http.ResponseWriter, r *http.Request) {
	return func(w http.ResponseWriter, r *http.Request) {

		decoder := json.NewDecoder(r.Body)
		var cp ConfigPost
		err := decoder.Decode(&cp)
		if err != nil {
			lgApi.Warn("error decoding config post", "err", err)
		}

		lgApi.Debug("received /config request", "cmd", cp.Command, "from", r.RemoteAddr)

		resp := ConfigResponse{
			AppName: Globals.App.Name,
			Time:    time.Now(),
		}

		switch cp.Command {
		case "reload":
			lgApi.Info("reloading configuration")
			resp.Msg, err = conf.ReloadConfigConfirm(cp.Confirm)
			if err != nil {
				resp.Error = true
				resp.ErrorMsg = err.Error()
				applyReloadGuardrail(&resp, err)
			}

		case "reload-zones":
			lgApi.Info("reloading zones")
			resp.Msg, err = conf.ReloadZoneConfigConfirm(r.Context(), cp.Confirm)
			if err != nil {
				resp.Error = true
				resp.ErrorMsg = err.Error()
				applyReloadGuardrail(&resp, err)
			}

		case "reload-tsig":
			lgApi.Info("reloading TSIG keys from config")
			var result TsigReconcileResult
			result, err = conf.ReloadTsigConfig(TsigReconcileOptions{
				Force:     cp.Force,
				Overwrite: cp.TsigOverwrite,
			})
			resp.Msg = formatTsigReconcileMsg(result)
			resp.TsigConflicts = result.Conflicts
			resp.TsigWithheldRemovals = result.WithheldRemovals
			if err != nil {
				resp.Error = true
				resp.ErrorMsg = err.Error()
			}

		case "transport-signal":
			// The bridge from synthesized to provisioned signals: what the
			// start-up pass writes at _dns.<name>, as zone-file lines.
			resp.TransportSignal, err = transportSignalPreview(conf.transportSignalConfig(), cp.Name)
			if err != nil {
				resp.Error = true
				resp.ErrorMsg = err.Error()
			}

		case "transport-signal-release":
			// The pass hands _dns.<name> over to the operator: it drops its
			// record of what it stored there, and returns the state after.
			resp.TransportSignal, resp.Msg, err = transportSignalRelease(conf.transportSignalConfig(), cp.Name)
			if err != nil {
				resp.Error = true
				resp.ErrorMsg = err.Error()
			}

		case "status":
			lgApi.Debug("config status inquiry")
			resp.Listeners = conf.Listeners
			resp.AuthEngine = conf.AuthEngine
			resp.ApiServer = conf.ApiServer
			resp.Identities = conf.transportSignalConfig().Service.Identities
			resp.DBFile = reportedDBFile(openedDBFile(conf))
			resp.ServerErrors = conf.Internal.ServerErrors.List()
			resp.Do53QueriesRefused = conf.Internal.do53QueriesRefused.Load()
			// Every daemon that carries an IMR — tdns-imr itself or the
			// embedded resolver in tdns-auth/tdns-agent — reports its state.
			resp.Imr = Globals.ImrEngine.StatusReport()
			resp.Proc = CollectProcStatus()
			resp.Access = conf.apiAccessStatus().withoutComments()
			fillApiTCPStatus(&resp)
			health := "Configuration is ok"
			if len(resp.ServerErrors) > 0 {
				health = fmt.Sprintf("DEGRADED: %d active error(s)", len(resp.ServerErrors))
			}
			resp.Msg = fmt.Sprintf("%s: %s, boot time: %s, last config reload: %s",
				Globals.App.Name, health, Globals.App.ServerBootTime.Format(TimeLayout), Globals.App.ServerConfigTime.Format(TimeLayout))

		case "identity":
			// Which daemon this is: the ConfigFile every reply carries, and
			// nothing else to compute. tdns-ncli asks before it uses a local
			// admin socket, which another daemon could hold.
			resp.Msg = Globals.App.Name

		default:
			resp.ErrorMsg = fmt.Sprintf("Unknown config command: %s", cp.Command)
			resp.Error = true
		}

		// Every reply says which daemon gave it: its config file, absolute
		// from its own working directory. A client on its host checks that
		// the daemon it reached (for a reload, the one that reloaded) is the
		// one whose config it means.
		if cfg := conf.Internal.CfgFile; cfg != "" {
			resp.ConfigFile = absConfigFile(cfg)
		}

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(resp)
	}
}

func APIdelegation(delsyncq chan DelegationSyncRequest) func(w http.ResponseWriter, r *http.Request) {
	return func(w http.ResponseWriter, r *http.Request) {

		decoder := json.NewDecoder(r.Body)
		var dp DelegationPost
		err := decoder.Decode(&dp)
		if err != nil {
			lgApi.Warn("error decoding delegation post", "err", err)
		}

		// The delegation-sync log is not about one zone: the parent is an
		// optional filter, so it is answered before the zone lookup below.
		if dp.Command == "sync-log" {
			resp := DelegationResponse{Time: time.Now(), Zone: dp.Zone}
			resp.SyncLog, resp.ErrorMsg = delegationSyncLogReport(dp)
			resp.Error = resp.ErrorMsg != ""
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(resp)
			return
		}

		dp.Zone = dns.Fqdn(dp.Zone)
		lgApi.Debug("received /delegation request", "cmd", dp.Command, "from", r.RemoteAddr)

		resp := DelegationResponse{
			Time: time.Now(),
			Zone: dp.Zone,
		}

		zd, exist := Zones.Get(dp.Zone)
		defer func() {
			// status and sync answer with what the delegation syncher
			// found, after the hold (appAnswerRefusal).
			if err := appAnswerRefusal(AppClientOf(r.Context()), dp.Zone, zd, false); err != nil {
				resp = DelegationResponse{Time: resp.Time, Zone: resp.Zone, Error: true, ErrorMsg: err.Error()}
			}
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(resp)
		}()

		if err := appZoneRefusal(AppClientOf(r.Context()), dp.Zone, zd); err != nil {
			resp.Error = true
			resp.ErrorMsg = err.Error()
			return
		}
		if !exist {
			msg := fmt.Sprintf("Zone \"%s\" is unknown.", dp.Zone)
			lgApi.Warn("unknown zone", "zone", dp.Zone)
			resp.Error = true
			resp.ErrorMsg = msg
			return
		}
		respch := make(chan DelegationSyncStatus, 1)

		syncreq := DelegationSyncRequest{
			ZoneName: dp.Zone,
			ZoneData: zd,
			Response: respch,
		}
		var syncstate DelegationSyncStatus

		switch dp.Command {
		// Find out whether delegation is in sync or not and report on details
		case "status":
			if delsyncq == nil {
				resp.Error = true
				resp.ErrorMsg = "delegation sync not available"
				return
			}
			lgApi.Debug("delegation status inquiry", "zone", dp.Zone)
			syncreq.Command = "DELEGATION-STATUS"

			delsyncq <- syncreq

			select {
			case syncstate = <-respch:
				syncstate.ToStrings()
				resp.SyncStatus = syncstate
			case <-time.After(4 * time.Second):
				resp.Error = true
				resp.ErrorMsg = "timeout waiting for delegation status response"
			}

		// Find out whether delegation is in sync or not and if not then fix it
		case "sync":
			if delsyncq == nil {
				resp.Error = true
				resp.ErrorMsg = "delegation sync not available"
				return
			}
			lgApi.Info("checking and syncing delegation data", "zone", dp.Zone)
			syncreq.Command = "EXPLICIT-SYNC-DELEGATION"

			// An application client's sync is queued under appZoneHold,
			// without blocking, and its answer awaited with the hold
			// released: the delegation syncher does the sync on zd, and is
			// never waited for under templateApplyMu. A full queue is
			// refused rather than waited for there. The request carries
			// the client, so that the syncher checks the zone again
			// right before it sends to the parent (appSyncRecheck).
			if app := AppClientOf(r.Context()); app == "" {
				delsyncq <- syncreq
			} else {
				syncreq.AppClient = app
				unlock, err := appZoneHold(app, dp.Zone, zd)
				if err != nil {
					resp.Error = true
					resp.ErrorMsg = err.Error()
					return
				}
				select {
				case delsyncq <- syncreq:
					unlock()
				default:
					unlock()
					resp.Error = true
					resp.ErrorMsg = fmt.Sprintf("zone %s: the delegation sync queue is full; nothing queued, ask again", dp.Zone)
					return
				}
			}

			select {
			case syncstate = <-respch:
				syncstate.ToStrings()
				resp.SyncStatus = syncstate
				lgApi.Debug("received delegation sync response", "zone", dp.Zone, "msg", syncstate.Msg)
			case <-time.After(4 * time.Second):
				resp.Error = true
				resp.ErrorMsg = "Timeout waiting for delegation sync response"
			}

		case "export":
			lgApi.Info("delegation data export", "zone", dp.Zone, "outfile", dp.Outfile)
			if dp.Outfile == "" {
				resp.Error = true
				resp.ErrorMsg = "export requires outfile parameter"
				return
			}
			if zd.DelegationBackend == nil {
				resp.Error = true
				resp.ErrorMsg = fmt.Sprintf("zone %s has no delegation backend configured", dp.Zone)
				return
			}
			err := ExportDelegationData(zd.DelegationBackend, dp.Zone, dp.Outfile, zd.UpdatePolicy.Child.TTL)
			if err != nil {
				resp.Error = true
				resp.ErrorMsg = fmt.Sprintf("export failed: %v", err)
				return
			}
			resp.Msg = fmt.Sprintf("Delegation data for %s exported to %s", dp.Zone, dp.Outfile)

		default:
			resp.ErrorMsg = fmt.Sprintf("Unknown delegation command: %s", dp.Command)
			resp.Error = true
		}
	}
}

func APIdebug(conf *Config) func(w http.ResponseWriter, r *http.Request) {
	return func(w http.ResponseWriter, r *http.Request) {

		resp := DebugResponse{
			Status: "ok", // only status we know, so far
			Msg:    "We're happy, but send more cookies",
		}

		defer func() {
			w.Header().Set("Content-Type", "application/json")
			err := json.NewEncoder(w).Encode(resp)
			if err != nil {
				lgApi.Error("json encoder failed", "err", err)
			}
		}()

		decoder := json.NewDecoder(r.Body)
		var dp DebugPost
		err := decoder.Decode(&dp)
		if err != nil {
			lgApi.Warn("error decoding debug post", "err", err)
		}

		lgApi.Debug("received /debug request", "cmd", dp.Command, "from", r.RemoteAddr)

		switch dp.Command {
		case "rrset":
			lgApi.Debug("debug rrset inquiry")
			if zd, ok := Zones.Get(dp.Zone); ok {
				//			        idx, _ := zd.OwnerIndex.Get(dp.Qname)
				//				if owner := &zd.Owners[idx]; owner != nil {
				owner, err := zd.GetOwner(dp.Qname)
				if err != nil {
					resp.Error = true
					resp.ErrorMsg = err.Error()
				}

				if rrset, ok := owner.RRtypes.Get(dp.Qtype); ok {
					resp.RRset = rrset
				}
				lgApi.Debug("debug rrset owner", "owner", owner)
			} else {
				resp.Msg = fmt.Sprintf("Zone %s is unknown", dp.Zone)
			}

		case "validate-rrset":
			lgApi.Debug("debug validate-rrset")
			if zd, ok := Zones.Get(dp.Zone); ok {

				rrset, valid, err := zd.LookupAndValidateRRset(dp.Qname, dp.Qtype, true)
				if err != nil {
					resp.Error = true
					resp.ErrorMsg = err.Error()
				} else if rrset == nil {
					resp.Msg = fmt.Sprintf("Found no RRset for %s %s", dp.Qname, dns.TypeToString[dp.Qtype])
				} else {
					resp.Msg = fmt.Sprintf("Found %s %s RRset (validated: %v)", dp.Qname, dns.TypeToString[dp.Qtype], valid)
					for _, rr := range rrset.RRs {
						resp.Msg += fmt.Sprintf("\n%s", rr.String())
					}
				}
			} else {
				resp.Msg = fmt.Sprintf("Zone %s is unknown", dp.Zone)
			}

		case "lav":
			lgApi.Debug("debug lookup-and-validate inquiry")
			zd := FindZone(dp.Qname)
			if zd == nil {
				resp.ErrorMsg = fmt.Sprintf("Did not find a known zone for qname %s",
					dp.Qname)
				resp.Error = true
			} else {
				// tmp, err := zd.LookupRRset(dp.Qname, dp.Qtype, dp.Verbose)
				rrset, valid, err := zd.LookupAndValidateRRset(dp.Qname, dp.Qtype, dp.Verbose)
				if err != nil {
					resp.Error = true
					resp.ErrorMsg = err.Error()
				} else {
					if rrset != nil {
						resp.RRset = *rrset
						resp.Validated = valid
					}
				}
			}

		case "show-ta":
			lgApi.Debug("debug show-ta")
			resp.Msg = fmt.Sprintf("TAStore: %v", cache.DnskeyCache.Map.Keys())
			cdrs := []cache.CachedDnskeyRRset{}
			for _, taname := range cache.DnskeyCache.Map.Keys() {
				cdr, ok := cache.DnskeyCache.Map.Get(taname)
				if !ok {
					continue
				}
				cdrs = append(cdrs, cdr)
			}
			resp.TrustedDnskeys = cdrs

		case "show-rrsetcache":
			lgApi.Debug("debug show-rrsetcache")
			// Nil until InitImrEngine has built the resolver: a priming that fails
			// leaves it so while the engine retries.
			if conf.Internal.RRsetCache == nil {
				resp.Error = true
				resp.ErrorMsg = "the resolver is not running: it has no cache"
				break
			}
			resp.Msg = fmt.Sprintf("RRsetCache: %v", conf.Internal.RRsetCache.RRsets.Keys())
			rrsets := []cache.CachedRRset{}
			for _, rrsetkey := range conf.Internal.RRsetCache.RRsets.Keys() {
				rrset, ok := conf.Internal.RRsetCache.RRsets.Get(rrsetkey)
				if !ok {
					continue
				}
				rrsets = append(rrsets, rrset)
			}
			resp.CachedRRsets = rrsets

		case "zone-txlog":
			if zd, ok := Zones.Get(dp.Zone); ok {
				pc := zd.pendingChanges()
				resp.ZoneTxlog = pendingChangesView(pc)
				resp.Msg = FormatPendingChanges(pc)
			} else {
				resp.Error = true
				resp.ErrorMsg = fmt.Sprintf("zone %s is unknown", dp.Zone)
			}

		default:
			resp.ErrorMsg = fmt.Sprintf("Unknown command: %s", dp.Command)
			resp.Error = true
		}
	}
}

func APIscanner(conf *Config, app *AppDetails, scannerq chan ScanRequest, kdb *KeyDB) func(w http.ResponseWriter, r *http.Request) {
	return func(w http.ResponseWriter, r *http.Request) {

		resp := ScannerResponse{
			AppName: app.Name,
			Time:    time.Now(),
		}

		decoder := json.NewDecoder(r.Body)
		var sp ScannerPost
		err := decoder.Decode(&sp)
		if err != nil {
			lgApi.Warn("error decoding scanner post", "err", err)
			resp.Error = true
			resp.ErrorMsg = fmt.Sprintf("Error decoding scanner post: %v", err)
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(resp)
			return
		}

		lgApi.Debug("received /scanner request", "cmd", sp.Command, "from", r.RemoteAddr)

		sp.Command = strings.ToUpper(sp.Command)

		switch sp.Command {
		case "SCAN":
			lgApi.Debug("processing scan request", "tuples", len(sp.ScanTuples))

			// Generate job ID
			jobID, err := GenerateJobID()
			if err != nil {
				lgApi.Error("failed to generate job ID", "error", err)
				resp.Error = true
				resp.ErrorMsg = fmt.Sprintf("failed to generate job ID: %v", err)
				w.Header().Set("Content-Type", "application/json")
				json.NewEncoder(w).Encode(resp)
				return
			}

			// Send request to scanner queue (non-blocking)
			select {
			case scannerq <- ScanRequest{
				Cmd:        sp.Command,
				ParentZone: sp.ParentZone,
				ScanZones:  sp.ScanZones,
				ScanType:   sp.ScanType,
				ScanTuples: sp.ScanTuples,
				JobID:      jobID,
			}:
				// Request queued successfully
				resp.Status = "queued"
				resp.JobID = jobID
				resp.Msg = fmt.Sprintf("Scan request queued with job ID: %s", jobID)
				lgApi.Info("scan request queued", "jobID", jobID)
			default:
				// Queue is full
				resp.Error = true
				resp.ErrorMsg = "Scanner queue is full, please try again later"
			}

		case "status":
			// General status (job status is handled by separate endpoint)
			lgApi.Debug("scanner status inquiry")
			resp.Msg = fmt.Sprintf("%s: Configuration is ok, boot time: %s, last config reload: %s",
				Globals.App.Name, Globals.App.ServerBootTime.Format(TimeLayout), Globals.App.ServerConfigTime.Format(TimeLayout))

		default:
			resp.ErrorMsg = fmt.Sprintf("Unknown scanner command: %s", sp.Command)
			resp.Error = true
		}

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(resp)
	}
}

// Stolen from labstuff:apihandler_funcs.go
func ShowAPI(rtr *mux.Router) ([]string, error) {
	// resp := []string{fmt.Sprintf("API provided by %s listening on: %s\n",
	//	Globals.App.Name, address)}
	var resp []string

	walker := func(route *mux.Route, router *mux.Router, ancestors []*mux.Route) error {
		path, err := route.GetPathTemplate()
		if err != nil {
			// Skip routes without path templates (e.g., middleware routes)
			return nil
		}
		methods, err := route.GetMethods()
		if err != nil {
			// Skip routes without methods (e.g., subrouters, middleware)
			return nil
		}
		for _, m := range methods {
			resp = append(resp, fmt.Sprintf("%-6s %s", m, path))
		}
		return nil
	}

	if err := rtr.Walk(walker); err != nil {
		lgApi.Error("walking routes failed", "err", err)
		return nil, err
	}
	//	response := ApiResponse{
	//		Status: 101,
	//		Data:   resp,
	//	}
	return resp, nil
}

// deepCopyScanJobStatus creates a deep copy of a ScanJobStatus to avoid race conditions
// during JSON encoding. All exported fields are copied, including nested slices and pointers.
func deepCopyScanJobStatus(src *ScanJobStatus) *ScanJobStatus {
	if src == nil {
		return nil
	}

	dst := &ScanJobStatus{
		JobID:           src.JobID,
		Status:          src.Status,
		CreatedAt:       src.CreatedAt,
		TotalTuples:     src.TotalTuples,
		ProcessedTuples: src.ProcessedTuples,
		Error:           src.Error,
		ErrorMsg:        src.ErrorMsg,
	}

	// Deep copy time pointers
	if src.StartedAt != nil {
		startedAtCopy := *src.StartedAt
		dst.StartedAt = &startedAtCopy
	}
	if src.CompletedAt != nil {
		completedAtCopy := *src.CompletedAt
		dst.CompletedAt = &completedAtCopy
	}

	// Deep copy Responses slice
	if src.Responses != nil {
		dst.Responses = make([]ScanTupleResponse, len(src.Responses))
		for i, resp := range src.Responses {
			dst.Responses[i] = deepCopyScanTupleResponse(resp)
		}
	}

	return dst
}

// deepCopyScanTupleResponse creates a deep copy of a ScanTupleResponse
func deepCopyScanTupleResponse(src ScanTupleResponse) ScanTupleResponse {
	dst := ScanTupleResponse{
		Qname:       src.Qname,
		ScanType:    src.ScanType,
		DataChanged: src.DataChanged,
		AllNSInSync: src.AllNSInSync,
		Error:       src.Error,
		ErrorMsg:    src.ErrorMsg,

		Validation:       src.Validation,
		ValidationReason: src.ValidationReason,
	}

	// Deep copy Options slice
	if src.Options != nil {
		dst.Options = make([]string, len(src.Options))
		copy(dst.Options, src.Options)
	}

	// Deep copy NewData (CurrentScanDataJSON)
	dst.NewData = deepCopyCurrentScanDataJSON(src.NewData)

	return dst
}

// deepCopyCurrentScanDataJSON creates a deep copy of CurrentScanDataJSON
func deepCopyCurrentScanDataJSON(src CurrentScanDataJSON) CurrentScanDataJSON {
	dst := CurrentScanDataJSON{}

	// Deep copy RRsetString pointers
	if src.RRset != nil {
		dst.RRset = deepCopyRRsetString(src.RRset)
	}
	if src.CDS != nil {
		dst.CDS = deepCopyRRsetString(src.CDS)
	}
	if src.CSYNC != nil {
		dst.CSYNC = deepCopyRRsetString(src.CSYNC)
	}
	if src.DNSKEY != nil {
		dst.DNSKEY = deepCopyRRsetString(src.DNSKEY)
	}

	return dst
}

// deepCopyRRsetString creates a deep copy of RRsetString
func deepCopyRRsetString(src *core.RRsetString) *core.RRsetString {
	if src == nil {
		return nil
	}

	dst := &core.RRsetString{
		Name:   src.Name,
		RRtype: src.RRtype,
	}

	// Deep copy RRs slice
	if src.RRs != nil {
		dst.RRs = make([]string, len(src.RRs))
		copy(dst.RRs, src.RRs)
	}

	// Deep copy RRSIGs slice
	if src.RRSIGs != nil {
		dst.RRSIGs = make([]string, len(src.RRSIGs))
		copy(dst.RRSIGs, src.RRSIGs)
	}

	return dst
}

// APIscannerStatus handles GET requests for scan job status
func APIscannerStatus(conf *Config) func(w http.ResponseWriter, r *http.Request) {
	return func(w http.ResponseWriter, r *http.Request) {
		jobID := r.URL.Query().Get("job_id")

		// Bound once: the handler must work on one Scanner throughout, not
		// re-read the pointer between the nil check and each use.
		scanner := conf.Internal.GetScanner()
		if scanner == nil {
			http.Error(w, "Scanner not initialized", http.StatusServiceUnavailable)
			return
		}

		scanner.JobsMutex.RLock()

		if jobID == "" {
			// Return all jobs - create deep copies to avoid race conditions during encoding
			lgApi.Debug("listing all scanner jobs")
			jobs := make([]*ScanJobStatus, 0, len(scanner.Jobs))
			for _, job := range scanner.Jobs {
				jobs = append(jobs, deepCopyScanJobStatus(job))
			}
			scanner.JobsMutex.RUnlock()
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(jobs)
			return
		}

		// Return specific job - create deep copy to avoid race conditions during encoding
		lgApi.Debug("job status inquiry", "jobID", jobID)
		job, exists := scanner.Jobs[jobID]

		if !exists {
			scanner.JobsMutex.RUnlock()
			lgApi.Warn("scan job not found", "jobID", jobID)
			http.Error(w, "Scan job not found", http.StatusNotFound)
			return
		}

		job = deepCopyScanJobStatus(job)
		scanner.JobsMutex.RUnlock()

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(job)
	}
}

// APIscannerDelete handles DELETE requests for scan job deletion
func APIscannerDelete(conf *Config) func(w http.ResponseWriter, r *http.Request) {
	return func(w http.ResponseWriter, r *http.Request) {
		jobID := r.URL.Query().Get("job_id")
		deleteAll := r.URL.Query().Get("all") == "true"

		scanner := conf.Internal.GetScanner()
		if scanner == nil {
			http.Error(w, "Scanner not initialized", http.StatusServiceUnavailable)
			return
		}

		scanner.JobsMutex.Lock()
		defer scanner.JobsMutex.Unlock()

		resp := ScannerResponse{
			AppName: Globals.App.Name,
			Time:    time.Now(),
		}

		if deleteAll {
			// Delete all jobs
			count := len(scanner.Jobs)
			scanner.Jobs = make(map[string]*ScanJobStatus)
			lgApi.Info("deleted all scanner jobs", "count", count)
			resp.Msg = fmt.Sprintf("Deleted all %d jobs", count)
			resp.Status = "success"
		} else if jobID != "" {
			// Delete specific job
			_, exists := scanner.Jobs[jobID]
			if !exists {
				lgApi.Warn("scan job not found for deletion", "jobID", jobID)
				http.Error(w, "Scan job not found", http.StatusNotFound)
				return
			}
			delete(scanner.Jobs, jobID)
			lgApi.Info("deleted scanner job", "jobID", jobID)
			resp.Msg = fmt.Sprintf("Deleted job %s", jobID)
			resp.Status = "success"
		} else {
			resp.Error = true
			resp.ErrorMsg = "Either job_id or all=true must be specified"
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			json.NewEncoder(w).Encode(resp)
			return
		}

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(resp)
	}
}

// openedDBFile is the path the keystore was opened from, as NewKeyDB
// recorded it: db.file after the trimming and cleaning InitializeKeyDB does
// (" agent2.db " opens agent2.db), not as written. "" when no keystore file
// is open (none configured, or one in memory).
func openedDBFile(conf *Config) string {
	if conf.Internal.KeyDB == nil {
		return ""
	}
	return conf.Internal.KeyDB.DBFile
}

// reportedDBFile is the keystore path `config status` reports: absolute, as
// the daemon resolved it. A relative db.file (agent2.db) is relative to the
// daemon's working directory, and a CLI that opens the reported path to sign
// an update (zone update create) would resolve it against its own. Empty
// stays empty: filepath.Abs("") is the working directory, not "no keystore".
//
// A relative path the daemon cannot resolve (filepath.Abs fails when there is
// no working directory to read) is reported as none, not as written: the CLI
// would resolve it against its own directory. With none reported, a named
// instance's CLI falls back to its own db.file, with a warning.
func reportedDBFile(f string) string {
	if f == "" {
		return ""
	}
	abs, err := filepath.Abs(f)
	if err != nil {
		return ""
	}
	return abs
}
