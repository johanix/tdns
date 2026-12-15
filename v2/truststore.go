/*
 * Copyright (c) 2024 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */
package tdns

import (
	"database/sql"
	"fmt"
	"os"
	"time"

	_ "github.com/mattn/go-sqlite3"
	"github.com/miekg/dns"
	"github.com/spf13/viper"
	"gopkg.in/yaml.v3"

	// "github.com/gookit/goutil/dump"
	cache "github.com/johanix/tdns/v2/cache"
)

// XXX: These should die
type TAtmp map[string]TmpAnchor

type TmpAnchor struct {
	Name   string
	Dnskey string
}

type Sig0tmp map[string]TmpSig0Key

type TmpSig0Key struct {
	Name string
	Key  string
}

func (kdb *KeyDB) Sig0TrustMgmt(tx *Tx, tp TruststorePost) (*TruststoreResponse, error) {

	const (
		// last_inception is carried over, not reset: REPLACE deletes the old
		// row and inserts a new one, so every column it does not name goes
		// back to its default, and a replay memory that a re-upload of the
		// same key could clear would let a captured UPDATE be replayed after
		// it (draft-ietf-dnsop-delegation-mgmt-via-ddns-03 §"Replay"). The
		// later of tp.LastInception (the inception of the UPDATE that is
		// storing this key, which the receiver accepted) and the old row's
		// value is kept: a queued KEY update applied after a newer UPDATE
		// was accepted must not lower the floor that newer one set. A new
		// row gets tp.LastInception. The VALUES are evaluated before the
		// REPLACE removes the old row. Plain MAX is serial-number order for
		// these values (seconds since 1970 in 32 bits) until 2106.
		//
		// method, replaces_others and known_since are the new row's own: a
		// key stored again is a new decision about it, and they say how that
		// decision was reached (§"Bootstrapping the Child's Key").
		addkeysql = `
INSERT OR REPLACE INTO Sig0TrustStore (zonename, keyid, validated, dnssecvalidated, trusted, source, keyrr, last_inception, method, replaces_others, known_since) VALUES (?, ?, ?, ?, ?, ?, ?,
 MAX(?, COALESCE((SELECT last_inception FROM Sig0TrustStore WHERE zonename=? AND keyid=?), 0)), ?, ?, ?)`
		// IGNORE, not REPLACE, and only for src=dns. A discovered key is
		// recorded with trusted=0, so REPLACE could DEMOTE a row that
		// verification had just promoted: two concurrent first updates from
		// the same child, the first one's verification commits trusted=1, and
		// the second one's REPLACE puts it back to 0 and starts a second
		// verification of a key that was already trusted. Every other src is
		// an operator or a child ASSERTING a key, where replacing is the
		// intent; discovery only ever means "this exists, look at it", which
		// an existing row already says.
		adddiscoveredkeysql = `
INSERT OR IGNORE INTO Sig0TrustStore (zonename, keyid, validated, dnssecvalidated, trusted, source, keyrr, known_since) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
		getallchildsig0keyssql = `
SELECT zonename, keyid, validated, dnssecvalidated, trusted, source, keyrr, validation_failed, validation_error, last_inception, method FROM Sig0TrustStore`
		getonechildsig0keyssql = `
SELECT zonename, keyid, validated, dnssecvalidated, trusted, source, keyrr FROM Sig0TrustStore WHERE zonename=? AND keyid=?`
		childsig0keyupdatetrustsql = `
UPDATE Sig0TrustStore SET trusted=? WHERE zonename=? AND keyid=?`
		childsig0keyfailedsql = `
UPDATE Sig0TrustStore SET validation_failed=1, validation_error=?, validation_failed_at=? WHERE zonename=? AND keyid=? AND trusted=0`
		deleteSig0KeySql = `
DELETE FROM Sig0TrustStore WHERE zonename=? AND keyid=?`
	)

	var localtx = false
	var err error

	// A key id is a 16-bit key tag, and the subcommands below narrow it to
	// one. Out of range it would name some other key (65537 is not key 1),
	// so it is refused, for every subcommand alike.
	if _, kerr := truststoreKeyid(tp.Keyid); kerr != nil {
		err = fmt.Errorf("SIG(0) key %s: %w", tp.Keyname, kerr)
		return &TruststoreResponse{Time: time.Now(), Error: true, ErrorMsg: err.Error()}, err
	}

	if tx == nil {
		tx, err = kdb.Begin("Sig0TrustMgmt")
		if err != nil {
			return nil, err
		}
		localtx = true
	}
	defer func() {
		if localtx {
			if err != nil {
				tx.Rollback()
			} else {
				tx.Commit()
			}
		}
	}()

	var resp = TruststoreResponse{
		Time: time.Now(),
	}
	var res sql.Result

	switch tp.SubCommand {
	case "list":

		rows, err := tx.Query(getallchildsig0keyssql)
		if err != nil {
			return nil, fmt.Errorf("error from kdb.Query(%s): %v", getallchildsig0keyssql, err)
		}
		defer rows.Close()

		var keyname, keyrrstr, source, validationError, method string
		var keyid int
		var validated, dnssecvalidated, trusted, validationFailed bool
		var lastInception int64

		tmp2 := map[string]Sig0Key{}
		for rows.Next() {
			err := rows.Scan(&keyname, &keyid, &validated, &dnssecvalidated, &trusted, &source, &keyrrstr, &validationFailed, &validationError, &lastInception, &method)
			if err != nil {
				return nil, fmt.Errorf("error from rows.Scan(): %v", err)
			}
			mapkey := fmt.Sprintf("%s::%d", keyname, keyid)
			tmp2[mapkey] = Sig0Key{
				Name:             keyname,
				Keyid:            uint16(keyid),
				Validated:        validated,
				DnssecValidated:  dnssecvalidated,
				Trusted:          trusted,
				Source:           source,
				Keystr:           keyrrstr,
				ValidationFailed: validationFailed,
				ValidationError:  validationError,
				LastInception:    uint32(lastInception),
				Method:           method,
			}
		}
		resp.ChildSig0keys = tmp2
		resp.Msg = "Here are all the child SIG(0) keys that we know"

	case "add":
		// The keyrr column holds RR text that is displayed and re-parsed later,
		// so it must hold the record and nothing else. A KEY read out of a
		// dnssec-keygen .key file arrives with four ";" comment lines above it,
		// and every path below stores tp.KeyRR verbatim -- so without this the
		// comment header is what "truststore list" shows. Same defect the
		// keystore had via the manifest reader; fixed here at the storage
		// boundary so it covers file, keystore and child-update alike.
		//
		// Narrowed to KEY, not "DNSKEY or KEY": LoadSig0ChildKeys reads this
		// table back through a *dns.KEY assertion and silently skips anything
		// else, so a DNSKEY accepted here would vanish from the runtime cache
		// with nothing logged at either end.
		//
		// src=dns supplies no key (it schedules a fetch), hence the guard.
		if tp.KeyRR != "" {
			canon, cerr := canonicalSig0KeyRR(tp.KeyRR)
			if cerr != nil {
				err = fmt.Errorf("SIG(0) key for %s keyid %d: %v", tp.Keyname, tp.Keyid, cerr)
				resp.Error = true
				resp.ErrorMsg = err.Error()
				return &resp, err
			}
			tp.KeyRR = canon

			// A key its child retired stays retired, whoever asks for it
			// back (truststore_tombstone.go).
			if err = refuseTombstonedSig0Key(tx, tp.Keyname, tp.KeyRR); err != nil {
				lgSigner.Warn("refusing to add a SIG(0) key its child retired",
					"zone", tp.Keyname, "keyid", tp.Keyid, "src", tp.Src, "err", err)
				resp.Error = true
				resp.ErrorMsg = err.Error()
				return &resp, err
			}
		}

		// 1. If src=file and key is supplied then add it (but as untrusted)
		// 2. If src=dns, record the key the parent found (untrusted) so the
		//    verification that can promote it has a row to promote; with no
		//    key supplied it is still only a request to go and fetch one.
		if tp.Src == "file" {
			_, err = tx.Exec(addkeysql, tp.Keyname, tp.Keyid, false, false, false, tp.Src, tp.KeyRR, 0, tp.Keyname, tp.Keyid,
				"", false, 0)
			if err != nil {
				lgSigner.Error("failed to add SIG(0) key to TrustStore", "err", err)
				resp.Error = true
				resp.ErrorMsg = err.Error()
			} else {
				resp.Msg = fmt.Sprintf("Zone %s: SIG(0) key with keyid %d added (not yet trusted)", tp.Keyname, tp.Keyid)
			}
		} else if tp.Src == "keystore" {
			_, err = tx.Exec(addkeysql, tp.Keyname, tp.Keyid, true, false, true, tp.Src, tp.KeyRR, 0, tp.Keyname, tp.Keyid,
				sig0MethodKeystore, false, 0)
			if err != nil {
				lgSigner.Error("failed to add SIG(0) key to TrustStore from keystore", "err", err)
				resp.Error = true
				resp.ErrorMsg = err.Error()
			} else {
				resp.Msg = fmt.Sprintf("Zone %s: SIG(0) key with keyid %d imported from KeyStore to TrustStore", tp.Keyname, tp.Keyid)
			}
		} else if tp.Src == "child-update" {
			// A key the child's trusted key adds is trusted at once: the -03
			// rollover, or the first half of a two-step roll
			// (§"Rolling the SIG(0) Key and Re-bootstrapping"). Any other is
			// a bootstrap UPDATE's key: known, queued for validation, and
			// counted against the parent zone's bound on known keys, which
			// evicts the oldest rather than refuse this one (§"Denial of
			// Service").
			method, knownSince := "", time.Now().Unix()
			replacesOthers := tp.ReplacesOthers
			if tp.Trusted {
				method, replacesOthers = sig0MethodRollover, false
			} else if tp.KnownKeysMax > 0 {
				if _, err = kdb.evictOldestKnownChildKeys(tx, tp.ParentZone, tp.KnownKeysMax, tp.Keyname, uint16(tp.Keyid)); err != nil {
					lgSigner.Error("failed to make room for a known child SIG(0) key", "zone", tp.Keyname, "keyid", tp.Keyid, "err", err)
					resp.Error = true
					resp.ErrorMsg = err.Error()
					return &resp, err
				}
			}
			_, err = tx.Exec(addkeysql, tp.Keyname, tp.Keyid, tp.Validated, tp.DnssecValidated, tp.Trusted, tp.Src, tp.KeyRR,
				int64(tp.LastInception), tp.Keyname, tp.Keyid, method, replacesOthers, knownSince)
			if err != nil {
				lgSigner.Error("failed to add SIG(0) key to TrustStore from child-update", "err", err)
				resp.Error = true
				resp.ErrorMsg = err.Error()
			} else {
				resp.Msg = fmt.Sprintf("Zone %s: SIG(0) key with keyid %d (trusted=%v) added to TrustStore on child request",
					tp.Keyname, tp.Keyid, tp.Trusted)
			}
		} else if tp.Src == "dns" {
			// A key the parent found in DNS for itself, recorded so the
			// verification that can promote it has a row to promote.
			//
			// This used to store nothing at all -- "to be fetched via DNS (not
			// yet done)" -- which is half of why a discovered key could never
			// become trusted: no row, so nothing for the verifier to update,
			// so the child was refused forever (#574).
			//
			// The KeyRR guard is the original intent of the branch, kept: a
			// caller that names a key without supplying it is asking for a
			// fetch, and there is nothing to write yet.
			if tp.KeyRR == "" {
				resp.Msg = fmt.Sprintf("Zone %s: SIG(0) key to be fetched via DNS (no key supplied)", tp.Keyname)
			} else {
				// trusted=false, always, whatever the caller said.
				//
				// APItruststore decodes client JSON straight into a
				// TruststorePost and hands it here, so every field below is
				// attacker-chosen on that path. An authenticated client could
				// POST src=dns with trusted=true and get a trusted row for any
				// child name -- no DNS lookup, no verification, and from then
				// on ApproveChildUpdate accepts that key's signature on
				// delegation data.
				//
				// Discovery is not verification, which is what this branch is
				// for: it records that a key EXISTS so the verifier has a row
				// to promote. Promotion follows a validation method that has
				// actually validated the key (promoteChildKey), or an
				// operator's decision. So the one field that confers authority
				// is not the caller's to set here.
				//
				// The validated/dnssecvalidated columns stay as passed. They
				// confer nothing on an untrusted row, and the promotion
				// overwrites both before anything reads them for a decision.
				if tp.Trusted {
					lgSigner.Warn("refusing a client-supplied trusted flag on a DNS-discovered"+
						" SIG(0) key; it is recorded untrusted and must be verified",
						"zone", tp.Keyname, "keyid", tp.Keyid)
				}
				res, xerr := tx.Exec(adddiscoveredkeysql, tp.Keyname, tp.Keyid, tp.Validated, tp.DnssecValidated, false, tp.Src, tp.KeyRR, time.Now().Unix())
				err = xerr
				if err != nil {
					lgSigner.Error("failed to add SIG(0) key to TrustStore from DNS", "err", err)
					resp.Error = true
					resp.ErrorMsg = err.Error()
				} else if n, aerr := res.RowsAffected(); aerr == nil && n == 0 {
					// The row was already there, so this discovery is not news
					// and must not start a second verification of it.
					resp.Existed = true
					resp.Msg = fmt.Sprintf("Zone %s: SIG(0) key with keyid %d found in DNS was already in the TrustStore",
						tp.Keyname, tp.Keyid)
				} else {
					// What was STORED, which on this branch is always untrusted.
					// Echoing tp.Trusted told a caller who asked for trusted=true
					// that it got it, on the one field this branch overrides.
					resp.Msg = fmt.Sprintf("Zone %s: SIG(0) key with keyid %d found in DNS added to TrustStore (trusted=false; verification decides)",
						tp.Keyname, tp.Keyid)
				}
			}
		}

		// Must also delete from the cache
		kdb.dropSig0CacheEntry(tx, fmt.Sprintf("%s::%d", tp.Keyname, tp.Keyid))

	case "delete":

		// dump.P(tp)
		// 1. Find key, if not --> error
		row := tx.QueryRow(getonechildsig0keyssql, tp.Keyname, tp.Keyid)

		var zone, keyrr, source string
		var keyid int
		var trusted, validated, dnssecvalidated bool

		serr := row.Scan(&zone, &keyid, &validated, &dnssecvalidated, &trusted, &source, &keyrr)
		if serr != nil {
			lgSigner.Error("failed to scan TrustStore key for delete", "err", serr)
			if serr == sql.ErrNoRows {
				resp.Error = true
				resp.ErrorMsg = fmt.Sprintf("key %s (keyid %d) not found", tp.Keyname, tp.Keyid)
				// return &resp, fmt.Errorf("key %s (keyid %d) not found", tp.Keyname, tp.Keyid)
			}
			// return &resp, err
		}

		if keyid != tp.Keyid || zone != tp.Keyname {
			lgSigner.Warn("TrustStore key not found for delete", "keyname", tp.Keyname, "keyid", tp.Keyid)
			resp.Msg = fmt.Sprintf("key %s (keyid %d) not found", tp.Keyname, tp.Keyid)
			// return &resp, nil
		}

		// The child's own trusted UPDATE retiring its key -- zone_updater.go
		// is the caller that deletes with src=child-update -- leaves a
		// tombstone, in this transaction, so that the key cannot be
		// bootstrapped back (truststore_tombstone.go). The stored record is
		// the key being removed; the UPDATE's own record stands in if the
		// stored one does not parse.
		if serr == nil && tp.Src == "child-update" {
			stored, perr := parseSig0KeyRR(keyrr)
			var asked *dns.KEY
			if tp.KeyRR != "" {
				asked, _ = parseSig0KeyRR(tp.KeyRR)
			}
			// The row was found by tag alone. A different key under that tag
			// is not the one the child asked to retire, and deleting it would
			// remove, and tombstone, a key the child may still use. Answered
			// as the missing key it is.
			if perr == nil && asked != nil && !sameSig0Key(stored, asked) {
				err = fmt.Errorf("key %s (keyid %d) not found: the stored key with that keyid is a different key",
					tp.Keyname, tp.Keyid)
				lgSigner.Warn("not deleting a SIG(0) key: the child's UPDATE names a different key under the same keyid",
					"zone", tp.Keyname, "keyid", tp.Keyid)
				resp.Error = true
				resp.ErrorMsg = err.Error()
				return &resp, err
			}
			dead := stored
			if perr != nil {
				dead = asked
			}
			if dead != nil {
				err = tombstoneSig0Key(tx, tp.Keyname, dead, tp.Src)
			} else {
				err = perr
			}
			if err != nil {
				lgSigner.Error("failed to tombstone the SIG(0) key the child deleted; not deleting it",
					"zone", tp.Keyname, "keyid", tp.Keyid, "err", err)
				resp.Error = true
				resp.ErrorMsg = fmt.Sprintf("SIG(0) key %s (keyid %d) not deleted: its tombstone could not be written: %v",
					tp.Keyname, tp.Keyid, err)
				return &resp, err
			}
		}

		res, err = tx.Exec(deleteSig0KeySql, tp.Keyname, tp.Keyid)
		if err != nil {
			lgSigner.Error("failed to delete SIG(0) key from TrustStore", "err", err)
			resp.Error = true
			resp.ErrorMsg = err.Error()
			// return &resp, err
		}

		// Must also delete from the cache
		kdb.dropSig0CacheEntry(tx, fmt.Sprintf("%s::%d", tp.Keyname, tp.Keyid))

		if err == nil {
			rows, _ := res.RowsAffected()
			resp.Msg = fmt.Sprintf("SIG(0) key %s (keyid %d) deleted from TrustStore (%d rows)", tp.Keyname, tp.Keyid, rows)
		}

	case "trust":
		// The operator's trust decision: manual bootstrap
		// (§"Manual Bootstrap"). It promotes the key as a validation would,
		// clearing any recorded automatic failure and applying the DEL ANY
		// KEY of the bootstrap UPDATE that brought it (trustChildKey).
		//
		// A failure is returned, not only reported in resp: the promotion and
		// the deletions it brings are several statements, and a caller that
		// owns tx (APItruststoreWith) must roll back all of them, not commit
		// the ones that went through.
		var rows int64
		rows, err = kdb.trustChildKey(tx, tp.Keyname, uint16(tp.Keyid))
		if err != nil {
			lgSigner.Error("failed to trust SIG(0) key", "err", err)
			resp.Error = true
			resp.ErrorMsg = err.Error()
			return &resp, err
		}
		resp.Msg = fmt.Sprintf("Updated %d rows", rows)

	case "verify":
		// Set the key validated and trusted. The verifier promotes through
		// promoteChildKey itself; this is the same promotion asked for over
		// the API, an operator's decision like "trust", hence manual when no
		// method is named. Unlike "trust" it promotes only a key that is not
		// trusted yet, and under the unsigned method refuses beside a key
		// trusted another way. A failure is returned, as for "trust".
		method := tp.Method
		if method == "" {
			method = sig0MethodManual
		}
		var promoted bool
		promoted, err = kdb.promoteChildKey(tx, tp.Keyname, uint16(tp.Keyid), nil, method, tp.DnssecValidated)
		if err != nil {
			lgSigner.Error("failed to verify SIG(0) key", "err", err)
			resp.Error = true
			resp.ErrorMsg = err.Error()
			return &resp, err
		}
		resp.Msg = fmt.Sprintf("Key %s::%d verified and trusted (method %s): promoted=%v",
			tp.Keyname, tp.Keyid, method, promoted)

	case "validation-failed":
		// The parent's automatic verification of this child key exhausted its
		// attempts (TriggerChildKeyVerification). Recorded on the row so the
		// KeyState inquiry reports KEY_VALIDATION_FAILED(8) rather than
		// "in progress", and the UPDATE-response EDE says KEY-VALIDATION-FAILED
		// -- across a restart. Never marks a trusted key (the WHERE clause):
		// an operator's trust decision outranks an automatic failure.
		//
		// tp.KeyRR, when given, is the key the verification failed to
		// validate, and the row is marked only while it holds that key: one
		// that holds another key under the tag by now is that key's, and the
		// verdict is not about it.
		if tp.KeyRR != "" {
			failedKey, perr := parseSig0KeyRR(tp.KeyRR)
			if perr != nil {
				err = fmt.Errorf("SIG(0) key %s keyid %d: %v", tp.Keyname, tp.Keyid, perr)
				resp.Error = true
				resp.ErrorMsg = err.Error()
				return &resp, err
			}
			holds, herr := childKeyRowHolds(tx, tp.Keyname, uint16(tp.Keyid), failedKey)
			if herr != nil {
				err = herr
				resp.Error = true
				resp.ErrorMsg = err.Error()
				return &resp, err
			}
			if !holds {
				lgSigner.Info("not recording a validation failure: the row holds another key under the same keyid by now, or none",
					"zone", tp.Keyname, "keyid", tp.Keyid)
				resp.Msg = fmt.Sprintf("Key %s::%d: no validation failure recorded, the row no longer holds the key that failed",
					tp.Keyname, tp.Keyid)
				break
			}
		}
		res, err = tx.Exec(childsig0keyfailedsql, tp.ValidationError, time.Now().UTC().Format(time.RFC3339),
			tp.Keyname, tp.Keyid)
		if err != nil {
			lgSigner.Error("failed to record SIG(0) key validation failure", "err", err)
			resp.Error = true
			resp.ErrorMsg = err.Error()
		} else {
			rows, _ := res.RowsAffected()
			resp.Msg = fmt.Sprintf("Key %s::%d: validation failure recorded (%s), updated %d rows",
				tp.Keyname, tp.Keyid, tp.ValidationError, rows)
		}
		// Must also delete from the cache
		kdb.dropSig0CacheEntry(tx, fmt.Sprintf("%s::%d", tp.Keyname, tp.Keyid))

	case "untrust":
		// 1. Find key, if not --> error
		// 2. Set key trusted, if not --> error
		// 3. Return all good, now untrusted
		res, err = tx.Exec(childsig0keyupdatetrustsql, false,
			tp.Keyname, tp.Keyid)
		if err != nil {
			lgSigner.Error("failed to untrust SIG(0) key", "err", err)
			resp.Error = true
			resp.ErrorMsg = err.Error()
		} else {
			rows, _ := res.RowsAffected()
			resp.Msg = fmt.Sprintf("Updated %d rows", rows)
		}
		// Must also delete from the cache
		kdb.dropSig0CacheEntry(tx, fmt.Sprintf("%s::%d", tp.Keyname, tp.Keyid))

	case "tombstone-list":
		ts, lerr := listSig0Tombstones(tx)
		if lerr != nil {
			err = lerr
			resp.Error = true
			resp.ErrorMsg = err.Error()
			return &resp, err
		}
		resp.Sig0Tombstones = ts
		resp.Msg = fmt.Sprintf("%d child SIG(0) keys retired by their child's trusted UPDATE", len(ts))

	case "tombstone-clear":
		// The operator's deliberate undo of a tombstone; nothing else removes
		// one (truststore_tombstone.go). The key itself is not restored: it
		// can be added again like any new key.
		// Keyid 0 is a key tag like any other, so only the name is checked.
		if tp.Keyname == "" {
			err = fmt.Errorf("tombstone-clear needs the child's name")
			resp.Error = true
			resp.ErrorMsg = err.Error()
			return &resp, err
		}
		res, err = tx.Exec(clearSig0TombstoneSql, dns.CanonicalName(tp.Keyname), tp.Keyid)
		if err != nil {
			lgSigner.Error("failed to clear SIG(0) key tombstone", "err", err)
			resp.Error = true
			resp.ErrorMsg = err.Error()
			return &resp, err
		}
		rows, _ := res.RowsAffected()
		if rows == 0 {
			resp.Error = true
			resp.ErrorMsg = fmt.Sprintf("no tombstone for SIG(0) key %s (keyid %d)", tp.Keyname, tp.Keyid)
		} else {
			lgSigner.Info("operator cleared a SIG(0) key tombstone", "zone", tp.Keyname, "keyid", tp.Keyid, "rows", rows)
			resp.Msg = fmt.Sprintf("%d tombstone(s) of SIG(0) keyid %d for %s cleared; the key can be added again",
				rows, tp.Keyid, tp.Keyname)
		}

	default:
		lgSigner.Warn("unknown Sig0TrustMgmt subcommand", "subcommand", tp.SubCommand)
	}

	return &resp, nil
}

// XXX: This should die now that we have a real IMR
func (kdb *KeyDB) LoadDnskeyTrustAnchors() error {
	// If a validator trusted key config file is found, read it in.
	tafile := viper.GetString("validator.dnskey.trusted.file")
	if tafile != "" {
		cfgdata, err := os.ReadFile(tafile)
		if err != nil {
			return fmt.Errorf("error from ReadFile(%s): %v", tafile, err)
		}

		var tatmp TAtmp
		//	   var tastore = tdns.NewTAStore()

		err = yaml.Unmarshal(cfgdata, &tatmp)
		if err != nil {
			return fmt.Errorf("error from yaml.Unmarshal(TAtmp): %v", err)
		}

		for k, v := range tatmp {
			k = dns.Fqdn(k)
			rr, err := dns.NewRR(v.Dnskey)
			if err != nil {
				return fmt.Errorf("error from dns.NewRR(%s): %v", v.Dnskey, err)
			}

			if dnskeyrr, ok := rr.(*dns.DNSKEY); ok {
				cache.DnskeyCache.Set(k, dnskeyrr.KeyTag(), &cache.CachedDnskeyRRset{
					Name:        k,
					Keyid:       dnskeyrr.KeyTag(),
					State:       cache.ValidationStateSecure, // always trust config
					TrustAnchor: true,                        // always trust config
					Dnskey:      *dnskeyrr,
				})
			}
		}
		//	   conf.Internal.TrustedDnskeys = tastore
	}
	return nil
}

// 1. Load SIG(0) public keys from config, write to DB (i.e. config overrides DB)

func (kdb *KeyDB) LoadSig0ChildKeys() error {

	const (
		loadsig0sql = "SELECT zonename, keyid, trusted, validated, dnssecvalidated, keyrr, validation_failed, validation_error, last_inception, method FROM Sig0TrustStore"
		addkeysql   = `
INSERT OR REPLACE INTO Sig0TrustStore (zonename, keyid, trusted, validated, source, keyrr) VALUES (?, ?, ?, ?, ?, ?)`
		getonechildsig0keyssql = `
SELECT child, keyid, validated, trusted, source, keyrr FROM Sig0TrustStore WHERE zonename=? AND keyid=?`
		// last_inception carried over, as in Sig0TrustMgmt's addkeysql: the
		// configured keys are written again at every start, which must not
		// clear their replay memory.
		insertchildsig0key = `
       	INSERT OR REPLACE INTO Sig0TrustStore(zonename, keyid, trusted, validated, source, keyrr, last_inception, method)
       VALUES (?, ?, ?, ?, ?, ?, COALESCE((SELECT last_inception FROM Sig0TrustStore WHERE zonename=? AND keyid=?), 0), ?)`
	)

	lgSigner.Info("loading child SIG(0) keys")
	// dump.P(kdb)

	rows, err := kdb.Query(loadsig0sql)
	if err != nil {
		return fmt.Errorf("error from kdb.Query(%s): %v", loadsig0sql, err)
	}
	defer rows.Close()

	var keyname, keyrrstr, validationError, method string
	var keyid int
	var trusted, validated, dnssecvalidated, validationFailed bool
	var lastInception int64

	for rows.Next() {
		err := rows.Scan(&keyname, &keyid, &trusted, &validated, &dnssecvalidated, &keyrrstr, &validationFailed, &validationError, &lastInception, &method)
		if err != nil {
			return fmt.Errorf("error from rows.Scan(): %v", err)
		}

		rr, err := dns.NewRR(keyrrstr)
		if err != nil {
			return fmt.Errorf("error from dns.NewRR(%s): %v", keyrrstr, err)
		}

		keyrr, isKey := rr.(*dns.KEY)
		if !isKey {
			// This used to be a bare "if ok" with no else, which made a
			// non-KEY row invisible twice over: the write was accepted, and
			// then the key was simply absent from the runtime cache with
			// nothing said about why. Sig0TrustMgmt now refuses anything but
			// a KEY, so this is for rows already sitting in a deployed
			// database, which no code change can reach.
			//
			// Logged rather than fatal on purpose. One unusable row must not
			// stop a daemon from starting with the keys that are good --
			// SIG(0) verification failing closed for one child is a much
			// smaller outage than not booting.
			//
			// dns.NewRR yields (nil, nil) for text that holds no record at
			// all, so rr can be nil here as well as the wrong type.
			rrtype := "empty"
			if rr != nil {
				rrtype = dns.TypeToString[rr.Header().Rrtype]
			}
			lgSigner.Warn("SIG(0) truststore row is not a KEY record, skipping it",
				"zone", keyname, "keyid", keyid, "rrtype", rrtype)
			continue
		}

		mapkey := fmt.Sprintf("%s::%d", keyname, keyrr.KeyTag())
		kdb.TruststoreSig0Cache.Map.Set(mapkey, Sig0Key{
			Name:             keyname,
			Keyid:            keyrr.KeyTag(),
			Validated:        validated,
			DnssecValidated:  dnssecvalidated,
			Trusted:          trusted,
			Key:              *keyrr,
			Keystr:           keyrrstr,
			ValidationFailed: validationFailed,
			ValidationError:  validationError,
			LastInception:    uint32(lastInception),
			Method:           method,
		})
	}

	// If a validator trusted key config file is found, read it in.
	sig0file := viper.GetString("validator.sig0.trusted.file")
	if sig0file != "" {
		cfgdata, err := os.ReadFile(sig0file)
		if err != nil {
			return fmt.Errorf("error from ReadFile(%s): %v", sig0file, err)
		}

		var sig0tmp Sig0tmp

		err = yaml.Unmarshal(cfgdata, &sig0tmp)
		if err != nil {
			return fmt.Errorf("error from yaml.Unmarshal(Sig0config): %v", err)
		}

		// Parse every configured key before the cache or the keystore sees
		// any of them. A bad entry then leaves both as they were, and the
		// transaction below has no return that could leave it open: one left
		// open holds the keystore's write lock and refuses every later Begin.
		type configKey struct {
			name  string
			keyrr *dns.KEY
		}
		var keys []configKey
		for k, v := range sig0tmp {
			k = dns.Fqdn(k)
			rr, err := dns.NewRR(v.Key)
			if err != nil {
				return fmt.Errorf("error from dns.NewRR(%s): %v", v.Key, err)
			}
			// dns.NewRR yields (nil, nil) for text that holds no record.
			if rr == nil {
				return fmt.Errorf("SIG(0) key for %s in %s holds no record", k, sig0file)
			}
			keyrr, ok := rr.(*dns.KEY)
			if !ok {
				lgSigner.Warn("key is not a KEY RR", "rr", rr.String())
				continue
			}
			keys = append(keys, configKey{name: k, keyrr: keyrr})
		}

		tx, err := kdb.Begin("LoadSig0ChildKeys (again)")
		if err != nil {
			return err
		}

		// The cache entry is set whether or not the keystore write below
		// succeeds, on purpose: the configured file is the authority for
		// these keys and is read again at every start, and the keystore row
		// is only a copy of it. A failed write leaves the copy behind, not
		// the trust.
		for _, ck := range keys {
			k, keyrr := ck.name, ck.keyrr
			lgSigner.Debug("loading child SIG(0) key from file", "key", k)
			mapkey := fmt.Sprintf("%s::%d", k, keyrr.KeyTag())
			// The replay floor is the keystore's, loaded into the cache
			// above: the configured entry replaces the row's trust, not its
			// memory of the last accepted inception (§"Replay").
			var lastInception uint32
			if old, ok := kdb.TruststoreSig0Cache.Map.Get(mapkey); ok {
				lastInception = old.LastInception
			}
			kdb.TruststoreSig0Cache.Map.Set(mapkey, Sig0Key{
				Name:          k,
				Keyid:         keyrr.KeyTag(),
				Validated:     true, // always trust config
				Trusted:       true, // always trust config
				Source:        "file",
				Method:        sig0MethodFile,
				Key:           *keyrr,
				LastInception: lastInception,
			})
			_, err = tx.Exec(insertchildsig0key, k, keyrr.KeyTag(), true, true, "file", keyrr.String(), k, keyrr.KeyTag(), sig0MethodFile)
			if err != nil {
				lgSigner.Error("failed to insert child SIG(0) key", "sql", insertchildsig0key, "err", err)
				continue
			}
		}
		err1 := tx.Commit()
		if err1 != nil {
			lgSigner.Error("failed to commit child SIG(0) key load", "err", err1)
		}
	}
	return nil
}

// This is about locating a SIG(0) key that is trusted, i.e. that is present in the TrustStore.
// It is not about looking in the Keystore, nor looking in the DNS.
// If key not found *TrustAnchor is nil
func (zd *ZoneData) FindSig0TrustedKey(signer string, keyid uint16) (*Sig0Key, error) {
	return zd.KeyDB.FindSig0TrustedKey(signer, keyid)
}

// FindSig0TrustedKey is the KeyDB-level lookup behind ZoneData.FindSig0TrustedKey,
// for callers that have no zone in hand -- the child verifying a parent's
// KeyState response looks up the UPDATE Receiver's key here (keystate_verify.go).
// The record's Trusted flag is returned, not enforced; callers decide.
func (kdb *KeyDB) FindSig0TrustedKey(signer string, keyid uint16) (*Sig0Key, error) {
	mapkey := fmt.Sprintf("%s::%d", signer, keyid)

	// 1. Try to fetch the key from the Sig0Store cache
	if sk, ok := kdb.TruststoreSig0Cache.Map.Get(mapkey); ok {
		return &sk, nil
	}

	const (
		fetchsig0trustanchor = "SELECT validated, dnssecvalidated, trusted, keyrr, validation_failed, validation_error, last_inception, method FROM Sig0TrustStore WHERE zonename=? AND keyid=?"
	)

	// 2. Try to fetch the key from the Sig0TrustStore database. The generation
	// is read first: the row may change and commit while this read is in
	// flight, and then what it found must not be cached (fillIfCurrent).
	gen := kdb.TruststoreSig0Cache.generation()
	rows, err := kdb.Query(fetchsig0trustanchor, signer, keyid)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	if rows.Next() {
		var validated, dnssecvalidated, trusted, validationFailed bool
		var keyrrstr, validationError, method string
		var lastInception int64
		err = rows.Scan(&validated, &dnssecvalidated, &trusted, &keyrrstr, &validationFailed, &validationError, &lastInception, &method)
		if err != nil {
			return nil, err
		}
		rr, err := dns.NewRR(keyrrstr)
		if err != nil {
			return nil, err
		}
		keyrr, ok := rr.(*dns.KEY)
		if !ok {
			return nil, fmt.Errorf("findSig0TrustedKey: error: SIG(0) key %s in KeyDB is not a KEY RR", signer)
		}
		sk := Sig0Key{
			Name:             signer,
			Keyid:            keyid,
			Validated:        validated,
			DnssecValidated:  dnssecvalidated,
			Trusted:          trusted,
			Key:              *keyrr,
			Keystr:           keyrrstr,
			ValidationFailed: validationFailed,
			ValidationError:  validationError,
			LastInception:    uint32(lastInception),
			Method:           method,
		}
		kdb.TruststoreSig0Cache.fillIfCurrent(gen, mapkey, sk)
		return &sk, nil
	}

	return nil, fmt.Errorf("SIG(0) trusted key %s not found in TrustStore", signer)
}

// RecordSig0Inception remembers inception as the SIG(0) inception of the most
// recent UPDATE accepted signed by signer's key keyid: the receiver's half of
// draft-ietf-dnsop-delegation-mgmt-via-ddns-03 §"Replay", which refuses with
// BADTIME any later UPDATE signed by that key with an earlier inception
// (verifySigners). An identical retransmission has an equal inception and is
// still accepted.
//
// Called by UpdateResponder once an UPDATE is accepted. That is a single
// goroutine, and the UPDATE has passed the replay check against the value
// this overwrites, so the stored inception only ever moves forward. The cache
// entry is dropped so that the next lookup reads the new value. A key with no
// row (a bootstrap UPDATE's own key, before the ZoneUpdater stores it) has
// nothing to update here; the ZoneUpdater carries the inception into the row
// it writes instead.
func (kdb *KeyDB) RecordSig0Inception(signer string, keyid uint16, inception uint32) error {
	// MAX: the floor only ever moves forward, whatever order two writers
	// reach the row in (see addkeysql in Sig0TrustMgmt).
	const recordsql = `UPDATE Sig0TrustStore SET last_inception=MAX(last_inception, ?) WHERE zonename=? AND keyid=?`
	if kdb == nil {
		return fmt.Errorf("RecordSig0Inception: no keystore")
	}
	tx, err := kdb.Begin("RecordSig0Inception")
	if err != nil {
		return err
	}
	res, err := tx.Exec(recordsql, int64(inception), signer, keyid)
	if err != nil {
		_ = tx.Rollback()
		return fmt.Errorf("RecordSig0Inception: %s keyid %d: %v", signer, keyid, err)
	}
	mapkey := fmt.Sprintf("%s::%d", signer, keyid)
	if n, _ := res.RowsAffected(); n == 0 {
		// No row. For a bootstrap UPDATE's own key that is normal: the
		// ZoneUpdater writes the row, with this inception, when it stores
		// the key. A key that has no row but is in the cache is one from
		// the configured key file whose keystore copy could not be written
		// (LoadSig0ChildKeys keeps the cache entry on purpose). Dropping the
		// entry would make that key unusable, so the floor is raised in the
		// cache instead, and the missing row is logged.
		if sk, ok := kdb.TruststoreSig0Cache.Map.Get(mapkey); ok {
			if int32(inception-sk.LastInception) > 0 {
				sk.LastInception = inception
				kdb.TruststoreSig0Cache.Map.Set(mapkey, sk)
			}
			lgSigner.Warn("RecordSig0Inception: the key has no keystore row; its replay floor is kept in memory only until the row is written",
				"signer", signer, "keyid", keyid, "inception", inception)
		}
		return tx.Commit()
	}
	kdb.dropSig0CacheEntry(tx, mapkey)
	return tx.Commit()
}
