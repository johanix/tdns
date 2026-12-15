/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 *
 * The life of a child's SIG(0) key at the UPDATE Receiver, as
 * draft-ietf-dnsop-delegation-mgmt-via-ddns-03 §"Bootstrapping the Child's
 * Key" has it: known (stored from a bootstrap UPDATE, queued for validation),
 * then trusted (promoted by a validation method or by an operator), and only
 * then does the bootstrap UPDATE's "DEL <child> ANY KEY" take effect. Known
 * keys are bounded in number and lifetime (§"Denial of Service").
 */
package tdns

import (
	"database/sql"
	"errors"
	"fmt"
	"time"

	core "github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
)

// The values of Sig0TrustStore.method: how a child key came to be trusted.
const (
	sig0MethodAtApex   = "at-apex"
	sig0MethodViaNs    = "via-ns"
	sig0MethodUnsigned = "unsigned"
	sig0MethodManual   = "manual"
	sig0MethodRollover = "rollover"
	sig0MethodFile     = "file"
	sig0MethodKeystore = "keystore"
)

// errUnsignedSupersedes: the unsigned method validated a key, and the child
// holds a trusted key that another method validated. "a key validated with
// that method MUST NOT supersede a trusted key that was validated with
// another method" (§"Bootstrapping the Child's Key"). Final: another attempt
// validates the key the same way.
var errUnsignedSupersedes = errors.New("a key validated by the unsigned method may not supersede a key trusted another way")

type unsignedSupersedesError struct{ msg string }

func (e *unsignedSupersedesError) Error() string { return e.msg }
func (e *unsignedSupersedesError) Is(target error) bool {
	return target == errUnsignedSupersedes || target == errChildKeyFinal
}

// promoteChildKey promotes child's known key keyid to trusted, as validated by
// method, in tx. It reports whether it did: false, with no error, when there
// is no such key any more (evicted, or deleted by an operator) or it is
// trusted already (an operator got there first).
//
// The promotion is where the DEL ANY KEY of the bootstrap UPDATE that brought
// the key takes effect: the child's other keys are deleted in the same
// transaction (deleteOtherChildKeys). Before, the cleanup ran after the
// promotion had committed, from a marker held in memory, so a restart between
// the two left the superseded keys authorised for good, and a promotion that
// matched no row still ran it.
//
// Under the unsigned method the promotion is refused when the child holds a
// trusted key that came in any other way (errUnsignedSupersedes).
//
// verified is the key a validation method validated, and the promotion
// happens only while the row still holds it: the row is found by tag, and a
// key validated while its row was evicted and another key stored under the
// same tag says nothing about that other key. false, with no error, when the
// row holds another key. nil: an operator's promotion over the API, of
// whatever key the row holds.
func (kdb *KeyDB) promoteChildKey(tx *Tx, child string, keyid uint16, verified *dns.KEY, method string, dnssecValidated bool) (bool, error) {
	var trusted, replacesOthers bool
	var keyrr string
	err := tx.QueryRow(`SELECT trusted, replaces_others, keyrr FROM Sig0TrustStore WHERE zonename=? AND keyid=?`,
		child, keyid).Scan(&trusted, &replacesOthers, &keyrr)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("read SIG(0) key %d for %s: %w", keyid, child, err)
	}
	if trusted {
		return false, nil
	}
	if verified != nil && !storedKeyIs(keyrr, verified) {
		lgSigner.Warn("not promoting a child SIG(0) key: its row now holds another key under the same keyid, not the one validated",
			"zone", child, "keyid", keyid, "method", method)
		return false, nil
	}
	if method == sig0MethodUnsigned {
		other, otherMethod, found, err := strongerTrustedChildKey(tx, child, keyid)
		if err != nil {
			return false, err
		}
		if found {
			if otherMethod == "" {
				otherMethod = "a method not recorded"
			}
			return false, &unsignedSupersedesError{msg: fmt.Sprintf(
				"the unsigned method validated the key, but %s holds trusted key %d (%s), which a key validated by the unsigned method may not supersede",
				child, other, otherMethod)}
		}
	}
	res, err := tx.Exec(`UPDATE Sig0TrustStore SET validated=1, dnssecvalidated=?, trusted=1, method=?, replaces_others=0,
 validation_failed=0, validation_error='', validation_failed_at='' WHERE zonename=? AND keyid=? AND trusted=0`,
		dnssecValidated, method, child, keyid)
	if err != nil {
		return false, fmt.Errorf("promote SIG(0) key %d for %s: %w", keyid, child, err)
	}
	kdb.dropSig0CacheEntry(tx, fmt.Sprintf("%s::%d", child, keyid))
	if n, _ := res.RowsAffected(); n != 1 {
		return false, nil
	}
	if replacesOthers {
		deleted, err := kdb.deleteOtherChildKeys(tx, child, keyid, false)
		if err != nil {
			return false, err
		}
		if len(deleted) > 0 {
			lgSigner.Info("child key promoted: the DEL ANY KEY of its bootstrap UPDATE removed the child's other keys",
				"zone", child, "keyid", keyid, "method", method, "removed", deleted)
		}
	}
	return true, nil
}

// trustChildKey is the operator's "truststore sig0 trust": child's key keyid
// becomes trusted, with method manual unless it was trusted already, any
// recorded validation failure is cleared, and the DEL ANY KEY of the
// bootstrap UPDATE that brought it takes effect, as at any promotion. It
// returns the rows updated.
func (kdb *KeyDB) trustChildKey(tx *Tx, child string, keyid uint16) (int64, error) {
	var replacesOthers bool
	err := tx.QueryRow(`SELECT replaces_others FROM Sig0TrustStore WHERE zonename=? AND keyid=?`,
		child, keyid).Scan(&replacesOthers)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, fmt.Errorf("read SIG(0) key %d for %s: %w", keyid, child, err)
	}
	// An operator's trust decision supersedes a recorded automatic failure;
	// it is cleared so the row (and the CLI's Failed column) does not say
	// trusted AND failed.
	res, err := tx.Exec(`UPDATE Sig0TrustStore SET method=CASE WHEN trusted=1 THEN method ELSE ? END, trusted=1, replaces_others=0,
 validation_failed=0, validation_error='', validation_failed_at='' WHERE zonename=? AND keyid=?`,
		sig0MethodManual, child, keyid)
	if err != nil {
		return 0, err
	}
	kdb.dropSig0CacheEntry(tx, fmt.Sprintf("%s::%d", child, keyid))
	n, _ := res.RowsAffected()
	if n == 1 && replacesOthers {
		deleted, err := kdb.deleteOtherChildKeys(tx, child, keyid, false)
		if err != nil {
			return 0, err
		}
		if len(deleted) > 0 {
			lgSigner.Info("child key trusted by the operator: the DEL ANY KEY of its bootstrap UPDATE removed the child's other keys",
				"zone", child, "keyid", keyid, "removed", deleted)
		}
	}
	return n, nil
}

// deleteOtherChildKeys deletes every key of child but keyid, in tx, and
// returns the key ids it deleted.
//
// tombstone is the child's own word: the -03 rollover, an UPDATE signed by the
// child's trusted key that deletes its other keys, retires them as a trusted
// UPDATE deleting one key does (truststore_tombstone.go). A bootstrap's DEL
// ANY KEY, taking effect at promotion, leaves none: the bootstrap UPDATE was
// signed by a key nobody had validated when it was sent.
//
// The child's rows are found whatever the case of their name (COLLATE NOCASE
// folds A-Z only, as RFC 4343 does): an UPDATE may spell the child's name
// otherwise than the row of a key stored earlier, and a DEL ANY KEY that left
// such a key in place would leave it authorised. Each row is deleted by its
// own name and id, as read: an id outside 0-65535 is not narrowed to the tag
// of some other key.
func (kdb *KeyDB) deleteOtherChildKeys(tx *Tx, child string, keyid uint16, tombstone bool) ([]int64, error) {
	rows, err := tx.Query(`SELECT zonename, keyid, keyrr FROM Sig0TrustStore WHERE zonename=? COLLATE NOCASE AND keyid!=?`, child, keyid)
	if err != nil {
		return nil, fmt.Errorf("list the SIG(0) keys of %s: %w", child, err)
	}
	type other struct {
		zone  string
		keyid int64
		keyrr string
	}
	var others []other
	for rows.Next() {
		var o other
		if err := rows.Scan(&o.zone, &o.keyid, &o.keyrr); err != nil {
			rows.Close()
			return nil, err
		}
		others = append(others, o)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}

	var deleted []int64
	for _, o := range others {
		if tombstone {
			key, perr := parseSig0KeyRR(o.keyrr)
			if perr != nil {
				return nil, fmt.Errorf("SIG(0) key %d of %s not deleted: its stored record does not parse, so no tombstone can be written: %v",
					o.keyid, o.zone, perr)
			}
			if err := tombstoneSig0Key(tx, o.zone, key, "child-update"); err != nil {
				return nil, fmt.Errorf("SIG(0) key %d of %s not deleted: its tombstone could not be written: %v", o.keyid, o.zone, err)
			}
		}
		if _, err := tx.Exec(`DELETE FROM Sig0TrustStore WHERE zonename=? AND keyid=?`, o.zone, o.keyid); err != nil {
			return nil, fmt.Errorf("delete SIG(0) key %d of %s: %w", o.keyid, o.zone, err)
		}
		kdb.dropSig0CacheEntry(tx, fmt.Sprintf("%s::%d", o.zone, o.keyid))
		deleted = append(deleted, o.keyid)
	}
	return deleted, nil
}

// storedKeyIs reports whether keyrr, a key record as the truststore holds
// it, is key: the same algorithm and public key (sameSig0Key). A record that
// does not parse is no key.
func storedKeyIs(keyrr string, key *dns.KEY) bool {
	stored, err := parseSig0KeyRR(keyrr)
	return err == nil && key != nil && sameSig0Key(stored, key)
}

// childKeyRowHolds reports whether child's row for keyid holds key; false,
// with no error, when there is no such row.
func childKeyRowHolds(q sig0Querier, child string, keyid uint16, key *dns.KEY) (bool, error) {
	var keyrr string
	err := q.QueryRow(`SELECT keyrr FROM Sig0TrustStore WHERE zonename=? AND keyid=?`, child, keyid).Scan(&keyrr)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("read SIG(0) key %d for %s: %w", keyid, child, err)
	}
	return storedKeyIs(keyrr, key), nil
}

// errQueuedKeyChanged: the row of a queued key changed between the
// classification of a re-sent bootstrap UPDATE and the recording of its DEL
// ANY KEY -- the key was promoted, replaced by another or removed. NOERROR
// would tell the child that its DEL took effect, and it did not. The UPDATE
// is answered SERVFAIL instead, so the child sends it again and it is
// classified anew: signed by a key that is trusted now, its DEL ANY KEY
// applies as a rollover's does.
var errQueuedKeyChanged = errors.New("the queued key changed while the UPDATE was processed")

// keepQueuedKeyDel records on child's known key keyid the DEL ANY KEY of a
// bootstrap UPDATE re-sent while the key is queued for validation, so that it
// takes effect at the promotion, as the DEL of the upload that queued the key
// would have (replaces_others). Only while the row is untrusted and holds key:
// one promoted meanwhile, replaced by another key or removed is left as it
// is, and errQueuedKeyChanged returned. A re-send without the DEL never
// clears one an earlier upload made.
func (kdb *KeyDB) keepQueuedKeyDel(child string, keyid uint16, key *dns.KEY) error {
	tx, err := kdb.Begin("keepQueuedKeyDel")
	if err != nil {
		return err
	}
	var keyrr string
	var trusted int
	err = tx.QueryRow(`SELECT keyrr, trusted FROM Sig0TrustStore WHERE zonename=? AND keyid=?`, child, keyid).Scan(&keyrr, &trusted)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && (trusted != 0 || !storedKeyIs(keyrr, key))) {
		tx.Rollback()
		return errQueuedKeyChanged
	}
	if err != nil {
		tx.Rollback()
		return fmt.Errorf("read SIG(0) key %d for %s: %w", keyid, child, err)
	}
	if _, err := tx.Exec(`UPDATE Sig0TrustStore SET replaces_others=1 WHERE zonename=? AND keyid=? AND trusted=0`, child, keyid); err != nil {
		tx.Rollback()
		return fmt.Errorf("record the DEL ANY KEY of SIG(0) key %d for %s: %w", keyid, child, err)
	}
	return tx.Commit()
}

// strongerTrustedChildKey reports a trusted key of child, other than the row
// of keyid under child as spelled, that did not come by the unsigned method.
// A key whose method was not recorded (trusted before the column existed)
// counts: nothing says it was weaker. The name matches as DNS names do,
// whatever the case, as deleteOtherChildKeys deletes: names are stored as the
// UPDATE spelled them (#1356).
func strongerTrustedChildKey(q sig0Querier, child string, keyid uint16) (uint16, string, bool, error) {
	var other int
	var method string
	err := q.QueryRow(`SELECT keyid, method FROM Sig0TrustStore WHERE zonename=? COLLATE NOCASE AND NOT (zonename=? AND keyid=?) AND trusted=1 AND method!=? LIMIT 1`,
		child, child, keyid, sig0MethodUnsigned).Scan(&other, &method)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, "", false, nil
	}
	if err != nil {
		return 0, "", false, fmt.Errorf("look for trusted SIG(0) keys of %s: %w", child, err)
	}
	return uint16(other), method, true, nil
}

// knownChildKeyOf reports whether child is a delegation of parentZone as far
// as the bound on known keys goes: below it, and parentZone is the closest
// enclosing zone this server holds. An empty parentZone takes every child.
func knownChildKeyOf(child, parentZone string) bool {
	if parentZone == "" {
		return true
	}
	if core.EqualNames(child, parentZone) || !dns.IsSubDomain(parentZone, child) {
		return false
	}
	if pzd := FindParentZone(dns.Fqdn(child)); pzd != nil {
		return core.EqualNames(pzd.ZoneName, parentZone)
	}
	return true
}

// evictOldestKnownChildKeys makes room for one more known key of parentZone:
// while the zone holds limit or more, it deletes the oldest (known_since, then
// the order the rows were written in). The key being stored, child's keyid,
// is not counted: storing it replaces its own row. It returns how many it
// evicted.
//
// "bounding the number and lifetime of 'known' keys (evicting old ones rather
// than refusing new ones, so that a child's own bootstrap cannot be blocked)"
// (§"Denial of Service"). A known key is one a bootstrap UPDATE stored and no
// method or operator has promoted, failed or not.
func (kdb *KeyDB) evictOldestKnownChildKeys(tx *Tx, parentZone string, limit int, child string, keyid uint16) (int, error) {
	rows, err := tx.Query(`SELECT zonename, keyid FROM Sig0TrustStore WHERE source='child-update' AND trusted=0 ORDER BY known_since, id`)
	if err != nil {
		return 0, fmt.Errorf("list the known child SIG(0) keys: %w", err)
	}
	type ref struct {
		name  string
		keyid uint16
	}
	var known []ref
	for rows.Next() {
		var r ref
		var id int
		if err := rows.Scan(&r.name, &id); err != nil {
			rows.Close()
			return 0, err
		}
		r.keyid = uint16(id)
		// The row the upsert replaces, by the table's own identity
		// (UNIQUE zonename, keyid: the name as spelled). A case variant is
		// another row, and counts.
		if r.keyid == keyid && r.name == child {
			continue
		}
		if knownChildKeyOf(r.name, parentZone) {
			known = append(known, r)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}

	evict := len(known) - (limit - 1)
	for i := 0; i < evict; i++ {
		r := known[i]
		if _, err := tx.Exec(`DELETE FROM Sig0TrustStore WHERE zonename=? AND keyid=? AND trusted=0`, r.name, r.keyid); err != nil {
			return i, fmt.Errorf("evict known SIG(0) key %d of %s: %w", r.keyid, r.name, err)
		}
		kdb.dropSig0CacheEntry(tx, fmt.Sprintf("%s::%d", r.name, r.keyid))
		lgSigner.Warn("known child SIG(0) key evicted: the zone holds as many known keys as its delegation policy allows",
			"parent", parentZone, "zone", r.name, "keyid", r.keyid, "max", limit, "for", child)
	}
	return max(evict, 0), nil
}

// knownChildKey is a row the child key sweep looks at: a key a bootstrap
// UPDATE stored that is not trusted.
type knownChildKey struct {
	name       string
	keyid      uint16
	keyRR      string
	failed     bool
	knownSince time.Time // zero when not recorded
}

// knownChildKeys lists the known (untrusted, bootstrapped) child keys.
func (kdb *KeyDB) knownChildKeys() ([]knownChildKey, error) {
	rows, err := kdb.Query(`SELECT zonename, keyid, keyrr, validation_failed, known_since FROM Sig0TrustStore WHERE source='child-update' AND trusted=0 ORDER BY known_since, id`)
	if err != nil {
		return nil, fmt.Errorf("list the known child SIG(0) keys: %w", err)
	}
	defer rows.Close()
	var out []knownChildKey
	for rows.Next() {
		var k knownChildKey
		var id int
		var since int64
		if err := rows.Scan(&k.name, &id, &k.keyRR, &k.failed, &since); err != nil {
			return nil, err
		}
		k.keyid = uint16(id)
		if since > 0 {
			k.knownSince = time.Unix(since, 0)
		}
		out = append(out, k)
	}
	return out, rows.Err()
}

// stampKnownSince records now as when child's key keyid became known, if
// nothing is recorded: a row written before the column existed.
func (kdb *KeyDB) stampKnownSince(child string, keyid uint16, now time.Time) error {
	tx, err := kdb.Begin("stampKnownSince")
	if err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE Sig0TrustStore SET known_since=? WHERE zonename=? AND keyid=? AND known_since=0`,
		now.Unix(), child, keyid); err != nil {
		tx.Rollback()
		return err
	}
	return tx.Commit()
}

// evictKnownChildKey deletes child's known key keyid, if it is still known.
// It reports whether it did.
func (kdb *KeyDB) evictKnownChildKey(child string, keyid uint16) (bool, error) {
	tx, err := kdb.Begin("evictKnownChildKey")
	if err != nil {
		return false, err
	}
	res, err := tx.Exec(`DELETE FROM Sig0TrustStore WHERE zonename=? AND keyid=? AND trusted=0 AND source='child-update'`, child, keyid)
	if err != nil {
		tx.Rollback()
		return false, err
	}
	kdb.dropSig0CacheEntry(tx, fmt.Sprintf("%s::%d", child, keyid))
	if err := tx.Commit(); err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n == 1, nil
}
