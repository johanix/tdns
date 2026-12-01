/*
 * Copyright (c) 2026 Johan Stenstam, johani@johani.org
 *
 * Bulk export and import of keystore material.
 *
 * The keystore is a SQLite file, which makes it a poor place for key material
 * that has to outlive the machine: it cannot be reviewed, diffed or committed,
 * and losing it loses every key for every zone the server signs. Bulk
 * export/import is the durable-format escape hatch — BIND-convention key files
 * plus a manifest (see keystore_manifest.go), which together round-trip a
 * subset of the keystore losslessly.
 *
 * Import is create-if-absent by default. The keystore is authoritative for a
 * RUNNING server: an on-disk copy is a snapshot that may be arbitrarily stale,
 * and letting it overwrite live rows would mean a stale export directory
 * silently un-rolls a rolled key on every restart, with the symptom (a
 * suddenly-stale parent DS) surfacing nowhere near the cause. So a key that is
 * already present and differs is reported as a conflict and skipped. Force
 * flips that to overwrite, for the case the safety is in the way of: restoring
 * a keystore that is known to be wrong.
 */

package tdns

import (
	"database/sql"
	"fmt"
	"strings"

	core "github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
)

// Bulk import dispositions, one per key offered.
const (
	BulkStatusImported  = "imported"  // not present, inserted
	BulkStatusUnchanged = "unchanged" // present and identical, left alone
	BulkStatusConflict  = "conflict"  // present and different, SKIPPED (needs force)
	BulkStatusReplaced  = "replaced"  // present and different, overwritten under force
	// Not the caller's to add (an application client: a key of a zone it
	// does not own, a TSIG key of another API owner); SKIPPED, whatever
	// force says. Detail says why.
	BulkStatusRefused = "refused"
)

// BulkKeyDisposition reports the outcome for one offered key.
type BulkKeyDisposition struct {
	Name   string `json:"name"`
	Keyid  uint16 `json:"keyid,omitempty"`
	Status string `json:"status"`
	Detail string `json:"detail,omitempty"` // for conflict/replaced: what differed
	// keyRR is the record an imported or replaced SIG(0) key was written
	// with, for the import's TrustStore mirror: what the keystore stored,
	// never another offer of the same key in the batch.
	keyRR string
}

// BulkDnssecKey is one DNSSEC key on the wire, key material included. Distinct
// from DnssecKey (which the list/export commands use and which redacts) so that
// adding a keystore column here does not perturb the display types.
type BulkDnssecKey struct {
	Zone        string `json:"zone"`
	Keyid       uint16 `json:"keyid"`
	Flags       uint16 `json:"flags"`
	Algorithm   string `json:"algorithm"`
	State       string `json:"state"`
	Creator     string `json:"creator,omitempty"`
	Comment     string `json:"comment,omitempty"`
	PublishedAt string `json:"published_at,omitempty"`
	ActiveAt    string `json:"active_at,omitempty"`
	RetiredAt   string `json:"retired_at,omitempty"`
	ActiveSeq   *int64 `json:"active_seq,omitempty"`
	PrivateKey  string `json:"privatekey"` // PKCS#8 PEM, exactly as stored
	KeyRR       string `json:"keyrr"`      // zone-file DNSKEY RR text
	// JWK is the key as a DNSSEC JWK ("dnskey" parameter). An export with
	// --format jwk fills it instead of PrivateKey.
	JWK string `json:"jwk,omitempty"`
}

// BulkSig0Key is one SIG(0) key on the wire, key material included.
type BulkSig0Key struct {
	Zone        string `json:"zone"`
	Keyid       uint16 `json:"keyid"`
	Algorithm   string `json:"algorithm"`
	State       string `json:"state"`
	Creator     string `json:"creator,omitempty"`
	Comment     string `json:"comment,omitempty"`
	ParentState uint8  `json:"parent_state,omitempty"`
	PrivateKey  string `json:"privatekey"` // PKCS#8 PEM, exactly as stored
	KeyRR       string `json:"keyrr"`      // zone-file KEY RR text
	// JWK is the key as a SIG(0) JWK ("sig0key" parameter), filled instead
	// of PrivateKey by an export with --format jwk.
	JWK string `json:"jwk,omitempty"`
}

// BulkSkippedKey is a key a bulk export with --skip-unsupported left out,
// and why.
type BulkSkippedKey struct {
	Zone      string `json:"zone"`
	Keyid     uint16 `json:"keyid"`
	Algorithm string `json:"algorithm"`
	Reason    string `json:"reason"`
}

// BulkTsigKey is one TSIG key on the wire. The secret is the whole key.
type BulkTsigKey struct {
	Keyname   string `json:"keyname"`
	Algorithm string `json:"algorithm"`
	Secret    string `json:"secret"`
	Origin    string `json:"origin,omitempty"`
	Owner     string `json:"owner,omitempty"`
	Creator   string `json:"creator,omitempty"`
	CreatedAt string `json:"created_at,omitempty"`
	Comment   string `json:"comment,omitempty"`
}

// --- selection ---------------------------------------------------------

// KeySelector picks which keys a bulk export covers. Exact names match one
// owner; Subtree names match that owner AND everything below it. An empty
// selector selects everything — that is the whole-keystore backup case, and it
// is deliberate rather than accidental (the CLI says so in its output).
type KeySelector struct {
	Exact   []string `json:"exact,omitempty"`
	Subtree []string `json:"subtree,omitempty"`
}

// NewKeySelector normalizes caller-supplied names to lowercase FQDNs so that
// "PQ.DNSLAB" and "pq.dnslab." select the same thing.
//
// A blank entry is an ERROR, not something to drop. Dropping it would leave the
// selector Empty(), and an empty selector means "everything" — so `--zones
// "$SUBTREE"` with an unset variable would silently export every private key in
// the keystore instead of failing. "No selector at all" must stay a deliberate
// act, never something a caller can arrive at by accident.
func NewKeySelector(exact, subtree []string) (KeySelector, error) {
	norm := func(in []string, what string) ([]string, error) {
		out := make([]string, 0, len(in))
		for _, n := range in {
			trimmed := strings.TrimSpace(n)
			if trimmed == "" {
				return nil, fmt.Errorf("empty %s selector: to select everything, pass no selector at all", what)
			}
			out = append(out, tsigKeyKey(trimmed))
		}
		return out, nil
	}
	e, err := norm(exact, "exact")
	if err != nil {
		return KeySelector{}, err
	}
	s, err := norm(subtree, "subtree")
	if err != nil {
		return KeySelector{}, err
	}
	return KeySelector{Exact: e, Subtree: s}, nil
}

// Empty reports whether the selector constrains anything.
func (s KeySelector) Empty() bool { return len(s.Exact) == 0 && len(s.Subtree) == 0 }

// Matches reports whether name is selected.
//
// Subtree matching is on LABEL boundaries, not string suffixes: --zones
// pq.dnslab must not also scoop up notpq.dnslab.
func (s KeySelector) Matches(name string) bool {
	if s.Empty() {
		return true
	}
	// Folded by the same function the selector entries were built with above:
	// these are compared as strings below, so the two sides have to agree.
	name = tsigKeyKey(name)
	for _, e := range s.Exact {
		if name == e {
			return true
		}
	}
	for _, r := range s.Subtree {
		if r == "." { // the root's subtree is everything
			return true
		}
		if name == r || strings.HasSuffix(name, "."+r) {
			return true
		}
	}
	return false
}

// --- export ------------------------------------------------------------

const (
	bulkGetDnssecSql = `
SELECT zonename, state, keyid, flags, algorithm, creator, privatekey, keyrr, comment,
       published_at, active_at, retired_at, active_seq
FROM DnssecKeyStore`

	bulkGetSig0Sql = `
SELECT zonename, state, keyid, algorithm, creator, privatekey, keyrr, comment, parent_state
FROM Sig0KeyStore`

	bulkGetTsigSql = `
SELECT keyname, algorithm, secret, origin, owner, creator, created_at, comment
FROM TsigKeystore`
)

// BulkExportDnssec returns every DNSSEC key matching sel, key material
// included and unredacted — that is the point of an export.
//
// Worth being deliberate about: this adds no new authorization (the same API
// key already permits per-key `keystore dnssec export`), but it does change the
// SHAPE of the exposure. Reading the whole keystore went from N calls, each
// needing a zone and a keyid the caller had to know, to one call that needs
// neither — and it leaves one line in the audit log instead of N. Anyone
// weighing where to expose the management API should price that in.
func (kdb *KeyDB) BulkExportDnssec(tx *Tx, sel KeySelector) ([]BulkDnssecKey, error) {
	return kdb.bulkExportDnssec(tx, sel, "")
}

// bulkExportDnssec is BulkExportDnssec for the application client app, when
// app is not "": the keys of its own zones only, filtered in the query
// (design R4), so that a selector that matches other zones' keys never
// sees them.
func (kdb *KeyDB) bulkExportDnssec(tx *Tx, sel KeySelector, app string) ([]BulkDnssecKey, error) {
	q, args := bulkGetDnssecSql, []any(nil)
	if app != "" {
		where, arg := appOwnZonesFilter(app)
		q, args = q+" WHERE "+where, []any{arg}
	}
	rows, err := bulkQuery(kdb, tx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []BulkDnssecKey
	for rows.Next() {
		var (
			zone, state, algorithm                    string
			creator, privkey, keyrr                   sql.NullString
			comment, publishedAt, activeAt, retiredAt sql.NullString
			keyid, flags                              int
			activeSeq                                 sql.NullInt64
		)
		if err := rows.Scan(&zone, &state, &keyid, &flags, &algorithm, &creator, &privkey,
			&keyrr, &comment, &publishedAt, &activeAt, &retiredAt, &activeSeq); err != nil {
			return nil, fmt.Errorf("BulkExportDnssec: scan: %v", err)
		}
		if !sel.Matches(zone) {
			continue
		}
		k := BulkDnssecKey{
			Zone:        zone,
			Keyid:       uint16(keyid),
			Flags:       uint16(flags),
			Algorithm:   algorithm,
			State:       state,
			Creator:     creator.String,
			Comment:     comment.String,
			PublishedAt: publishedAt.String,
			ActiveAt:    activeAt.String,
			RetiredAt:   retiredAt.String,
			PrivateKey:  privkey.String,
			KeyRR:       keyrr.String,
		}
		if activeSeq.Valid {
			v := activeSeq.Int64
			k.ActiveSeq = &v
		}
		out = append(out, k)
	}
	return out, rows.Err()
}

// BulkExportSig0 returns every SIG(0) key matching sel.
func (kdb *KeyDB) BulkExportSig0(tx *Tx, sel KeySelector) ([]BulkSig0Key, error) {
	return kdb.bulkExportSig0(tx, sel, "")
}

// bulkExportSig0 is BulkExportSig0 limited, when app is not "", to the
// application client's own zones, in the query, as bulkExportDnssec is.
func (kdb *KeyDB) bulkExportSig0(tx *Tx, sel KeySelector, app string) ([]BulkSig0Key, error) {
	q, args := bulkGetSig0Sql, []any(nil)
	if app != "" {
		where, arg := appOwnZonesFilter(app)
		q, args = q+" WHERE "+where, []any{arg}
	}
	rows, err := bulkQuery(kdb, tx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []BulkSig0Key
	for rows.Next() {
		var (
			zone, state, algorithm           string
			creator, privkey, keyrr, comment sql.NullString
			keyid, parentState               int
		)
		if err := rows.Scan(&zone, &state, &keyid, &algorithm, &creator, &privkey,
			&keyrr, &comment, &parentState); err != nil {
			return nil, fmt.Errorf("BulkExportSig0: scan: %v", err)
		}
		if !sel.Matches(zone) {
			continue
		}
		out = append(out, BulkSig0Key{
			Zone:        zone,
			Keyid:       uint16(keyid),
			Algorithm:   algorithm,
			State:       state,
			Creator:     creator.String,
			Comment:     comment.String,
			ParentState: uint8(parentState),
			PrivateKey:  privkey.String,
			KeyRR:       keyrr.String,
		})
	}
	return out, rows.Err()
}

// BulkExportTsig returns every TSIG key matching sel. TSIG key names are DNS
// names, so the same exact/subtree selection applies.
func (kdb *KeyDB) BulkExportTsig(tx *Tx, sel KeySelector) ([]BulkTsigKey, error) {
	return kdb.bulkExportTsig(tx, sel, "")
}

// bulkExportTsig is BulkExportTsig limited, when app is not "", to the TSIG
// keys of API owner cert:<app>, in the query.
func (kdb *KeyDB) bulkExportTsig(tx *Tx, sel KeySelector, app string) ([]BulkTsigKey, error) {
	q, args := bulkGetTsigSql, []any(nil)
	if app != "" {
		where, arg := appTsigOwnerFilter(app)
		q, args = q+" WHERE "+where, []any{arg}
	}
	rows, err := bulkQuery(kdb, tx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []BulkTsigKey
	for rows.Next() {
		var (
			keyname, algorithm, secret, origin string
			owner, creator, createdAt, comment sql.NullString
		)
		if err := rows.Scan(&keyname, &algorithm, &secret, &origin, &owner,
			&creator, &createdAt, &comment); err != nil {
			return nil, fmt.Errorf("BulkExportTsig: scan: %v", err)
		}
		if !sel.Matches(keyname) {
			continue
		}
		out = append(out, BulkTsigKey{
			Keyname:   keyname,
			Algorithm: algorithm,
			Secret:    secret,
			Origin:    origin,
			Owner:     owner.String,
			Creator:   creator.String,
			CreatedAt: createdAt.String,
			Comment:   comment.String,
		})
	}
	return out, rows.Err()
}

// bulkQuery runs a read against the transaction when there is one, else
// against the DB directly. Export is read-only, so it does not need a
// transaction of its own.
func bulkQuery(kdb *KeyDB, tx *Tx, q string, args ...any) (*sql.Rows, error) {
	if tx != nil {
		rows, err := tx.Query(q, args...)
		if err != nil {
			return nil, fmt.Errorf("query: %v", err)
		}
		return rows, nil
	}
	rows, err := kdb.Query(q, args...)
	if err != nil {
		return nil, fmt.Errorf("query: %v", err)
	}
	return rows, nil
}

// --- import ------------------------------------------------------------

const (
	bulkSelectDnssecSql = `
SELECT state, flags, algorithm, creator, privatekey, keyrr, comment,
       published_at, active_at, retired_at, active_seq
FROM DnssecKeyStore WHERE zonename=? AND keyid=?`

	// The state and its flags go through setKeyRowTx; this rewrites the rest
	// of a replaced row afterwards, the imported timestamps included.
	bulkUpdateDnssecFieldsSql = `
UPDATE DnssecKeyStore SET flags=?, algorithm=?, creator=?, privatekey=?, keyrr=?,
       comment=?, published_at=?, active_at=?, retired_at=?, active_seq=?
WHERE zonename=? AND keyid=?`

	bulkSelectSig0Sql = `
SELECT state, algorithm, creator, privatekey, keyrr, comment, parent_state
FROM Sig0KeyStore WHERE zonename=? AND keyid=?`

	bulkInsertSig0Sql = `
INSERT INTO Sig0KeyStore (zonename, state, keyid, algorithm, creator, privatekey, keyrr,
       comment, parent_state)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`

	bulkUpdateSig0Sql = `
UPDATE Sig0KeyStore SET state=?, algorithm=?, creator=?, privatekey=?, keyrr=?, comment=?,
       parent_state=? WHERE zonename=? AND keyid=?`

	bulkSelectTsigSql = `
SELECT algorithm, secret, origin, owner, creator, created_at, comment
FROM TsigKeystore WHERE keyname=?`

	bulkInsertTsigSql = `
INSERT INTO TsigKeystore (keyname, algorithm, secret, origin, owner, creator, created_at, comment)
VALUES (?, ?, ?, ?, ?, ?, ?, ?)`

	bulkUpdateTsigSql = `
UPDATE TsigKeystore SET algorithm=?, secret=?, origin=?, owner=?, creator=?, created_at=?,
       comment=? WHERE keyname=?`
)

// BulkImportDnssec inserts keys that are absent, leaves identical ones alone,
// and skips differing ones unless force is set. It returns one disposition per
// offered key, in the order offered.
//
// Note what this does NOT do: it never parses a PEM private key. The PEM column
// is stored verbatim, so a key whose algorithm this binary does not link still
// restores correctly (it will fail later, loudly, if the zone actually tries to
// sign with it) — which is what makes pre-load safe to run before any zone is
// bound. It is still checked for PEM armour, since storing a non-PEM blob in
// the PEM column would otherwise surface only at signing time. The public half
// IS parsed, because that is a cheap, crypto-free way to catch a manifest that
// disagrees with its own files.
//
// A key that arrives as a JWK (a manifest jwk_file) is the exception: it is
// parsed with the draft's import rules and rebuilt as PEM (resolveBulkJWK),
// so its algorithm must be linked, and a JWK that fails any rule rejects the
// whole batch.
func (kdb *KeyDB) BulkImportDnssec(tx *Tx, keys []BulkDnssecKey, force bool) (dispositions []BulkKeyDisposition, err error) {
	return kdb.bulkImportDnssec(tx, keys, force, "")
}

// bulkImportDnssec is BulkImportDnssec for the application client app, when
// app is not "": a key for a zone that is not its own is refused, with the
// reason in its disposition, before anything about it is looked at, and the
// rest are imported (design 4.6).
func (kdb *KeyDB) bulkImportDnssec(tx *Tx, keys []BulkDnssecKey, force bool, app string) (dispositions []BulkKeyDisposition, err error) {
	tx, done, err := kdb.bulkTx(tx, "BulkImportDnssec")
	if err != nil {
		return nil, err
	}
	var ok bool
	// A commit failure must not be reported as a successful import. Clear the
	// dispositions too: "imported" for rows that were rolled back is worse than
	// no answer, because it is the answer an operator acts on.
	defer func() {
		if cerr := done(ok); cerr != nil && err == nil {
			dispositions, err = nil, cerr
		}
	}()

	out := make([]BulkKeyDisposition, 0, len(keys))
	for _, k := range keys {
		// A new row goes in under the zone's canonical name; an existing
		// row is the one stored under it in any case (storedKeyName).
		zone := canonicalKeyName(dns.Fqdn(k.Zone))
		if why := appBulkKeyRefusal(app, k.Zone); why != "" {
			out = append(out, BulkKeyDisposition{Name: zone, Keyid: k.Keyid, Status: BulkStatusRefused, Detail: why})
			continue
		}
		// A JWK is looked at only once the key may be added. Its RR is the
		// one checked against k.Zone below.
		if err := resolveBulkJWK(dns.TypeDNSKEY, k.JWK, &k.PrivateKey, &k.KeyRR); err != nil {
			return nil, fmt.Errorf("%s keyid %d: %w", zone, k.Keyid, err)
		}
		canonRR, err := validateDnssecKeyRR(k)
		if err != nil {
			return nil, fmt.Errorf("%s keyid %d: %v", zone, k.Keyid, err)
		}
		if zone, err = storedKeyName(tx, "DnssecKeyStore", zone, k.Keyid); err != nil {
			return nil, err
		}
		// Store the canonical record, never the caller's text. Also makes the
		// diff below compare like with like, so re-importing a .key file that
		// still has its comment header reports "unchanged" against an
		// already-clean row rather than a spurious keyrr conflict.
		k.KeyRR = canonRR

		var (
			curState, curAlg                          string
			curCreator, curPriv, curKeyRR, curComment sql.NullString
			curPub, curAct, curRet                    sql.NullString
			curFlags                                  int
			curSeq                                    sql.NullInt64
		)
		row := tx.QueryRow(bulkSelectDnssecSql, zone, int(k.Keyid))
		scanErr := row.Scan(&curState, &curFlags, &curAlg, &curCreator, &curPriv, &curKeyRR,
			&curComment, &curPub, &curAct, &curRet, &curSeq)

		switch {
		case scanErr == sql.ErrNoRows:
			if err := insertKeyRowTx(tx, KeyRow{
				Zone: zone, State: k.State, Keyid: k.Keyid, Flags: k.Flags, Algorithm: k.Algorithm,
				Creator: k.Creator, PrivateKey: k.PrivateKey, KeyRR: k.KeyRR, Comment: k.Comment,
				PublishedAt: k.PublishedAt, ActiveAt: k.ActiveAt, RetiredAt: k.RetiredAt, ActiveSeq: k.ActiveSeq,
			}); err != nil {
				return nil, fmt.Errorf("inserting DNSSEC key %s keyid %d: %v", zone, k.Keyid, err)
			}
			out = append(out, BulkKeyDisposition{Name: zone, Keyid: k.Keyid, Status: BulkStatusImported})

		case scanErr != nil:
			return nil, fmt.Errorf("reading DNSSEC key %s keyid %d: %v", zone, k.Keyid, scanErr)

		default:
			diffs := diffFields(
				field{"state", curState, k.State},
				field{"flags", fmt.Sprint(curFlags), fmt.Sprint(k.Flags)},
				field{"algorithm", curAlg, k.Algorithm},
				field{"creator", curCreator.String, k.Creator},
				field{"privatekey", curPriv.String, k.PrivateKey},
				field{"keyrr", curKeyRR.String, k.KeyRR},
				field{"comment", curComment.String, k.Comment},
				field{"published_at", curPub.String, k.PublishedAt},
				field{"active_at", curAct.String, k.ActiveAt},
				field{"retired_at", curRet.String, k.RetiredAt},
				field{"active_seq", nullInt64String(curSeq), ptrInt64String(k.ActiveSeq)},
			)
			switch {
			case len(diffs) == 0:
				out = append(out, BulkKeyDisposition{Name: zone, Keyid: k.Keyid, Status: BulkStatusUnchanged})
			case !force:
				out = append(out, BulkKeyDisposition{Name: zone, Keyid: k.Keyid,
					Status: BulkStatusConflict, Detail: strings.Join(diffs, ", ")})
			default:
				stateFlags, ok := keyFlagsForState(k.State)
				if !ok {
					return nil, fmt.Errorf("replacing DNSSEC key %s keyid %d: state %q has no flags in the flag table", zone, k.Keyid, k.State)
				}
				if _, err := setKeyRowTx(tx, zone, k.Keyid, k.State, stateFlags, ""); err != nil {
					return nil, fmt.Errorf("replacing DNSSEC key %s keyid %d: %v", zone, k.Keyid, err)
				}
				if _, err := tx.Exec(bulkUpdateDnssecFieldsSql, int(k.Flags), k.Algorithm,
					k.Creator, k.PrivateKey, k.KeyRR, k.Comment, k.PublishedAt, k.ActiveAt,
					k.RetiredAt, nullableInt64(k.ActiveSeq), zone, int(k.Keyid)); err != nil {
					return nil, fmt.Errorf("replacing DNSSEC key %s keyid %d: %v", zone, k.Keyid, err)
				}
				out = append(out, BulkKeyDisposition{Name: zone, Keyid: k.Keyid,
					Status: BulkStatusReplaced, Detail: strings.Join(diffs, ", ")})
			}
		}
	}
	ok = true
	return out, nil
}

// BulkImportSig0 is the SIG(0) counterpart of BulkImportDnssec.
//
// It also invalidates the in-memory KeystoreSig0Cache for every key it actually
// changes. GetSig0Keys is read-through against that cache, and every other
// SIG(0) write path drops the affected entries — without this a bulk import on
// a RUNNING daemon would leave it signing UPDATEs with the superseded key until
// the next restart. (Pre-load runs before anything populates the cache, so this
// matters only on the live API path.) Invalidation goes through
// invalidateSig0Cache, which holds sig0CacheMu.
func (kdb *KeyDB) BulkImportSig0(tx *Tx, keys []BulkSig0Key, force bool) (dispositions []BulkKeyDisposition, err error) {
	return kdb.bulkImportSig0(tx, keys, force, "")
}

// bulkImportSig0 is BulkImportSig0 for the application client app, when app
// is not "": a key for a zone that is not its own is refused, as in
// bulkImportDnssec.
func (kdb *KeyDB) bulkImportSig0(tx *Tx, keys []BulkSig0Key, force bool, app string) (dispositions []BulkKeyDisposition, err error) {
	// Whether WE own the transaction decides who invalidates the SIG(0) cache.
	// If we do, we can only safely do it after our own commit (below). If the
	// caller does, the commit happens after we return, so the caller must do it
	// -- it has the dispositions and can see which names changed. Invalidating
	// here in that case would leave a window for a concurrent read-through
	// GetSig0Keys to repopulate from pre-commit rows, which is the failure this
	// invalidation exists to prevent.
	ownTx := tx == nil
	var invalidate []string

	tx, done, err := kdb.bulkTx(tx, "BulkImportSig0")
	if err != nil {
		return nil, err
	}
	var ok bool
	// A commit failure must not be reported as a successful import. Clear the
	// dispositions too: "imported" for rows that were rolled back is worse than
	// no answer, because it is the answer an operator acts on.
	defer func() {
		if cerr := done(ok); cerr != nil && err == nil {
			dispositions, err = nil, cerr
		}
		if err == nil && ownTx {
			for _, zone := range invalidate {
				kdb.invalidateSig0Cache(zone)
			}
		}
	}()

	out := make([]BulkKeyDisposition, 0, len(keys))
	for _, k := range keys {
		// As in bulkImportDnssec: a new row under the canonical name, an
		// existing one as stored.
		zone := canonicalKeyName(dns.Fqdn(k.Zone))
		if why := appBulkKeyRefusal(app, k.Zone); why != "" {
			out = append(out, BulkKeyDisposition{Name: zone, Keyid: k.Keyid, Status: BulkStatusRefused, Detail: why})
			continue
		}
		// A JWK is looked at only once the key may be added. Its RR is the
		// one checked against k.Zone below.
		if err := resolveBulkJWK(dns.TypeKEY, k.JWK, &k.PrivateKey, &k.KeyRR); err != nil {
			return nil, fmt.Errorf("%s keyid %d: %w", zone, k.Keyid, err)
		}
		canonRR, err := validateSig0KeyRR(k)
		if err != nil {
			return nil, fmt.Errorf("%s keyid %d: %v", zone, k.Keyid, err)
		}
		k.KeyRR = canonRR
		if zone, err = storedKeyName(tx, "Sig0KeyStore", zone, k.Keyid); err != nil {
			return nil, err
		}

		var (
			curState, curAlg                          string
			curCreator, curPriv, curKeyRR, curComment sql.NullString
			curParentState                            int
		)
		row := tx.QueryRow(bulkSelectSig0Sql, zone, int(k.Keyid))
		scanErr := row.Scan(&curState, &curAlg, &curCreator, &curPriv, &curKeyRR,
			&curComment, &curParentState)

		switch {
		case scanErr == sql.ErrNoRows:
			if _, err := tx.Exec(bulkInsertSig0Sql, zone, k.State, int(k.Keyid), k.Algorithm,
				k.Creator, k.PrivateKey, k.KeyRR, k.Comment, int(k.ParentState)); err != nil {
				return nil, fmt.Errorf("inserting SIG(0) key %s keyid %d: %v", zone, k.Keyid, err)
			}
			out = append(out, BulkKeyDisposition{Name: zone, Keyid: k.Keyid, Status: BulkStatusImported, keyRR: k.KeyRR})

		case scanErr != nil:
			return nil, fmt.Errorf("reading SIG(0) key %s keyid %d: %v", zone, k.Keyid, scanErr)

		default:
			diffs := diffFields(
				field{"state", curState, k.State},
				field{"algorithm", curAlg, k.Algorithm},
				field{"creator", curCreator.String, k.Creator},
				field{"privatekey", curPriv.String, k.PrivateKey},
				field{"keyrr", curKeyRR.String, k.KeyRR},
				field{"comment", curComment.String, k.Comment},
				field{"parent_state", fmt.Sprint(curParentState), fmt.Sprint(k.ParentState)},
			)
			switch {
			case len(diffs) == 0:
				out = append(out, BulkKeyDisposition{Name: zone, Keyid: k.Keyid, Status: BulkStatusUnchanged})
			case !force:
				out = append(out, BulkKeyDisposition{Name: zone, Keyid: k.Keyid,
					Status: BulkStatusConflict, Detail: strings.Join(diffs, ", ")})
			default:
				if _, err := tx.Exec(bulkUpdateSig0Sql, k.State, k.Algorithm, k.Creator,
					k.PrivateKey, k.KeyRR, k.Comment, int(k.ParentState), zone, int(k.Keyid)); err != nil {
					return nil, fmt.Errorf("replacing SIG(0) key %s keyid %d: %v", zone, k.Keyid, err)
				}
				out = append(out, BulkKeyDisposition{Name: zone, Keyid: k.Keyid,
					Status: BulkStatusReplaced, Detail: strings.Join(diffs, ", "), keyRR: k.KeyRR})
			}
		}
	}
	// changedZones is the same filter-and-dedupe rule, already written once.
	// Two copies drift.
	invalidate = changedZones(out)
	ok = true
	return out, nil
}

// invalidateSig0Cache drops every cached state entry for one zone, mirroring
// what Sig0KeyMgmt schedules after add/generate/delete/setstate (applied after
// the owning transaction commits). Safe for concurrent GetSig0Keys.
func (kdb *KeyDB) invalidateSig0Cache(zone string) {
	kdb.sig0CacheMu.Lock()
	defer kdb.sig0CacheMu.Unlock()
	kdb.sig0CacheGen++
	if kdb.KeystoreSig0Cache == nil {
		return
	}
	for _, state := range []string{Sig0StateCreated, Sig0StatePublished, Sig0StateActive, Sig0StateRetired} {
		delete(kdb.KeystoreSig0Cache, zone+"+"+state)
	}
}

// TsigBulkPolicy says how a bulk import must treat keys the YAML config owns.
//
// The YAML is the ultimate truth for a TSIG key: SyncConfigTsigKeys reconciles
// the keystore against this host's keys.tsig on every boot, inserting what the
// config declares and DELETING every origin=config row it does not. So the
// question a bulk import has to answer is not "is this row marked
// origin=config" but "is this key STILL in the config". A leftover config row
// for a key the operator has since removed is config-managed by nothing but its
// own stale origin column, and is deleted at the next boot either way --
// refusing to touch it would be protecting a row that is already condemned.
type TsigBulkPolicy struct {
	// StillInConfig reports whether name is currently declared in keys.tsig.
	//
	// A nil predicate means the caller cannot answer the question, and the
	// config-ownership rules are then not applied. Pre-load passes nil and MUST:
	// it runs before LoadTsigKeys (main_initfuncs.go:151 vs :156), so the live
	// TSIG store is still empty and the predicate would answer "not in config"
	// for every key, including every key that is. Pre-load compensates by
	// forcing each restored key to origin=api, so it cannot mint a config row by
	// any route.
	StillInConfig func(name string) bool

	// AppClient, when set, is the application client the import runs for
	// (design 4.6, 4.7): every key it adds or replaces gets API owner
	// cert:<AppClient> and origin api, whatever the payload says, and a
	// key of another API owner is never written: one with the same secret
	// and algorithm is unchanged and keeps its owner, any other is refused.
	AppClient string
}

// BulkImportTsig is the TSIG counterpart. Callers that hold the live TSIG cache
// (the API handler) must refresh it afterwards; pre-load runs before the cache
// is built, so it has nothing to invalidate.
func (kdb *KeyDB) BulkImportTsig(tx *Tx, keys []BulkTsigKey, force bool, policy TsigBulkPolicy) (dispositions []BulkKeyDisposition, err error) {
	tx, done, err := kdb.bulkTx(tx, "BulkImportTsig")
	if err != nil {
		return nil, err
	}
	var ok bool
	// A commit failure must not be reported as a successful import. Clear the
	// dispositions too: "imported" for rows that were rolled back is worse than
	// no answer, because it is the answer an operator acts on.
	defer func() {
		if cerr := done(ok); cerr != nil && err == nil {
			dispositions, err = nil, cerr
		}
	}()

	out := make([]BulkKeyDisposition, 0, len(keys))
	for _, k := range keys {
		// Canonicalised on write with tsigKeyKey(...), which
		// is what insertTsigKeystore and updateTsigKeystore use. Naming the
		// function rather than saying "the same way they do it": that sentence
		// was true when it was written, stopped being true the moment those two
		// moved off dns.CanonicalName, and nothing would have said so -- this is
		// a SQL bind, not a map key, so the namecheck gate cannot see it.
		//
		// The difference is not cosmetic. dns.CanonicalName rewrites every octet
		// that is not valid UTF-8 into U+FFFD, so bulk would store a name under
		// a mangled key while every other writer stores it under its own bytes,
		// and a later lookup through the converted path would miss.
		//
		// Bulk import used to store both columns verbatim, which made it
		// the one writer in the tree producing non-canonical rows: an undotted
		// "hmac-sha256" (or a differently-cased key name) landed beside the
		// dotted, lowercased rows every other path writes. Nothing then MATCHED
		// on a plain string compare -- including the diff below, which reported a
		// spurious "algorithm" conflict against a row that named the same
		// algorithm, and under --force rewrote the row into the non-canonical
		// form.
		name := tsigKeyKey(k.Keyname)
		algo := tsigKeyKey(k.Algorithm)
		// Full validation, not just the two emptiness checks this used to do:
		// bulk import was the only way into the keystore that skipped
		// validateTsigKeySpec, so an unsupported algorithm or a secret that is
		// not valid base64 imported clean and failed later, at signing time,
		// nowhere near the import that caused it.
		if err := validateTsigKeySpec(k.Keyname, k.Algorithm, k.Secret); err != nil {
			return nil, fmt.Errorf("TSIG key %s: %v", name, err)
		}
		owner := k.Owner
		origin := k.Origin
		if policy.AppClient != "" {
			owner, origin = ApiOwnerCertPrefix+policy.AppClient, "api"
		}
		if origin == "" {
			// "api", not "import". Only config and api are accepted origins:
			// TsigKeyMgmt setowner/delete refuse anything else, so a key stored
			// as "import" would be in the keystore and unmanageable. This is the
			// same trap as the origin=config pre-load bug -- a key that is
			// present, looks fine, and cannot be operated on.
			origin = "api"
		}

		var (
			curAlg, curSecret, curOrigin           string
			curOwner, curCreator, curCreated, curC sql.NullString
		)
		row := tx.QueryRow(bulkSelectTsigSql, name)
		scanErr := row.Scan(&curAlg, &curSecret, &curOrigin, &curOwner, &curCreator, &curCreated, &curC)

		// A real read failure is handled HERE, before any policy branch. The
		// switch below also catches it, but the config-ownership check can
		// `continue` past that switch -- so a failed read on a config-declared
		// key was reported as an ordinary conflict ("key is declared in
		// keys.tsig..."), with a nil error for the import as a whole. A database
		// that cannot be read must not be indistinguishable from a policy
		// refusal.
		if scanErr != nil && scanErr != sql.ErrNoRows {
			return nil, fmt.Errorf("reading TSIG key %s: %v", name, scanErr)
		}

		// Another API owner's key, the config's included, is not the
		// application's to write, and whether it is the same key is all it
		// learns about it: identical (4.7: a no-op that keeps its owner),
		// or refused, whatever force says.
		if scanErr == nil && policy.AppClient != "" && !appTsigKeyIsOwn(policy.AppClient,
			TsigKeystoreRow{Owner: curOwner.String, Origin: curOrigin}) {
			if curSecret == k.Secret && tsigKeyKey(curAlg) == algo {
				out = append(out, BulkKeyDisposition{Name: name, Status: BulkStatusUnchanged})
			} else {
				out = append(out, BulkKeyDisposition{Name: name, Status: BulkStatusRefused,
					Detail: appTsigTaken(policy.AppClient)})
			}
			continue
		}

		if policy.StillInConfig != nil {
			// The config declares this key, so the config owns it -- whatever the
			// origin column happens to say, and whether or not a row exists yet.
			// Checked before the diff and regardless of force: force overrides
			// "this differs", not "this is not yours to change".
			if policy.StillInConfig(name) {
				out = append(out, BulkKeyDisposition{Name: name, Status: BulkStatusConflict,
					Detail: "key is declared in keys.tsig and the config is authoritative for it; change it there"})
				continue
			}
			// Not in the config, so it must not claim to be config-managed.
			// origin=config for an undeclared key is simply a false statement,
			// and a self-deleting one: SyncConfigTsigKeys drops every config row
			// that keys.tsig does not name, so the import would be reported as
			// successful and be gone by the next boot. Stored as api instead,
			// which is both true and durable. When this rewrites an existing
			// config row the origin shows up in the diff below, so it surfaces as
			// a conflict unless the operator forces it.
			if origin == "config" {
				origin = "api"
			}
		}

		switch {
		case scanErr == sql.ErrNoRows:
			if _, err := tx.Exec(bulkInsertTsigSql, name, algo, k.Secret, origin,
				owner, k.Creator, k.CreatedAt, k.Comment); err != nil {
				return nil, fmt.Errorf("inserting TSIG key %s: %v", name, err)
			}
			out = append(out, BulkKeyDisposition{Name: name, Status: BulkStatusImported})

		case scanErr != nil:
			return nil, fmt.Errorf("reading TSIG key %s: %v", name, scanErr)

		default:
			diffs := diffFields(
				// Both sides canonical: a stored "hmac-sha256." and an offered
				// "hmac-sha256" name the same algorithm and must not read as a
				// difference. Pre-existing rows written by the old verbatim path
				// can hold either spelling, so this also stops them showing up as
				// permanent phantom conflicts on every re-import.
				field{"algorithm", tsigKeyKey(curAlg), algo},
				field{"secret", curSecret, k.Secret},
				field{"origin", curOrigin, origin},
				field{"owner", curOwner.String, owner},
				field{"creator", curCreator.String, k.Creator},
				field{"created_at", curCreated.String, k.CreatedAt},
				field{"comment", curC.String, k.Comment},
			)
			switch {
			case len(diffs) == 0:
				out = append(out, BulkKeyDisposition{Name: name, Status: BulkStatusUnchanged})
			case !force:
				out = append(out, BulkKeyDisposition{Name: name, Status: BulkStatusConflict,
					Detail: strings.Join(diffs, ", ")})
			default:
				if _, err := tx.Exec(bulkUpdateTsigSql, algo, k.Secret, origin, owner,
					k.Creator, k.CreatedAt, k.Comment, name); err != nil {
					return nil, fmt.Errorf("replacing TSIG key %s: %v", name, err)
				}
				out = append(out, BulkKeyDisposition{Name: name, Status: BulkStatusReplaced,
					Detail: strings.Join(diffs, ", ")})
			}
		}
	}
	ok = true
	return out, nil
}

// --- helpers -----------------------------------------------------------

// bulkTx returns the transaction to use plus a finisher. When the caller
// supplied a transaction the finisher is a no-op (the caller owns commit);
// otherwise it commits on success and rolls back on failure. An import is
// all-or-nothing: a partially-restored keystore is the state nobody can reason
// about.
// The finisher RETURNS the commit error rather than only logging it. It used to
// be a func(bool), which gave it nowhere to report to: a failed commit was
// logged and the caller returned a nil error together with a full set of
// "imported" dispositions, though nothing had been written. That reached the
// startup path directly -- PreloadKeystore treats a nil error as a completed
// pre-load -- so a commit failure at boot would have produced exactly the
// outcome this whole feature exists to prevent: a signed zone coming up against
// an empty keystore, minting its own keys, and publishing a DNSKEY set no
// parent DS matches. Silently, and having just claimed success.
func (kdb *KeyDB) bulkTx(tx *Tx, who string) (*Tx, func(bool) error, error) {
	if tx != nil {
		return tx, func(bool) error { return nil }, nil
	}
	newTx, err := kdb.Begin(who)
	if err != nil {
		return nil, nil, fmt.Errorf("%s: begin: %v", who, err)
	}
	return newTx, func(ok bool) error {
		if ok {
			if err := newTx.Commit(); err != nil {
				lgSigner.Error("bulk keystore import commit failed", "who", who, "err", err)
				return fmt.Errorf("%s: commit: %v", who, err)
			}
			return nil
		}
		newTx.Rollback()
		return nil
	}, nil
}

// summarizeDispositions renders the one-line result an operator reads first.
// Conflicts are named explicitly rather than folded into a count, because a
// conflict means "your file is not what is running" — the one outcome that is
// easy to skim past and expensive to miss.
func summarizeDispositions(ds []BulkKeyDisposition, force bool) string {
	var imported, unchanged, conflicts, replaced, refused int
	for _, d := range ds {
		switch d.Status {
		case BulkStatusImported:
			imported++
		case BulkStatusUnchanged:
			unchanged++
		case BulkStatusConflict:
			conflicts++
		case BulkStatusReplaced:
			replaced++
		case BulkStatusRefused:
			refused++
		}
	}
	msg := fmt.Sprintf("%d key(s) offered: %d imported, %d unchanged", len(ds), imported, unchanged)
	if force {
		msg += fmt.Sprintf(", %d replaced", replaced)
	}
	if conflicts > 0 {
		msg += fmt.Sprintf(", %d SKIPPED as conflicting (already in the keystore with different content; --force to overwrite)", conflicts)
	}
	// Each refused key's line says why; the summary stays within one line.
	if refused > 0 {
		msg += fmt.Sprintf(", %d REFUSED", refused)
	}
	return msg
}

// changedZones lists the distinct zones a bulk import actually altered, so the
// caller can republish their signing-key sets after commit. Unchanged and
// conflicting keys are excluded: nothing about those zones moved.
func changedZones(ds []BulkKeyDisposition) []string {
	seen := map[string]bool{}
	var out []string
	for _, d := range ds {
		if d.Status != BulkStatusImported && d.Status != BulkStatusReplaced {
			continue
		}
		if seen[d.Name] {
			continue
		}
		seen[d.Name] = true
		out = append(out, d.Name)
	}
	return out
}

type field struct {
	name string
	have string
	want string
}

// diffFields names the fields where the stored value and the offered value
// disagree. The names, not the values, are reported: a diff on "privatekey"
// must not print key material into a log.
func diffFields(fs ...field) []string {
	var out []string
	for _, f := range fs {
		if f.have != f.want {
			out = append(out, f.name)
		}
	}
	return out
}

func nullableInt64(v *int64) interface{} {
	if v == nil {
		return nil
	}
	return *v
}

func nullInt64String(v sql.NullInt64) string {
	if !v.Valid {
		return ""
	}
	return fmt.Sprint(v.Int64)
}

func ptrInt64String(v *int64) string {
	if v == nil {
		return ""
	}
	return fmt.Sprint(*v)
}

// validateBulkPrivateKey checks that the private half is what the keystore
// column expects: PKCS#8 PEM. It does NOT parse the key — IsPEMFormat only looks
// at the armour — so the "never parse a private key" property that lets an
// unknown algorithm restore correctly is preserved.
//
// The check earns its place because bulk import writes the blob through
// verbatim. The single-key `keystore <class> import` accepts BIND-format
// private keys too and converts them (PrepareKeyCache), so a BIND blob in an
// export directory is a plausible mistake — and without this it would be stored
// happily and only fail much later, at signing time.
func validateBulkPrivateKey(privkey string) error {
	if strings.TrimSpace(privkey) == "" {
		return fmt.Errorf("no private key material")
	}
	if !IsPEMFormat(privkey) {
		return fmt.Errorf("private key is not PKCS#8 PEM; for BIND-format keys use 'keystore <class> bulk-convert', " +
			"which converts a whole directory, or 'keystore <class> import' for a single key")
	}
	return nil
}

// validKeyState reports whether state is one this codebase actually recognises.
//
// Without this, a manifest typo such as "activ" imports cleanly and the row is
// then invisible to every state-scoped query. The zone finds no active key,
// mints a replacement, and publishes a DNSKEY set the parent DS does not match
// -- the precise failure this whole feature exists to prevent, reached through
// a single missing letter that nothing ever complained about.
func validKeyState(state string, allowed []string) error {
	for _, a := range allowed {
		if state == a {
			return nil
		}
	}
	return fmt.Errorf("unknown key state %q (known: %s)", state, strings.Join(allowed, ", "))
}

var dnssecKeyStates = []string{
	DnskeyStateCreated, DnskeyStatePublished, DnskeyStateDsPublished,
	DnskeyStateStandby, DnskeyStateActive, DnskeyStateRetired, DnskeyStateRemoved,
}

var sig0KeyStates = []string{
	Sig0StateCreated, Sig0StatePublished, Sig0StateActive, Sig0StateRetired,
}

// validateDnssecKeyRR checks a wire key and returns its DNSKEY in canonical
// presentation form. The caller must store the returned string rather than
// k.KeyRR: a payload assembled by hand, or by a tdns old enough to have copied
// .key files verbatim, can carry dnssec-keygen's ";" comment header, and every
// check below would still pass -- dns.NewRR skips comments, so the record parses
// and all the metadata matches. Storing that text put the comment in the
// keystore's keyrr column, where "keystore dnssec list" showed it in place of
// the DNSKEY.
func validateDnssecKeyRR(k BulkDnssecKey) (string, error) {
	if err := validateBulkPrivateKey(k.PrivateKey); err != nil {
		return "", err
	}
	rr, err := dns.NewRR(k.KeyRR)
	if err != nil {
		return "", fmt.Errorf("unparsable DNSKEY RR: %v", err)
	}
	if rr == nil {
		return "", fmt.Errorf("no DNSKEY RR found")
	}
	dnskey, isDnskey := rr.(*dns.DNSKEY)
	if !isDnskey {
		return "", fmt.Errorf("expected a DNSKEY RR, got %s", dns.TypeToString[rr.Header().Rrtype])
	}
	if !core.EqualNames(dnskey.Header().Name, dns.Fqdn(k.Zone)) {
		return "", fmt.Errorf("DNSKEY owner %q does not match zone %q", dnskey.Header().Name, dns.Fqdn(k.Zone))
	}
	if dnskey.Flags != k.Flags {
		return "", fmt.Errorf("DNSKEY flags %d do not match the recorded flags %d", dnskey.Flags, k.Flags)
	}
	if tag := dnskey.KeyTag(); tag != k.Keyid {
		return "", fmt.Errorf("DNSKEY keytag %d does not match the recorded keyid %d", tag, k.Keyid)
	}
	if name, ok := dns.AlgorithmToString[dnskey.Algorithm]; ok && !strings.EqualFold(name, k.Algorithm) {
		return "", fmt.Errorf("DNSKEY algorithm %s does not match the recorded algorithm %s", name, k.Algorithm)
	}
	// Everything above is metadata: it would pass just as happily on a manifest
	// entry that files one zone's public key beside another zone's private key,
	// and the zone would then publish this DNSKEY while signing with a key
	// nobody can verify against it.
	//
	// Opportunistic by design. A "checked=false" result means this binary
	// cannot load the algorithm, not that the key is good -- which preserves
	// the property the whole import path is built on: a key whose algorithm is
	// not linked still restores, so pre-load remains safe to run before any
	// zone is bound. On a build that could actually serve the zone, the check
	// runs.
	if _, err := VerifyStoredKeyPair(k.PrivateKey, dnskey); err != nil {
		return "", err
	}
	if err := validKeyState(k.State, dnssecKeyStates); err != nil {
		return "", err
	}
	return dnskey.String(), nil
}

// validateSig0KeyRR is the KEY-RR counterpart of validateDnssecKeyRR, and
// returns the canonical KEY for the same reason: see that function.
func validateSig0KeyRR(k BulkSig0Key) (string, error) {
	if err := validateBulkPrivateKey(k.PrivateKey); err != nil {
		return "", err
	}
	rr, err := dns.NewRR(k.KeyRR)
	if err != nil {
		return "", fmt.Errorf("unparsable KEY RR: %v", err)
	}
	if rr == nil {
		return "", fmt.Errorf("no KEY RR found")
	}
	key, isKey := rr.(*dns.KEY)
	if !isKey {
		return "", fmt.Errorf("expected a KEY RR, got %s", dns.TypeToString[rr.Header().Rrtype])
	}
	if !core.EqualNames(key.Header().Name, dns.Fqdn(k.Zone)) {
		return "", fmt.Errorf("KEY owner %q does not match zone %q", key.Header().Name, dns.Fqdn(k.Zone))
	}
	if tag := key.KeyTag(); tag != k.Keyid {
		return "", fmt.Errorf("KEY keytag %d does not match the recorded keyid %d", tag, k.Keyid)
	}
	if name, ok := dns.AlgorithmToString[key.Algorithm]; ok && !strings.EqualFold(name, k.Algorithm) {
		return "", fmt.Errorf("KEY algorithm %s does not match the recorded algorithm %s", name, k.Algorithm)
	}
	// Same reasoning as validateDnssecKeyRR: the checks above are all metadata,
	// and a SIG(0) key that cannot verify against its own public half signs
	// UPDATEs nobody will accept. dns.KEY embeds DNSKEY, and the signature
	// maths is identical.
	if _, err := VerifyStoredKeyPair(k.PrivateKey, &key.DNSKEY); err != nil {
		return "", err
	}
	if err := validKeyState(k.State, sig0KeyStates); err != nil {
		return "", err
	}
	return key.String(), nil
}
