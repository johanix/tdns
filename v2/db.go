/*
 * Copyright (c) 2024 Johan Stenstam, johani@johani.org
 */

package tdns

import (
	"database/sql"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	core "github.com/johanix/tdns/v2/core"
	_ "github.com/mattn/go-sqlite3"
)

// keystoreBusyTimeoutMs is how long a keystore statement waits for a lock that
// another connection holds before it fails with "database is locked". The same
// bound is how long KeyDB.Begin waits for another transaction's Ctx to clear.
const keystoreBusyTimeoutMs = 5000

// keystoreBeginWait is how long Begin waits for an in-progress transaction.
// Tests may shorten it; production keeps the busy-timeout bound.
var keystoreBeginWait = time.Duration(keystoreBusyTimeoutMs) * time.Millisecond

// ErrKeyDBBusy is Begin's error when another transaction did not end within
// keystoreBeginWait. It says nothing about the request that waited: the same
// request may well succeed once the holder is done, so a caller that can retry
// later should.
var ErrKeyDBBusy = errors.New("KeyDB.Begin timed out waiting")

// keystoreDSN is the DSN NewKeyDB opens the sqlite keystore at path with.
// The options apply to every connection the pool opens:
//
//   - _busy_timeout: a statement that meets a lock waits this long for it.
//     The driver's default is the same 5 s; it is named here so that a
//     driver change cannot lower it.
//   - _txlock=immediate: Begin takes the write lock at BEGIN, where the busy
//     timeout covers the wait. A deferred transaction that reads and then
//     writes must upgrade its lock half way, and when another connection
//     writes at that moment SQLite fails the write at once, without waiting:
//     the busy timeout cannot help there.
//
// The path goes into a URI, so the characters that SQLite's URI parser or the
// driver's option split would read as syntax are escaped. An absolute path
// gets an empty authority (file:///...), so a path that starts with "//" is
// not read as a host.
func keystoreDSN(path string) string {
	p := strings.NewReplacer("%", "%25", "?", "%3f", "#", "%23").Replace(path)
	if strings.HasPrefix(p, "/") {
		p = "//" + p
	}
	return fmt.Sprintf("file:%s?_busy_timeout=%d&_txlock=immediate", p, keystoreBusyTimeoutMs)
}

func (tx *Tx) Commit() error {
	// log.Printf("---> Committing KeyDB transaction: %s", tx.context)
	// Claimed before the end itself: database/sql marks the tx done before
	// the driver call, so a racing second end could otherwise return first
	// and clear Ctx while this one still runs.
	if !tx.ended.CompareAndSwap(false, true) {
		return sql.ErrTxDone
	}
	err := tx.Tx.Commit()
	tx.KeyDB.clearTxCtx()
	if err != nil {
		lgConfig.Error("error committing KeyDB transaction", "context", tx.context, "err", err)
		return err
	}
	for _, f := range tx.afterCommit {
		f()
	}
	return nil
}

// OnCommit registers f to run once tx has committed, and not at all if it is
// rolled back: for work that must not happen before the change is visible to
// other connections, such as dropping a cache entry that a reader could
// otherwise refill from the old row.
func (tx *Tx) OnCommit(f func()) {
	tx.afterCommit = append(tx.afterCommit, f)
}

func (tx *Tx) Rollback() error {
	// log.Printf("<--- Rolling back KeyDB transaction: %s", tx.context)
	if !tx.ended.CompareAndSwap(false, true) {
		return sql.ErrTxDone
	}
	err := tx.Tx.Rollback()
	tx.KeyDB.clearTxCtx()
	if err != nil {
		lgConfig.Error("error rolling back KeyDB transaction", "context", tx.context, "err", err)
	}
	return err
}

// clearTxCtx drops the in-progress Begin context and wakes any waiter.
func (db *KeyDB) clearTxCtx() {
	db.mu.Lock()
	db.Ctx = ""
	if db.txCond != nil {
		db.txCond.Broadcast()
	}
	db.mu.Unlock()
}

func (tx *Tx) Exec(query string, args ...interface{}) (sql.Result, error) {
	// log.Printf("---> Executing KeyDB Exec: %s with args: %v in context: %s", query, args, tx.context)
	result, err := tx.Tx.Exec(query, args...)
	if err != nil {
		lgConfig.Error("error executing KeyDB Exec", "context", tx.context, "err", err)
	}
	return result, err
}

func (tx *Tx) Query(query string, args ...interface{}) (*sql.Rows, error) {
	// log.Printf("---> Executing KeyDB query: %s with args: %v in context: %s", query, args, tx.context)
	rows, err := tx.Tx.Query(query, args...)
	if err != nil {
		lgConfig.Error("error executing KeyDB query", "context", tx.context, "err", err)
	}
	return rows, err
}

func (tx *Tx) QueryRow(query string, args ...interface{}) *sql.Row {
	// log.Printf("Querying row: %s with args: %v in context: %s", query, args, tx.context)
	return tx.Tx.QueryRow(query, args...)
}

func (db *KeyDB) Prepare(q string) (*sql.Stmt, error) {
	return db.DB.Prepare(q)
}

func (db *KeyDB) Begin(context string) (*Tx, error) {
	// log.Printf("---> Beginning KeyDB transaction: %s", context)
	deadline := time.Now().Add(keystoreBeginWait)

	db.mu.Lock()
	if db.txCond == nil {
		db.txCond = sync.NewCond(&db.mu)
	}
	for db.Ctx != "" {
		holder := db.Ctx
		remaining := time.Until(deadline)
		if remaining <= 0 {
			db.mu.Unlock()
			lgConfig.Error("KeyDB.Begin timed out waiting for in-progress transaction",
				"holder", holder, "waiter", context)
			return nil, fmt.Errorf("%w for transaction %q (waiter %q)", ErrKeyDBBusy, holder, context)
		}
		lgConfig.Info("KeyDB.Begin waiting for in-progress transaction",
			"holder", holder, "waiter", context)
		// Wake Wait when the bound elapses so we can return a clear timeout
		// naming both the holder and this waiter. Commit/Rollback Broadcast too.
		timer := time.AfterFunc(remaining, func() {
			db.mu.Lock()
			db.txCond.Broadcast()
			db.mu.Unlock()
		})
		db.txCond.Wait()
		timer.Stop()
	}
	db.Ctx = context
	db.mu.Unlock()

	tx, err := db.DB.Begin()
	if err != nil {
		db.clearTxCtx()
		lgConfig.Error("error beginning transaction", "context", context, "err", err)
		return nil, err
	}
	return &Tx{Tx: tx, KeyDB: db, context: context}, nil
}

func (db *KeyDB) Query(query string, args ...interface{}) (*sql.Rows, error) {
	return db.DB.Query(query, args...)
}

func (db *KeyDB) QueryRow(query string, args ...interface{}) *sql.Row {
	return db.DB.QueryRow(query, args...)
}

func (db *KeyDB) Exec(query string, args ...interface{}) (sql.Result, error) {
	return db.DB.Exec(query, args...)
}

func (db *KeyDB) Close() error {
	return db.DB.Close()
}

// dbSetupTables creates the tables defined in DefaultTables on the given database connection.
// It prepares and executes each table schema; prepare errors are logged and execution errors call log.Fatalf (terminating the process).
// If Globals.Verbose is true, progress is logged. It always returns false.
func dbSetupTables(db *sql.DB) bool {
	lgConfig.Debug("setting up missing tables")

	for t, s := range DefaultTables {
		stmt, err := db.Prepare(s)
		if err != nil {
			Fatal("failed to prepare db schema", "table", t, "schema", s, "err", err)
		}
		_, err = stmt.Exec()
		if err != nil {
			Fatal("failed to set up db schema", "schema", s, "err", err)
		}
	}

	dbMigrateSchema(db)
	dbMigrateData(db)
	return false
}

// dbMigrateData performs one-shot data-shape migrations that need to
// run after dbMigrateSchema has ensured the column shape is correct.
// Each block must be idempotent: re-running on an already-migrated
// database is a no-op.
func dbMigrateData(db *sql.DB) {
	// C16: copy old standby_at values to the new published_at column.
	// The old single-state code stamped standby_at when the engine
	// moved a key into the served zone DNSKEY RRset — what the new
	// state machine calls published_at.
	if dbColumnExists(db, "RolloverKeyState", "published_at") {
		_, err := db.Exec(`UPDATE RolloverKeyState
SET published_at = standby_at
WHERE published_at IS NULL AND standby_at IS NOT NULL AND standby_at != ''`)
		if err != nil {
			lgConfig.Error("data migration: copy standby_at to published_at failed", "err", err)
		}
	}

	// C18: rename existing SEP keys in the old "standby" state to the
	// new "published" state. The old code reached the "standby" string
	// at T_publish (DNSKEY just entered zone, propagation incomplete).
	// The new state machine names that "published" and adds a separate
	// "standby" string for genuine propagated-standby. After this
	// migration, the new TransitionRolloverKskPublishedToStandby will
	// pick up these keys on the next tick and promote them to the new
	// "standby" once their propagation gate elapses.
	//
	// Idempotence: gated on standby_at being NULL — once the new
	// genuine-standby transition has stamped standby_at on a key, we
	// know it has been through the new state machine and shouldn't be
	// retroactively renamed.
	//
	// SEP-only: ZSK "published" semantics are unchanged.
	_, err := db.Exec(`UPDATE DnssecKeyStore
SET state = 'published'
WHERE state = 'standby' AND (CAST(flags AS INTEGER) & 1) = 1
  AND zonename || '|' || keyid IN (
    SELECT zone || '|' || keyid
    FROM RolloverKeyState
    WHERE standby_at IS NULL OR standby_at = ''
  )`)
	if err != nil {
		lgConfig.Error("data migration: rename old standby SEP keys to published failed", "err", err)
	}

	// Transactional policy reload (P0-2 / Plan B): seed applied_* from existing
	// CLI overrides. A row with a non-empty `policy` was written by set-policy /
	// change-policy AFTER a successful sign, so the zone is known to have been
	// signed under that policy — copy it into the new last-applied columns
	// (source 'command', applied_at = the override's set_at). Config-only zones
	// have no override row and are backfilled at runtime by the refresh engine
	// (§5.5), which can check that the zone is actually signed under intent.
	//
	// Idempotence: gated on applied_policy being unset, so a re-run (or a later
	// applied_* write) is never overwritten.
	if dbColumnExists(db, "ZonePolicyOverride", "applied_policy") {
		_, err := db.Exec(`UPDATE ZonePolicyOverride
SET applied_policy = policy,
    applied_source = 'command',
    applied_at = set_at
WHERE policy IS NOT NULL AND policy != ''
  AND (applied_policy IS NULL OR applied_policy = '')`)
		if err != nil {
			lgConfig.Error("data migration: seed applied_policy from CLI overrides failed", "err", err)
		}
	}

	// draft-ietf-dnsop-delegation-mgmt-via-ddns-03 renamed the bootstrap
	// method at-ns to via-ns, and the signal publication ledger names its
	// publisher by the method (signalSourceViaNs). A row an older tdns wrote
	// says at-ns; left so, withdrawal and the rollover refresh would not
	// count it as the bootstrap's. Idempotent: nothing says at-ns after the
	// first run.
	if n, err := migrateSignalPublicationSource(db); err != nil {
		lgConfig.Error("data migration: renaming the at-ns signal publications to via-ns failed", "err", err)
	} else if n > 0 {
		lgConfig.Info("data migration: renamed the at-ns signal publications to via-ns", "rows", n)
	}

	// The key columns (keyrow.go): pub and sign follow from the state for
	// every row that has them unset. Last, after the state rewrites above,
	// and at every open, so a row an older binary wrote without them gets
	// them back (design R2).
	if n, err := backfillKeyRowFlags(db); err != nil {
		lgConfig.Error("data migration: deriving the key columns from the states failed", "err", err)
	} else if n > 0 {
		lgConfig.Info("data migration: derived pub and sign from the state for key rows that lacked them", "rows", n)
	}
}

// migrateSignalPublicationSource renames the SignalPublication rows whose
// source is the bootstrap method's old name, at-ns, to via-ns
// (signalSourceViaNs), and returns how many it renamed.
func migrateSignalPublicationSource(db *sql.DB) (int64, error) {
	if !dbColumnExists(db, "SignalPublication", "source") {
		return 0, nil
	}
	res, err := db.Exec(`UPDATE SignalPublication SET source = ? WHERE source = 'at-ns'`, signalSourceViaNs)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// dbMigrateSchema adds columns that may be missing from tables created by older schema versions.
// Uses ALTER TABLE ADD COLUMN which is a no-op if the column already exists (SQLite ignores duplicates via error check).
func dbMigrateSchema(db *sql.DB) {
	migrations := []struct {
		table  string
		column string
		ddl    string
	}{
		{"DnssecKeyStore", "published_at", "ALTER TABLE DnssecKeyStore ADD COLUMN published_at TEXT DEFAULT ''"},
		{"DnssecKeyStore", "active_at", "ALTER TABLE DnssecKeyStore ADD COLUMN active_at TEXT DEFAULT ''"},
		{"DnssecKeyStore", "retired_at", "ALTER TABLE DnssecKeyStore ADD COLUMN retired_at TEXT DEFAULT ''"},
		// ZSK active_seq: monotonic per-key roll counter (operator feedback),
		// MAX(active_seq)+1 over the zone's ZSK rows, stamped at standby→active.
		{"DnssecKeyStore", "active_seq", "ALTER TABLE DnssecKeyStore ADD COLUMN active_seq INTEGER"},
		// The mechanism columns beside the lifecycle state (keyrow.go): pub
		// and sign are derived from the state for every row that lacks them
		// at each open (dbMigrateData); ds stays NULL, "unknown", until the
		// state machine that owns the zone writes it.
		{"DnssecKeyStore", "pub", "ALTER TABLE DnssecKeyStore ADD COLUMN pub INTEGER"},
		{"DnssecKeyStore", "sign", "ALTER TABLE DnssecKeyStore ADD COLUMN sign INTEGER"},
		{"DnssecKeyStore", "ds", "ALTER TABLE DnssecKeyStore ADD COLUMN ds INTEGER"},
		{"Sig0KeyStore", "parent_state", "ALTER TABLE Sig0KeyStore ADD COLUMN parent_state INTEGER DEFAULT 0"},
		// Where a delegation row came from: 'asserted' by the child over a
		// delegation-sync channel, or 'observed' in the served zone by the
		// adoption pass (delegation_adopt.go). Every row an older tdns wrote
		// was a child's assertion, so that is the default.
		{"ChildDelegationData", "origin", "ALTER TABLE ChildDelegationData ADD COLUMN origin TEXT NOT NULL DEFAULT 'asserted'"},
		// Which digest computation produced the stored value. Defaults to 0,
		// which is exactly right: every row an older tdns wrote used the
		// pre-RDATA-sort digest, and 0 is the codepoint for that. The compare
		// path reads a foreign variant as "unknown", so those rows re-baseline
		// on the next write instead of accusing the operator of editing a file
		// they never touched.
		{"ZoneFileState", "digest_variant", "ALTER TABLE ZoneFileState ADD COLUMN digest_variant INTEGER NOT NULL DEFAULT 0"},
		// A digest of the content published at the recorded serial, so a
		// restart that loads the same content can serve that serial again
		// (#1006). NULL, "not known", for every row an older tdns wrote, which
		// is exactly right: the restart then lifts past it as before.
		{"OutgoingSerials", "content_digest", "ALTER TABLE OutgoingSerials ADD COLUMN content_digest TEXT"},
		// The digests of the signals the transport-signal pass stored at an
		// owner before the last one (transport_signal_stored.go). Empty, no
		// earlier signal known, for a row written before the column.
		{"TransportSignalStored", "earlier", "ALTER TABLE TransportSignalStored ADD COLUMN earlier TEXT NOT NULL DEFAULT ''"},
		// Rollover overhaul phase 2: softfail-state columns on RolloverZoneState.
		// All NULL/0-default so existing testbed rows remain valid post-migration.
		{"RolloverZoneState", "hardfail_count", "ALTER TABLE RolloverZoneState ADD COLUMN hardfail_count INTEGER NOT NULL DEFAULT 0"},
		{"RolloverZoneState", "next_push_at", "ALTER TABLE RolloverZoneState ADD COLUMN next_push_at TEXT"},
		{"RolloverZoneState", "last_softfail_at", "ALTER TABLE RolloverZoneState ADD COLUMN last_softfail_at TEXT"},
		{"RolloverZoneState", "last_softfail_category", "ALTER TABLE RolloverZoneState ADD COLUMN last_softfail_category TEXT"},
		{"RolloverZoneState", "last_softfail_detail", "ALTER TABLE RolloverZoneState ADD COLUMN last_softfail_detail TEXT"},
		{"RolloverZoneState", "last_success_at", "ALTER TABLE RolloverZoneState ADD COLUMN last_success_at TEXT"},
		{"RolloverZoneState", "last_attempt_started_at", "ALTER TABLE RolloverZoneState ADD COLUMN last_attempt_started_at TEXT"},
		{"RolloverZoneState", "last_poll_at", "ALTER TABLE RolloverZoneState ADD COLUMN last_poll_at TEXT"},
		// Rollover NOTIFY-scheme phase 2: scheme + CDS-cleanup ownership.
		// last_attempt_scheme is diagnostic-only ("UPDATE", "NOTIFY", or
		// "UPDATE,NOTIFY" when a parallel send had at least one wire-level
		// NOERROR). last_published_cds_index_low/high are engine-functional:
		// a non-NULL pair asserts ownership of the current child-apex CDS
		// RRset for cleanup-time comparison.
		{"RolloverZoneState", "last_attempt_scheme", "ALTER TABLE RolloverZoneState ADD COLUMN last_attempt_scheme TEXT"},
		{"RolloverZoneState", "last_published_cds_index_low", "ALTER TABLE RolloverZoneState ADD COLUMN last_published_cds_index_low INTEGER"},
		{"RolloverZoneState", "last_published_cds_index_high", "ALTER TABLE RolloverZoneState ADD COLUMN last_published_cds_index_high INTEGER"},
		// Last-observed DS RRset from the parent-agent poll. Stored as
		// CSV-of-keyids (NOT a rollover_index range) so a polled answer
		// can include keyids that have no RolloverKeyState row (parent
		// has stale DS for a key the child has already removed, for
		// example). Updated on every successful poll regardless of
		// whether the polled set matches the engine's expected set;
		// the operator's "DS observed" status line shows the latest
		// poll rather than the latest confirmed match.
		{"RolloverZoneState", "last_ds_observed_keyids", "ALTER TABLE RolloverZoneState ADD COLUMN last_ds_observed_keyids TEXT"},
		{"RolloverZoneState", "last_ds_observed_at", "ALTER TABLE RolloverZoneState ADD COLUMN last_ds_observed_at TEXT"},
		// Parent's DSYNC RRset advertisement state, snapshotted on every
		// DS delivery (i.e. every push attempt). NULL means
		// "never observed yet"; 0/1 reflect the most recent observation.
		// Used by the auto-rollover status renderer to distinguish
		// "parent doesn't advertise this scheme" from "engine hasn't
		// pushed via this scheme yet".
		{"RolloverZoneState", "parent_advertises_update", "ALTER TABLE RolloverZoneState ADD COLUMN parent_advertises_update INTEGER"},
		{"RolloverZoneState", "parent_advertises_notify", "ALTER TABLE RolloverZoneState ADD COLUMN parent_advertises_notify INTEGER"},
		// KSK algorithm rollover (docs/2026-09-08-ksk-alg-rollover-implementation-plan.md
		// §5.1 + A2). alg_roll_from_alg IS NOT NULL is the single "an
		// algorithm roll is in flight" predicate. new_head is the
		// new-algorithm KSK minted straight into active; old_head is the
		// old-algorithm KSK that stays active through the drain, with
		// old_head_retire_at (stamped at DS confirm) as its removal clock.
		// All NULL for existing rows: no roll in flight.
		{"RolloverZoneState", "alg_roll_from_alg", "ALTER TABLE RolloverZoneState ADD COLUMN alg_roll_from_alg INTEGER"},
		{"RolloverZoneState", "alg_roll_to_alg", "ALTER TABLE RolloverZoneState ADD COLUMN alg_roll_to_alg INTEGER"},
		{"RolloverZoneState", "alg_roll_started_at", "ALTER TABLE RolloverZoneState ADD COLUMN alg_roll_started_at TEXT"},
		{"RolloverZoneState", "alg_roll_new_head_keyid", "ALTER TABLE RolloverZoneState ADD COLUMN alg_roll_new_head_keyid INTEGER"},
		{"RolloverZoneState", "alg_roll_old_head_keyid", "ALTER TABLE RolloverZoneState ADD COLUMN alg_roll_old_head_keyid INTEGER"},
		{"RolloverZoneState", "alg_roll_old_head_retire_at", "ALTER TABLE RolloverZoneState ADD COLUMN alg_roll_old_head_retire_at TEXT"},
		// The KSK algorithm rollover was started against a parent that,
		// by the engine's own last poll, held no DS for the zone
		// (docs/2026-10-06-first-ds-publication-does-not-block.md). 1 =
		// the parent step needs no DS swap and the drain needs no parent
		// DS TTL; cleared to 0 as soon as the parent is seen holding a DS.
		// NULL for existing rows and rolls: an ordinary, secure roll.
		{"RolloverZoneState", "alg_roll_parent_insecure", "ALTER TABLE RolloverZoneState ADD COLUMN alg_roll_parent_insecure INTEGER"},
		// Split of the old "standby" state into "published" (DNSKEY in
		// zone, propagation incomplete) + "standby" (propagation
		// complete, ready for AtomicRollover). published_at carries
		// the moment the DNSKEY entered the served zone — what the
		// old single-state code stored in standby_at.
		//
		// Migration of existing data is handled separately in
		// migrateOldStandbyToPublished (called after the column add)
		// because it requires both copying timestamp values and
		// updating state strings on DnssecKeyStore. Doing that here
		// would mix DDL-style migrations (idempotent column adds) with
		// data-shape migrations (one-shot state transitions).
		{"RolloverKeyState", "published_at", "ALTER TABLE RolloverKeyState ADD COLUMN published_at TEXT"},
		// Transactional policy reload (P0-2 / Plan B): last-applied DNSSEC
		// policy per zone, distinct from the sparse CLI `policy` override.
		// applied_policy is the policy NAME the zone was last successfully
		// signed under; applied_source is 'config' | 'command'; applied_at is
		// the ISO timestamp of that apply. All nullable so existing rows (and
		// config-only zones with no CLI override) migrate without a value —
		// the CLI-row backfill below and the refresh-engine runtime backfill
		// fill them in.
		{"ZonePolicyOverride", "applied_policy", "ALTER TABLE ZonePolicyOverride ADD COLUMN applied_policy TEXT"},
		{"ZonePolicyOverride", "applied_source", "ALTER TABLE ZonePolicyOverride ADD COLUMN applied_source TEXT"},
		{"ZonePolicyOverride", "applied_at", "ALTER TABLE ZonePolicyOverride ADD COLUMN applied_at TEXT"},
		// K-4 code 8 (KEY_VALIDATION_FAILED): the parent's automatic
		// verification of a child SIG(0) key exhausted its attempts. Persisted
		// so the UPDATE-response EDE, a null UPDATE's included, can tell
		// "failed" from "in progress" across a restart. A re-upload of the key replaces
		// the row and so clears it; a successful verification clears it too.
		{"Sig0TrustStore", "validation_failed", "ALTER TABLE Sig0TrustStore ADD COLUMN validation_failed INTEGER NOT NULL DEFAULT 0"},
		{"Sig0TrustStore", "validation_error", "ALTER TABLE Sig0TrustStore ADD COLUMN validation_error TEXT NOT NULL DEFAULT ''"},
		{"Sig0TrustStore", "validation_failed_at", "ALTER TABLE Sig0TrustStore ADD COLUMN validation_failed_at TEXT NOT NULL DEFAULT ''"},
		// draft-ietf-dnsop-delegation-mgmt-via-ddns-03 §"Replay": the SIG(0)
		// inception of the most recent UPDATE accepted for the key, so that an
		// UPDATE with an earlier one is refused across a restart too. Zero is
		// "none recorded yet", which is what every existing row has.
		{"Sig0TrustStore", "last_inception", "ALTER TABLE Sig0TrustStore ADD COLUMN last_inception INTEGER NOT NULL DEFAULT 0"},
		// draft-ietf-dnsop-delegation-mgmt-via-ddns-03 §"Bootstrapping the
		// Child's Key". method: how the key came to be trusted (at-apex,
		// via-ns, unsigned, manual, rollover, file, keystore); '' for a key
		// not trusted yet, and for every existing row, whose method was not
		// recorded. replaces_others: the key came in a bootstrap UPDATE whose
		// DEL ANY KEY takes effect when the key is promoted. known_since: when
		// a key became known, for the bounds on known keys; 0 on an existing
		// row, which the child key sweep stamps with the time it first sees
		// it.
		{"Sig0TrustStore", "method", "ALTER TABLE Sig0TrustStore ADD COLUMN method TEXT NOT NULL DEFAULT ''"},
		{"Sig0TrustStore", "replaces_others", "ALTER TABLE Sig0TrustStore ADD COLUMN replaces_others INTEGER NOT NULL DEFAULT 0"},
		{"Sig0TrustStore", "known_since", "ALTER TABLE Sig0TrustStore ADD COLUMN known_since INTEGER NOT NULL DEFAULT 0"},
	}

	for _, m := range migrations {
		if dbColumnExists(db, m.table, m.column) {
			continue
		}
		_, err := db.Exec(m.ddl)
		if err != nil {
			lgConfig.Error("failed to add column in schema migration", "table", m.table, "column", m.column, "err", err)
		} else {
			lgConfig.Info("added column in schema migration", "table", m.table, "column", m.column)
		}
	}
}

// validTableName checks that a table name contains only safe characters.
func validTableName(name string) bool {
	for _, c := range name {
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_') {
			return false
		}
	}
	return len(name) > 0
}

// dbColumnExists checks whether a column exists in a table using PRAGMA table_info.
func dbColumnExists(db *sql.DB, table, column string) bool {
	if !validTableName(table) {
		return false
	}
	rows, err := db.Query(fmt.Sprintf("PRAGMA table_info(%s)", table))
	if err != nil {
		return false
	}
	defer rows.Close()

	for rows.Next() {
		var cid int
		var name, ctype string
		var notnull int
		var dfltValue sql.NullString
		var pk int
		if err := rows.Scan(&cid, &name, &ctype, &notnull, &dfltValue, &pk); err != nil {
			continue
		}
		if name == column {
			return true
		}
	}
	return false
}

// NewKeyDB creates and initializes a KeyDB backed by the sqlite3 file at dbfile.
// It validates that dbfile is provided, ensures the file is writable, opens the sqlite3 database, and sets up required tables.
// If force is true, existing default tables are dropped before setup.
// On success it returns a KeyDB with caches, an update channel, and Options set to the provided map; on failure it returns an error describing the problem.
func NewKeyDB(dbfile string, force bool, options map[AuthOption]string) (*KeyDB, error) {
	// dbfile := viper.GetString("db.file")
	if dbfile == "" {
		return nil, fmt.Errorf("error: DB filename unspecified")
	}
	lgConfig.Debug("opening TDNS sqlite db", "file", dbfile)
	if err := os.Chmod(dbfile, 0664); err != nil {
		return nil, fmt.Errorf("NewKeyDB: TDNS Error trying to ensure that db %s is writable: %v", dbfile, err)
	}
	db, err := sql.Open("sqlite3", keystoreDSN(dbfile))
	if err != nil {
		return nil, fmt.Errorf("NewKeyDB: TDNS Error from sql.Open: %v", err)
	}
	// WAL: readers do not hold off a writer's commit, and a writer does not
	// block readers. In the rollback journal a commit waits for every reader
	// to finish, and every key-row write is followed by a keystore read
	// (republishSigningKeysForZone). The mode is stored in the file, so it is
	// set once here rather than in the DSN, where every new pooled connection
	// would set it again; an older keystore switches on its first open. Recent
	// commits live in the -wal file next to the keystore until a checkpoint
	// moves them in: a copy of the keystore file alone can miss them. The
	// first statement also opens the file and applies the DSN options. SQLite
	// keeps the old journal mode, without an error, where it cannot use WAL,
	// and the pragma answers with the mode it kept.
	var journalMode string
	if err := db.QueryRow("PRAGMA journal_mode=WAL").Scan(&journalMode); err != nil {
		db.Close()
		return nil, fmt.Errorf("NewKeyDB: opening %s: %v", dbfile, err)
	}
	if !strings.EqualFold(journalMode, "wal") {
		lgConfig.Warn("keystore is not in WAL mode; concurrent writes may fail with \"database is locked\"",
			"file", dbfile, "journal_mode", journalMode)
	}

	if force {
		for table := range DefaultTables {
			if !validTableName(table) {
				return nil, fmt.Errorf("NewKeyDB: invalid table name %q", table)
			}
			sqlcmd := "DROP TABLE " + table
			_, err = db.Exec(sqlcmd)
			if err != nil {
				return nil, fmt.Errorf("NewKeyDB: TDNS Error when dropping table %s: %v", table, err)
			}
		}
	}
	return openKeyDB(db, dbfile, options)
}

// openKeyDB sets up the tables in db and returns the KeyDB on it; dbfile is
// what the KeyDB records as its file. On an error it closes db.
func openKeyDB(db *sql.DB, dbfile string, options map[AuthOption]string) (*KeyDB, error) {
	dbSetupTables(db)
	kdb := &KeyDB{
		DB:                  db,
		DBFile:              dbfile,
		KeystoreSig0Cache:   make(map[string]*Sig0ActiveKeys),
		TruststoreSig0Cache: NewSig0StoreT(),
		UpdateQ:             make(chan UpdateRequest),
	}
	kdb.txCond = sync.NewCond(&kdb.mu)
	kdb.SetOptions(options)
	// Prime the empty-ledger fast path the signal-name reconciler consults on
	// every zone refresh (db_signal_publication.go).
	kdb.RefreshSignalLedgerEmpty()
	// The key columns must say what the states say (design R1).
	if err := kdb.checkKeyColumnsAtOpen(); err != nil {
		db.Close()
		return nil, err
	}
	return kdb, nil
}

func NewSig0StoreT() *Sig0StoreT {
	return &Sig0StoreT{
		Map: core.NewCmap[Sig0Key](),
	}
}

// The truststore cache is filled on a miss from a read made outside any
// transaction. In WAL mode that read sees the last committed row, so while a
// change to the row is still uncommitted -- a child's key being deleted, say
// -- a miss elsewhere reads the row as it was and can cache it. Removing the
// entry inside the transaction does not stop that, and removing it again after
// the commit does not either: a read that began before the commit can store
// its result after that removal. So a change drops the entry once more after
// its commit and moves a generation on, and a fill stores its result only if
// the generation it read before its query is still current.

// generation is read by a cache fill before its database query.
func (s *Sig0StoreT) generation() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.gen
}

// fillIfCurrent caches what a miss read, unless a truststore change has
// committed since gen was read: the read may predate it.
func (s *Sig0StoreT) fillIfCurrent(gen uint64, key string, sk Sig0Key) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.gen == gen {
		s.Map.Set(key, sk)
	}
}

// invalidate drops key and moves the generation on. Called after a commit.
func (s *Sig0StoreT) invalidate(key string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Map.Remove(key)
	s.gen++
}

// dropSig0CacheEntry removes the cache entry of a truststore row that tx
// changes: now, and again once tx has committed (see fillIfCurrent).
func (kdb *KeyDB) dropSig0CacheEntry(tx *Tx, key string) {
	kdb.TruststoreSig0Cache.Map.Remove(key)
	tx.OnCommit(func() { kdb.TruststoreSig0Cache.invalidate(key) })
}
