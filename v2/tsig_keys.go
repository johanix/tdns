/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package tdns

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"strings"
	"sync"

	core "github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
)

// TsigKeyStore is the auth-server TSIG secret store, keyed by key NAME (the NSD
// `key:` model — one secret per name). It is the single secret source for
// signing outbound and verifying inbound replication messages. Loaded from the
// keys: config block at startup (LoadTsigKeys) and, later, upserted by the
// dynamic-zone API. It replaces Globals.TsigKeys on the auth replication path;
// Globals.TsigKeys remains only for the CLI/reporter client path.
type TsigKeyStore struct {
	mu   sync.RWMutex
	keys map[string]TsigDetails // name -> {Name, Algorithm, Secret}
}

func NewTsigKeyStore() *TsigKeyStore {
	return &TsigKeyStore{keys: make(map[string]TsigDetails)}
}

// Get returns the key for name. NOKEY, the empty string, and unknown names all
// return (zero, false). Nil-receiver safe.
func (s *TsigKeyStore) Get(name string) (TsigDetails, bool) {
	if s == nil || name == "" || name == NOKEY {
		return TsigDetails{}, false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	d, ok := s.keys[tsigKeyKey(name)]
	return d, ok
}

// Has reports whether a (non-NOKEY) key name is defined.
func (s *TsigKeyStore) Has(name string) bool {
	_, ok := s.Get(name)
	return ok
}

// Add upserts a key by name (used by the dynamic-zone API).
func (s *TsigKeyStore) Add(d TsigDetails) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.keys == nil {
		s.keys = make(map[string]TsigDetails)
	}
	s.keys[tsigKeyKey(d.Name)] = d // canonical (lowercase FQDN) key, matches the wire name
}

// Delete removes a key by name. Used to roll back an inline key that was staged
// into the store but whose add/modify request then failed. Nil-receiver safe.
func (s *TsigKeyStore) Delete(name string) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.keys, tsigKeyKey(name))
}

// Names returns the set of defined key names (used to re-point the catalog
// config-check off Globals.TsigKeys).
func (s *TsigKeyStore) Names() map[string]bool {
	out := map[string]bool{}
	if s == nil {
		return out
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	for n := range s.keys {
		out[n] = true
	}
	return out
}

// ReplaceAll swaps the cache contents for keys (used when loading from the DB).
func (s *TsigKeyStore) ReplaceAll(keys []TsigDetails) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.keys = make(map[string]TsigDetails, len(keys))
	for _, d := range keys {
		s.keys[tsigKeyKey(d.Name)] = d
	}
}

// collectValidConfigTsigKeys returns every complete, non-reserved keys.tsig entry.
// Invalid entries are skipped; the first validation error is returned for logging.
func collectValidConfigTsigKeys(tsig []TsigDetails) ([]TsigDetails, error) {
	var firstErr error
	var out []TsigDetails
	for _, t := range tsig {
		if tsigNameIsReserved(t.Name) {
			if firstErr == nil {
				firstErr = fmt.Errorf("keys.tsig: %q is a reserved sentinel (NOKEY/BLOCKED) and cannot be a key name", t.Name)
			}
			continue
		}
		if err := validateTsigKeySpec(t.Name, t.Algorithm, t.Secret); err != nil {
			if firstErr == nil {
				firstErr = fmt.Errorf("keys.tsig: %w", err)
			}
			continue
		}
		out = append(out, t)
	}
	return out, firstErr
}

// tsigConfigEffectiveOwner returns the owner label for a keys.tsig entry; empty
// owner defaults via the same rule as keystore rows with origin=config.
func tsigConfigEffectiveOwner(t TsigDetails) string {
	if strings.TrimSpace(t.Owner) != "" {
		return t.Owner
	}
	return tsigKeystoreEffectiveOwner(TsigKeystoreRow{Origin: "config"})
}

// LoadTsigKeys loads the in-memory TSIG store. When KeyDB is available the cache
// is built from the TsigKeystore table after syncing keys.tsig into the DB as
// origin=config rows. Without KeyDB (CLI client) keys.tsig alone populates the cache.
func (conf *Config) LoadTsigKeys() error {
	if conf.Internal.KeyDB != nil {
		return conf.loadTsigKeysFromDB()
	}
	return conf.loadTsigKeysFromYAML()
}

// ensureTsigKeyStore returns conf's TSIG store, creating it the first time.
// The store is ONE object for the life of the process: a load or a reload
// replaces what is in it (ReplaceAll, under the store's own lock) and never the
// pointer to it. That is what lets a reader that must not wait for confMu, the
// refresh engine's first load of a secondary (DoTransfer, #1149), read the
// pointer without it: a reload holds confMu while it waits for that goroutine.
//
// Every load runs it first, so the pointer is set by the load at startup, before
// any engine runs, whether or not that load then succeeds.
func (conf *Config) ensureTsigKeyStore() *TsigKeyStore {
	if conf.Internal.TsigKeyStore == nil {
		conf.Internal.TsigKeyStore = NewTsigKeyStore()
	}
	return conf.Internal.TsigKeyStore
}

func (conf *Config) loadTsigKeysFromYAML() error {
	store := conf.ensureTsigKeyStore()
	entries, firstErr := collectValidConfigTsigKeys(conf.Keys.Tsig)
	store.ReplaceAll(entries)
	return firstErr
}

func (conf *Config) loadTsigKeysFromDB() error {
	store := conf.ensureTsigKeyStore()
	kdb := conf.Internal.KeyDB
	entries, firstErr := collectValidConfigTsigKeys(conf.Keys.Tsig)
	if err := kdb.SyncConfigTsigKeys(entries); err != nil {
		return err
	}
	if err := kdb.LoadTsigKeystoreInto(store); err != nil {
		return err
	}
	return firstErr
}

// reconcileAndRefreshTsigKeys runs three-mode config-key reconcile against the DB
// and patches the live cache in place (§6). Caller must hold confMu when mutating
// config during reload.
func (conf *Config) reconcileAndRefreshTsigKeys(opts TsigReconcileOptions) (TsigReconcileResult, error) {
	if conf.Internal.KeyDB == nil {
		err := conf.loadTsigKeysFromYAML()
		return TsigReconcileResult{}, err
	}
	kdb := conf.Internal.KeyDB
	entries, firstErr := collectValidConfigTsigKeys(conf.Keys.Tsig)
	result, err := kdb.ReconcileConfigTsigKeys(entries, opts, conf.tsigKeyReferencedByZone)
	if err != nil {
		return result, err
	}
	if err := ApplyTsigCacheDelta(conf.ensureTsigKeyStore(), kdb, result.TsigCacheDelta); err != nil {
		return result, err
	}
	return result, firstErr
}

// tsigKeyDefined reports whether a primary/notify/ACL key name is acceptable:
// NOKEY (no TSIG) or a name defined in the keys: store.
func (conf *Config) tsigKeyDefined(name string) bool {
	return name == NOKEY || conf.Internal.TsigKeyStore.Has(name)
}

// tsigKeyDeclaredInConfig reports whether name appears in this host's keys.tsig.
//
// Deliberately NOT conf.Internal.TsigKeyStore.Has(). That store is the RUNTIME
// cache: loadTsigKeysFromDB fills it from the whole TsigKeystore table, and the
// dynamic-zone API Add()s into it, so it answers "is this key loaded" -- true
// for api-origin keys just as much as for config ones. Using it to decide
// config ownership made an ordinary API-managed key un-importable, reported as
// a config conflict that force could not clear.
//
// conf.Keys.Tsig IS the declaration, so it cannot drift from the YAML.
//
// The raw list rather than collectValidConfigTsigKeys: an entry the operator
// declared but got wrong is still them saying "this name is mine", and
// answering "not declared" would let an import quietly take a name that the
// next successful config load will then fight over.
//
// Callers must hold confMu; APIkeystore takes it for every tsig-mgmt command.
//
// A nil receiver answers false, i.e. "cannot say", which is the semantics
// TsigBulkPolicy.StillInConfig documents for a caller that cannot answer.
// TsigKeyMgmt treats a nil conf as valid -- its refCount closure guards for it
// -- and it is the same function that hands this method value to
// BulkImportTsig, so without the guard a nil conf panics on the first key of a
// bulk import rather than skipping the ownership policy.
func (conf *Config) tsigKeyDeclaredInConfig(name string) bool {
	if conf == nil {
		return false
	}
	want := tsigKeyKey(name)
	for _, t := range conf.Keys.Tsig {
		if tsigKeyKey(t.Name) == want {
			return true
		}
	}
	return false
}

func tsigNameIsReserved(name string) bool {
	// dns.Fqdn on BOTH sides. The sentinels are written bare ("NOKEY"), name
	// arrives however the caller spelled it, and EqualNames compares names as
	// given -- it deliberately does not absolutise, so comparing a folded FQDN
	// against a bare literal never matches.
	c := tsigKeyKey(name)
	return core.EqualNames(c, dns.Fqdn(NOKEY)) || core.EqualNames(c, dns.Fqdn(BLOCKED))
}

// tsigKeyAcceptable is tsigKeyDefined extended with an optional staged (not yet
// committed) inline key name, so a dynamic add/modify can validate primaries that
// reference an inline key before that key is committed to the live store.
func (conf *Config) tsigKeyAcceptable(name string, staged *TsigDetails) bool {
	if staged != nil && tsigKeyKey(name) == tsigKeyKey(staged.Name) {
		return true
	}
	return conf.tsigKeyDefined(name)
}

// knownTsigAlgo reports whether algo names a supported HMAC TSIG algorithm
// (canonical compare, so "hmac-sha256" and "hmac-sha256." both match).
func knownTsigAlgo(algo string) bool {
	switch tsigKeyKey(algo) {
	case dns.HmacSHA1, dns.HmacSHA224, dns.HmacSHA256, dns.HmacSHA384, dns.HmacSHA512:
		return true
	}
	return false
}

// GenerateTsigSecret returns a base64-encoded random secret sized for algorithm.
func GenerateTsigSecret(algorithm string) (string, error) {
	if !knownTsigAlgo(algorithm) {
		return "", fmt.Errorf("tsig algorithm %q is not a supported HMAC algorithm", algorithm)
	}
	var n int
	switch tsigKeyKey(algorithm) {
	case dns.HmacSHA1:
		n = 20
	case dns.HmacSHA224:
		n = 28
	case dns.HmacSHA256:
		n = 32
	case dns.HmacSHA384:
		n = 48
	case dns.HmacSHA512:
		n = 64
	default:
		return "", fmt.Errorf("tsig algorithm %q is not a supported HMAC algorithm", algorithm)
	}
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("generate tsig secret: %w", err)
	}
	return base64.StdEncoding.EncodeToString(b), nil
}

// validateTsigKeySpec checks an inline (API-supplied) TSIG key before it enters
// the store: a complete, non-reserved name, a supported algorithm, and a base64
// secret. Used by the dynamic-zone add/modify path and the dynamic-config reload.
func validateTsigKeySpec(name, algo, secret string) error {
	if name == "" || secret == "" {
		return fmt.Errorf("tsig key requires both a name and a secret")
	}
	if tsigNameIsReserved(name) {
		return fmt.Errorf("tsig key name %q is a reserved sentinel (NOKEY/BLOCKED)", name)
	}
	if !knownTsigAlgo(algo) {
		return fmt.Errorf("tsig algorithm %q for key %q is not a supported HMAC algorithm", algo, name)
	}
	if _, err := base64.StdEncoding.DecodeString(secret); err != nil {
		return fmt.Errorf("tsig secret for key %q is not valid base64: %w", name, err)
	}
	return nil
}
