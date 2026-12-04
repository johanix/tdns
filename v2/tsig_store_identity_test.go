/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package tdns

import "testing"

// TestAReloadReplacesTheTsigKeysAndNotTheStore pins what lets DoTransfer's
// config reads go without confMu (#1149): the TSIG store is one object for the
// life of the process, and a load or a reload changes what is in it, never
// which store conf points at. A reader that does not hold the lock then cannot
// be handed a pointer a reload is replacing.
func TestAReloadReplacesTheTsigKeysAndNotTheStore(t *testing.T) {
	key := func(name string) []TsigDetails {
		return []TsigDetails{{Name: name, Algorithm: "hmac-sha256", Secret: b64Secret16}}
	}
	for _, tc := range []struct {
		name string
		kdb  *KeyDB
	}{
		{"no keystore", nil},
		{"keystore", newTestKeyDB(t)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conf := &Config{}
			conf.Internal.KeyDB = tc.kdb
			conf.Keys.Tsig = key("first.example.")
			if err := conf.LoadTsigKeys(); err != nil {
				t.Fatalf("LoadTsigKeys: %v", err)
			}
			store := conf.Internal.TsigKeyStore
			if store == nil || !store.Has("first.example.") {
				t.Fatal("the first load did not make a store holding the configured key")
			}

			conf.Keys.Tsig = key("second.example.")
			if _, err := conf.reconcileAndRefreshTsigKeys(TsigReconcileOptions{}); err != nil {
				t.Fatalf("reload: %v", err)
			}
			if conf.Internal.TsigKeyStore != store {
				t.Error("a reload replaced the TSIG store; a reader without confMu may hold the old pointer or race the write")
			}
			if !store.Has("second.example.") {
				t.Error("the reload did not put the new key in the store")
			}
			if tc.kdb == nil && store.Has("first.example.") {
				// With a keystore a removed config key is only dropped when
				// the reconcile mode says so; without one the config is the
				// whole store.
				t.Error("the reload kept a key the config no longer has")
			}
		})
	}
}
