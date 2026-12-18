/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package tdns

import (
	"context"
	"time"
)

// noKeyLifecycle is the default slot's answer while nothing is registered:
// no rollover in flight, nothing to wait for, nothing recorded. An
// application that signs registers tdns's engine (keylifecycle.Register);
// StartAuth refuses to start without it.
type noKeyLifecycle struct{}

func (noKeyLifecycle) Run(ctx context.Context, conf *Config) error { return nil }
func (noKeyLifecycle) HoldZone(zone string) func()                 { return func() {} }
func (noKeyLifecycle) PolicyChangeWait(*KeyDB, *ZoneData, *DnssecPolicy, *DnssecPolicy, PolicyApplySource) (string, string, error) {
	return "", "", nil
}
func (noKeyLifecycle) KSKRoll(*KeyDB, string) (KSKRollInfo, error) { return KSKRollInfo{}, nil }
func (noKeyLifecycle) NextKSKRoll(*KeyDB, string, *DnssecPolicy) (time.Time, bool, error) {
	return time.Time{}, false, nil
}
func (noKeyLifecycle) OwnsDS(*ZoneData) bool                                       { return false }
func (noKeyLifecycle) KSKBootstrapped(*KeyDB, string, uint16, *DnssecPolicy) error { return nil }
func (noKeyLifecycle) ZSKActivatedTx(*Tx, string, uint16) error                    { return nil }
func (noKeyLifecycle) ZoneLoaded(context.Context, *ZoneData)                       {}
func (noKeyLifecycle) KeyIndexes(*KeyDB, string) (map[uint16]int, error)           { return nil, nil }
func (noKeyLifecycle) CDSPublished(*KeyDB, string, int, int, bool) error           { return nil }
func (noKeyLifecycle) ReleaseCDS(context.Context, *ZoneData, *KeyDB) error         { return nil }
func (noKeyLifecycle) DSSubmitted(*KeyDB, string, int, int, bool) error            { return nil }
func (noKeyLifecycle) CDSNotified(*KeyDB, string, []uint16, time.Time) error       { return nil }
func (noKeyLifecycle) ParentDsyncSeen(*KeyDB, string, bool, bool) error            { return nil }
