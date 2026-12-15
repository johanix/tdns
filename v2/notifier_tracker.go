/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package tdns

import (
	"time"
)

// zoneNotifyRetrySettings resolves a zone's own resend settings from its
// config, for ZoneData's notifyRetries and notifyRetryInterval. Every path
// that builds a zone from config uses it, static and dynamic alike.
func zoneNotifyRetrySettings(zname string, zc *ZoneConf) (*int, time.Duration) {
	where := "zone " + zname
	interval, _ := parseNotifyRetryInterval(where, zc.NotifyRetryInterval)
	return validNotifyRetries(where, zc.NotifyRetries), interval
}

// notifyRetryPolicy returns the zone's resend settings: its own where set, the
// server's otherwise.
func notifyRetryPolicy(zd *ZoneData, t *NotifyTracker) (int, time.Duration) {
	return t.Policy(zd)
}
