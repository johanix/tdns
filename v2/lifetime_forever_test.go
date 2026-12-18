package tdns

import (
	"testing"
)

// "forever" is a large FINITE number, chosen so RenderLifetime can print it back
// as "forever". The roll decisions tested only for zero, so a policy saying
// forever scheduled a roll after about 417 days -- and nothing the operator can
// read said so, because the config says forever and the API renders forever
// (#567).
func TestForeverNeverSchedulesARoll(t *testing.T) {
	for _, tc := range []struct {
		name string
		secs uint32
		want bool
	}{
		{"unset", 0, false},
		{"forever", ForeverLifetimeSecs, false},
		{"a real lifetime", uint32(90 * 24 * 3600), true},
		{"one second short of forever", ForeverLifetimeSecs - 1, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := LifetimeSchedulesRoll(tc.secs); got != tc.want {
				t.Errorf("LifetimeSchedulesRoll(%d) = %v, want %v", tc.secs, got, tc.want)
			}
		})
	}
}

// The built-in default says it schedules no automatic rollovers. That is now
// true; it was not before.
func TestBuiltinDefaultPolicySchedulesNoRollovers(t *testing.T) {
	pol := BuiltinDefaultDnssecPolicy()
	for _, tc := range []struct {
		role string
		secs uint32
	}{
		{"KSK", pol.KSK.Lifetime},
		{"ZSK", pol.ZSK.Lifetime},
	} {
		if LifetimeSchedulesRoll(tc.secs) {
			t.Errorf("the built-in default policy schedules a %s roll after %s,"+
				" while documenting itself as making no automatic key rollovers",
				tc.role, RenderLifetime(tc.secs))
		}
	}
}
