package tdns

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"
)

// lifecycleDouble stands in for the key lifecycle, which lives in package
// keylifecycle and so cannot be linked into this package's tests. It answers
// the way a zone the lifecycle is doing nothing with is answered, except
// that a key's index is what seedKeyWithIndex wrote to RolloverKeyState, the
// DS is the lifecycle's for a zone a test hands it (ownDS), and a test can
// make the rollover state unreadable (kskRollErr) or the CDS claim
// unrecordable (claimErr). It records what the root reports to it.
type lifecycleDouble struct {
	noKeyLifecycle
	mu         sync.Mutex
	ownedDS    map[string]bool
	kskRollErr error
	claimErr   error
	reports    []string
}

// lifecycleUnderTest installs a fresh double as the key lifecycle for the
// rest of the test.
func lifecycleUnderTest(t *testing.T) *lifecycleDouble {
	t.Helper()
	prev := currentKeyLifecycle()
	d := &lifecycleDouble{}
	RegisterKeyLifecycle(d)
	t.Cleanup(func() { RegisterKeyLifecycle(prev) })
	return d
}

func (d *lifecycleDouble) ownDS(zone string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.ownedDS == nil {
		d.ownedDS = map[string]bool{}
	}
	d.ownedDS[zone] = true
}

func (d *lifecycleDouble) record(format string, args ...any) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.reports = append(d.reports, fmt.Sprintf(format, args...))
	return nil
}

// reported is what the root has reported so far, one line each.
func (d *lifecycleDouble) reported() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]string(nil), d.reports...)
}

func (d *lifecycleDouble) KSKRoll(*KeyDB, string) (KSKRollInfo, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return KSKRollInfo{}, d.kskRollErr
}

func (d *lifecycleDouble) OwnsDS(zd *ZoneData) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.ownedDS[zd.ZoneName]
}

func (d *lifecycleDouble) KeyIndexes(kdb *KeyDB, zone string) (map[uint16]int, error) {
	rows, err := kdb.DB.Query(`SELECT keyid, rollover_index FROM RolloverKeyState WHERE zone = ?`, zone)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[uint16]int{}
	for rows.Next() {
		var keyid, index int
		if err := rows.Scan(&keyid, &index); err != nil {
			return nil, err
		}
		out[uint16(keyid)] = index
	}
	return out, rows.Err()
}

func (d *lifecycleDouble) CDSPublished(_ *KeyDB, zone string, low, high int, known bool) error {
	d.mu.Lock()
	err := d.claimErr
	d.mu.Unlock()
	if err != nil {
		return err
	}
	return d.record("CDSPublished %s [%d,%d] known=%v", zone, low, high, known)
}

func (d *lifecycleDouble) ReleaseCDS(_ context.Context, zd *ZoneData, _ *KeyDB) error {
	return d.record("ReleaseCDS %s", zd.ZoneName)
}

func (d *lifecycleDouble) DSSubmitted(_ *KeyDB, zone string, low, high int, known bool) error {
	return d.record("DSSubmitted %s [%d,%d] known=%v", zone, low, high, known)
}

func (d *lifecycleDouble) CDSNotified(_ *KeyDB, zone string, keyids []uint16, _ time.Time) error {
	return d.record("CDSNotified %s %v", zone, keyids)
}

func (d *lifecycleDouble) ParentDsyncSeen(_ *KeyDB, zone string, update, notify bool) error {
	return d.record("ParentDsyncSeen %s update=%v notify=%v", zone, update, notify)
}
