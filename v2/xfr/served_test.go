package xfr

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	core "github.com/johanix/tdns/v2/core"
)

// The SOA of a version with the shortest EXPIRE there is: held for 150 s, one
// refresh and one retry at the 60 s minimum and the margin.
func shortLived(t *testing.T, serial uint32) *core.NameMap[OwnerData] {
	t.Helper()
	return testData(t, testRRs(t, fmt.Sprintf("example. 60 IN SOA ns.example. host.example. %d 0 0 1 60", serial)))
}

func installVersion(z *Served, data *core.NameMap[OwnerData], serial uint32) {
	z.mu.Lock()
	defer z.mu.Unlock()
	_, _ = z.install(context.Background(), data, serial, 0)
}

// age makes the copy z holds as old as if d had passed since it was confirmed.
func age(z *Served, d time.Duration) {
	cur := z.current()
	cur.confirmed -= int64(d)
	z.cur.Store(&cur)
}

// heldSecondary is a secondary holding such a version.
func heldSecondary(t *testing.T, onStatus func(ZoneStatus)) *Served {
	t.Helper()
	s := NewServer(ServerConfig{Logger: log.New(io.Discard, "", 0)})
	z, err := s.AddZone(ZoneConfig{Name: testZone, Upstreams: []PeerConf{{Addr: "192.0.2.1"}}, OnStatus: onStatus})
	if err != nil {
		t.Fatal(err)
	}
	installVersion(z, shortLived(t, 100), 100)
	return z
}

// A reader must not pair the expired version with its successor's confirmation
// time.
func TestSnapshotWhileASuccessorIsInstalled(t *testing.T) {
	zones := make([]*Served, 200)
	for i := range zones {
		zones[i] = heldSecondary(t, nil)
	}
	for _, z := range zones {
		age(z, 3*time.Minute)
	}

	var stale atomic.Int32
	for _, z := range zones {
		next := shortLived(t, 101)
		var reading, done atomic.Bool
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			for !done.Load() {
				if snap := z.Snapshot(); snap != nil && snap.Serial == 100 {
					stale.Add(1)
				}
				reading.Store(true)
			}
		}()
		for !reading.Load() {
			runtime.Gosched()
		}
		installVersion(z, next, 101)
		done.Store(true)
		wg.Wait()
	}
	if n := stale.Load(); n != 0 {
		t.Errorf("the expired version was served %d times", n)
	}
}

func TestNoNotifySOAFromAnExpiredCopy(t *testing.T) {
	z := heldSecondary(t, nil)
	if z.NotifySOA() == nil {
		t.Fatal("no SOA from a current copy")
	}
	age(z, 3*time.Minute)
	if soa := z.NotifySOA(); soa != nil {
		t.Errorf("an expired copy is still announced: %s", soa)
	}
}

// A callback may outlast the copy it was told is current. The expiry is told
// before the wait for the next round, and before that round.
func TestSleepReportsACopyAlreadyExpired(t *testing.T) {
	events := make(chan ZoneStatus, 100)
	z := heldSecondary(t, func(st ZoneStatus) { events <- st })
	age(z, 3*time.Minute)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	told := reported{state: ZoneCurrent}
	go func() { defer close(done); z.sleep(ctx, time.Now().Add(time.Hour), &told) }()
	select {
	case st := <-events:
		if st.State != ZoneExpired {
			t.Errorf("told %s", st.State)
		}
	case <-time.After(2 * time.Second):
		t.Error("not told that the copy had expired")
	}
	cancel()
	<-done

	// A NOTIFY already waits: the round it starts may confirm the copy again.
	for range 20 {
		told = reported{state: ZoneCurrent}
		z.wake <- struct{}{}
		if !z.sleep(context.Background(), time.Now().Add(time.Hour), &told) {
			t.Fatal("sleep did not return for the NOTIFY")
		}
		if told.state != ZoneExpired {
			t.Fatal("a round was started with the expiry not told")
		}
	}
}

// A version received after the attempt's time has run out is not served.
func TestNothingIsInstalledPastTheDeadline(t *testing.T) {
	z, err := NewServer(ServerConfig{Logger: log.New(io.Discard, "", 0)}).AddZone(
		ZoneConfig{Name: testZone, Upstreams: []PeerConf{{Addr: "192.0.2.1"}}})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := z.install(ctx, shortLived(t, 1), 1, 0); !errors.Is(err, context.Canceled) || z.Snapshot() != nil {
		t.Errorf("past the deadline: %v, serving %v", err, z.Snapshot() != nil)
	}
	if _, err := z.install(context.Background(), shortLived(t, 1), 1, 0); err != nil || z.Snapshot() == nil {
		t.Errorf("within it: %v", err)
	}
}
