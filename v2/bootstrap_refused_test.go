package tdns

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/johanix/tdns/v2/edns0"
	"github.com/miekg/dns"
)

// A parent that refuses the bootstrap ceremony refuses it: the child does not
// read REFUSED as success. The ceremony handed the refusal back with a nil
// error, and BootstrapWithParent, the BADKEY re-bootstrap and the API's
// bootstrap read only the error. A child whose retired key the parent refused
// (EDE Sig0KeyRetired) logged success and polled the parent five times.
// What a refusal leads to is decided by the RCODE alone.

// ceremonyChild is a child with an active SIG(0) key, ready to send its
// bootstrap ceremony.
func ceremonyChild(t *testing.T) (*ZoneData, *Sig0ActiveKeys) {
	t.Helper()
	const zone = "child.parent.example."
	kdb := newTestKeyDB(t)
	generateSig0Key(t, kdb, zone, Sig0StateActive)
	sak, err := kdb.GetSig0Keys(zone, Sig0StateActive)
	if err != nil || len(sak.Keys) != 1 {
		t.Fatalf("active SIG(0) key: err=%v keys=%+v", err, sak)
	}
	zd := &ZoneData{ZoneName: zone, KeyDB: kdb, Logger: log.New(io.Discard, "", 0)}
	zd.SetParent("parent.example.")
	return zd, sak
}

// retiredKeyParent is a parent that refuses every UPDATE because the key was
// retired, the way #999's parent answers a tombstoned key.
func retiredKeyParent(t *testing.T) string {
	t.Helper()
	return startRcodeEDEResponder(t, dns.RcodeRefused, edns0.EDESig0KeyRetired)
}

// The parent's reason (here a retired key) is in the error, for the operator;
// the RCODE decides what happens next. REFUSED is not applied, and is retried
// later (draft-ietf-dnsop-delegation-mgmt-via-ddns-03 §"Interpretation of the
// Response"); the EDE does not make it final.
func TestBootstrapOutcomeOfARetiredKeyIsARefusalWithItsReason(t *testing.T) {
	_, ur, err := SendUpdate(context.Background(), testUpdateMsg(t), "child.parent.example.", []string{retiredKeyParent(t)})
	if err != nil {
		t.Fatalf("SendUpdate: %v", err)
	}
	out := bootstrapOutcome(ur, nil)
	if !errors.Is(out, errBootstrapRefused) {
		t.Fatalf("outcome %v, want errBootstrapRefused", out)
	}
	if errors.Is(out, errBootstrapTransient) {
		t.Error("a REFUSED reads as an answer that is not final")
	}
	if !strings.Contains(out.Error(), fmt.Sprintf("EDE %d", edns0.EDESig0KeyRetired)) {
		t.Errorf("outcome %q does not carry the parent's reason", out)
	}
}

func TestTheCeremonyReportsARefusalAsAnError(t *testing.T) {
	for _, tc := range []struct {
		name      string
		rcode     int
		ede       uint16
		want      error // nil: any error
		transient bool
	}{
		{"retired key", dns.RcodeRefused, edns0.EDESig0KeyRetired, errBootstrapRefused, false},
		{"still verifying", dns.RcodeRefused, edns0.EDESig0KeyKnownButNotTrusted, errBootstrapRefused, false},
		{"validation failed", dns.RcodeRefused, edns0.EDESig0KeyValidationFailed, errBootstrapRefused, false},
		{"re-bootstrap too soon", dns.RcodeRefused, edns0.EDESig0ReBootstrapTooSoon, errBootstrapRefused, false},
		{"plain REFUSED", dns.RcodeRefused, 0, errBootstrapRefused, false},
		{"SERVFAIL", dns.RcodeServerFailure, 0, errBootstrapTransient, true},
		{"BADTIME", dns.RcodeBadTime, 0, errBootstrapTransient, true},
		{"FORMERR", dns.RcodeFormatError, 0, nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			zd, sak := ceremonyChild(t)
			var addr string
			if tc.ede != 0 {
				addr = startRcodeEDEResponder(t, tc.rcode, tc.ede)
			} else {
				addr = startRcodeResponder(t, tc.rcode)
			}
			_, ur, err := zd.sendSig0BootstrapCeremony(context.Background(), sak, addressReceiver([]string{addr}))
			if err == nil {
				t.Fatalf("the parent answered %s and the ceremony reported no error", dns.RcodeToString[tc.rcode])
			}
			if tc.want != nil && !errors.Is(err, tc.want) {
				t.Errorf("error %v, want %v", err, tc.want)
			}
			if tc.want == nil && (errors.Is(err, errBootstrapRefused) || errors.Is(err, errBootstrapTransient)) {
				t.Errorf("error %v, want a final one", err)
			}
			if got := errors.Is(err, errBootstrapTransient); got != tc.transient {
				t.Errorf("not final=%v, want %v (%v)", got, tc.transient, err)
			}
			// The parent's answer is still there for callers that read it.
			if ur.Rcode != tc.rcode || (tc.ede != 0 && ur.EDECode != tc.ede) {
				t.Errorf("UpdateResult rcode %s EDE %d, want %s EDE %d",
					dns.RcodeToString[ur.Rcode], ur.EDECode, dns.RcodeToString[tc.rcode], tc.ede)
			}
		})
	}

	t.Run("unreachable parent", func(t *testing.T) {
		zd, sak := ceremonyChild(t)
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		dead := ln.Addr().String()
		ln.Close()
		_, _, err = zd.sendSig0BootstrapCeremony(context.Background(), sak, addressReceiver([]string{dead}))
		if !errors.Is(err, errBootstrapTransient) {
			t.Errorf("error %v, want one that is not final", err)
		}
	})

	t.Run("NOERROR", func(t *testing.T) {
		zd, sak := ceremonyChild(t)
		if _, _, err := zd.sendSig0BootstrapCeremony(context.Background(), sak,
			addressReceiver([]string{startRcodeResponder(t, dns.RcodeSuccess)})); err != nil {
			t.Errorf("an accepted ceremony reported %v", err)
		}
	})
}

// The rig's case: the parent reports the key unknown, the poll bootstraps,
// and the parent refuses it (here, a retired key). The refusal counts as the
// round's bootstrap: the poll goes on asking, and bootstraps again only when
// each round is over, 10, 20, 40, 80 minutes, then 80 minutes apart, for as
// long as the parent does not know the key. It does not hammer a parent that
// refuses, and it does not give up on one that has lost the key.
func TestARefusedBootstrapWaitsForTheNextRound(t *testing.T) {
	zd, sak := ceremonyChild(t)
	parent := retiredKeyParent(t)
	clock := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	start := clock
	var sentAt []time.Duration
	waits := 0
	poll := parentKeyStatePoll{
		zone:  ZoneName(zd.ZoneName),
		keyid: sak.Keys[0].KeyRR.KeyTag(),
		query: func(context.Context) (*edns0.KeyStateOption, bool, error) {
			return &edns0.KeyStateOption{KeyState: edns0.KeyStateUnknown}, false, nil
		},
		record: func(uint8) {},
		bootstrap: func(ctx context.Context) error {
			sentAt = append(sentAt, clock.Sub(start))
			_, _, err := zd.sendSig0BootstrapCeremony(ctx, sak, addressReceiver([]string{parent}))
			return err
		},
		pollDelay: delegationSyncInitialDelay,
		now:       func() time.Time { return clock },
		wait: func(_ context.Context, d time.Duration) bool {
			clock = clock.Add(d)
			waits++
			return clock.Sub(start) < 6*time.Hour
		},
		reBootstrapDelay: childReBootstrapDelay,
	}
	err := (&Config{}).pollParentKeyState(context.Background(), poll)
	if err == nil || !strings.Contains(err.Error(), "shut down") {
		t.Fatalf("poll ended with %v, want it still polling at shutdown", err)
	}
	if len(sentAt) < 6 || sentAt[0] != 0 {
		t.Fatalf("bootstraps at %v, want the first at once and one each round after", sentAt)
	}
	for i := 1; i < len(sentAt); i++ {
		gap := sentAt[i] - sentAt[i-1]
		want := childReBootstrapDelay(min(i-1, childReBootstrapRounds-1))
		if gap < want || gap > want+childKeyPollMaxDelay {
			t.Errorf("bootstrap %d came %v after the one before, want a round of %v (bootstraps at %v)", i, gap, want, sentAt)
		}
	}
	if waits > 200 {
		t.Errorf("%d null UPDATEs in six hours; the backoff does not hold", waits)
	}
}

// No answer, SERVFAIL, or BADTIME to the bootstrap is not a verdict: the poll
// asks again, and bootstraps again at once if the parent still does not know
// the key.
func TestAPollRetriesABootstrapThatIsNotFinal(t *testing.T) {
	answers := []uint8{edns0.KeyStateUnknown, edns0.KeyStateUnknown, edns0.KeyStateTrusted}
	asked, bootstraps := 0, 0
	poll := parentKeyStatePoll{
		zone:  "child.example.",
		keyid: 4711,
		query: func(context.Context) (*edns0.KeyStateOption, bool, error) {
			s := answers[min(asked, len(answers)-1)]
			asked++
			return &edns0.KeyStateOption{KeyState: s}, true, nil
		},
		record: func(uint8) {},
		bootstrap: func(context.Context) error {
			bootstraps++
			if bootstraps == 1 {
				return bootstrapOutcome(UpdateResult{Rcode: dns.RcodeServerFailure}, nil)
			}
			return nil
		},
		pollDelay:        time.Millisecond,
		wait:             func(context.Context, time.Duration) bool { return true },
		reBootstrapDelay: childReBootstrapDelay,
	}
	if err := (&Config{}).pollParentKeyState(context.Background(), poll); err != nil {
		t.Fatalf("poll ended with %v", err)
	}
	if bootstraps != 2 {
		t.Errorf("%d bootstraps, want 2: the one the parent failed, then the one it took", bootstraps)
	}
}

// A BADKEY whose re-bootstrap the parent refuses ends the UPDATE with the
// parent's reason. The refusal used to count as a re-bootstrap, and the
// UPDATE ended "still BADKEY after re-bootstrap". The caller's own schedule
// tries again later.
func TestABADKEYReBootstrapThatIsRefusedEndsTheUpdate(t *testing.T) {
	zd, sak := ceremonyChild(t)
	parent := retiredKeyParent(t)
	sends, reboots := 0, 0
	_, _, err := sendUpdateWithRetry(context.Background(), 5, time.Millisecond,
		func() (int, UpdateResult, error) { sends++; return dns.RcodeBadKey, UpdateResult{}, nil },
		func() error {
			reboots++
			_, _, err := zd.sendSig0BootstrapCeremony(context.Background(), sak, addressReceiver([]string{parent}))
			return err
		})
	if !errors.Is(err, errBootstrapRefused) {
		t.Fatalf("UPDATE ended with %v, want errBootstrapRefused", err)
	}
	if !strings.Contains(err.Error(), fmt.Sprintf("EDE %d", edns0.EDESig0KeyRetired)) {
		t.Errorf("UPDATE ended with %q, without the parent's reason", err)
	}
	if sends != 1 || reboots != 1 {
		t.Errorf("%d sends and %d re-bootstraps, want 1 and 1", sends, reboots)
	}
}

// A BADKEY re-bootstrap whose answer is not final (here SERVFAIL) does not
// end the UPDATE. The next attempt re-bootstraps again, within the same bound.
// The answer goes through the production callback's
// reBootstrapSig0KeyAfterBADKEYWith, so a layer that lost the verdict would
// end the UPDATE here.
func TestABADKEYReBootstrapThatIsNotFinalIsRetried(t *testing.T) {
	zd, sak := ceremonyChild(t)
	parents := []string{
		startRcodeEDEResponder(t, dns.RcodeServerFailure, edns0.EDESig0KeyKnownButNotTrusted),
		startRcodeResponder(t, dns.RcodeSuccess),
	}
	sends, reboots := 0, 0
	rcode, _, err := sendUpdateWithRetry(context.Background(), 5, time.Millisecond,
		func() (int, UpdateResult, error) {
			sends++
			if sends < 3 {
				return dns.RcodeBadKey, UpdateResult{}, nil
			}
			return dns.RcodeSuccess, UpdateResult{}, nil
		},
		func() error {
			return zd.reBootstrapSig0KeyAfterBADKEYWith(context.Background(),
				func(string, uint16) func(context.Context) (keyServedState, string) { return nil },
				func(ctx context.Context) error {
					parent := parents[min(reboots, len(parents)-1)]
					reboots++
					_, _, err := zd.sendSig0BootstrapCeremony(ctx, sak, addressReceiver([]string{parent}))
					return err
				})
		})
	if err != nil || rcode != dns.RcodeSuccess {
		t.Fatalf("UPDATE ended with rcode %s, err %v; want NOERROR", dns.RcodeToString[rcode], err)
	}
	if sends != 3 || reboots != 2 {
		t.Errorf("%d sends and %d re-bootstraps, want 3 and 2", sends, reboots)
	}
}
