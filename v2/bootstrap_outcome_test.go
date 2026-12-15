/*
 * Copyright (c) Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */
package tdns

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"testing"

	"github.com/johanix/tdns/v2/edns0"
	"github.com/miekg/dns"
)

// TestTheParentsAnswerDecidesWhetherBootstrapRetries drives each answer over a
// real socket through the real SendUpdate, then through bootstrapOutcome.
//
// The ceremony hands back the parent's rcode with a nil error, by design, so
// its caller can apply per-rcode policy. DelegationSyncSetup never applied it:
// every non-NOERROR answer was logged as "bootstrap complete" and taken as
// done, so a parent that said "not yet" left the zone unbootstrapped until the
// next reload. Going through SendUpdate rather than hand-built UpdateResults
// tests the join too -- that the producer fills the fields the classifier
// reads.
//
// The RCODE alone decides (draft-ietf-dnsop-delegation-mgmt-via-ddns-03
// §"Interpretation of the Response"): the same EDE with different RCODEs gets
// different outcomes, and the same RCODE with different EDEs the same one.
func TestTheParentsAnswerDecidesWhetherBootstrapRetries(t *testing.T) {
	const (
		done = iota
		transient
		refused
		final
	)
	outcome := map[int]string{done: "done", transient: "transient", refused: "refused", final: "final"}
	for _, tc := range []struct {
		name  string
		rcode int
		ede   uint16 // 0 = no EDE
		want  int
	}{
		{"NOERROR is done", dns.RcodeSuccess, 0, done},
		{"SERVFAIL retries", dns.RcodeServerFailure, 0, transient},
		{"BADTIME retries, signed anew", dns.RcodeBadTime, 0, transient},
		{"a bare REFUSED re-bootstraps later", dns.RcodeRefused, 0, refused},
		{"REFUSED, key known not trusted", dns.RcodeRefused, edns0.EDESig0KeyKnownButNotTrusted, refused},
		{"REFUSED, manual bootstrap required", dns.RcodeRefused, edns0.EDESig0ManualBootstrapRequired, refused},
		{"REFUSED, validation failed", dns.RcodeRefused, edns0.EDESig0KeyValidationFailed, refused},
		{"REFUSED, re-bootstrap too soon", dns.RcodeRefused, edns0.EDESig0ReBootstrapTooSoon, refused},
		{"REFUSED, key retired", dns.RcodeRefused, edns0.EDESig0KeyRetired, refused},
		{"FORMERR is final", dns.RcodeFormatError, 0, final},
		{"FORMERR with a not-yet-trusted EDE is final", dns.RcodeFormatError, edns0.EDESig0KeyKnownButNotTrusted, final},
		{"SERVFAIL with a validation-failed EDE retries", dns.RcodeServerFailure, edns0.EDESig0KeyValidationFailed, transient},
		{"NOTAUTH is final", dns.RcodeNotAuth, 0, final},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var addr string
			if tc.ede != 0 {
				addr = startRcodeEDEResponder(t, tc.rcode, tc.ede)
			} else {
				addr = startRcodeResponder(t, tc.rcode)
			}
			_, ur, sendErr := SendUpdate(context.Background(), testUpdateMsg(t),
				"child.parent.example.", []string{addr})
			if ur.Rcode != tc.rcode {
				t.Fatalf("fixture: SendUpdate reported rcode %s, the parent answered %s",
					dns.RcodeToString[ur.Rcode], dns.RcodeToString[tc.rcode])
			}

			err := bootstrapOutcome(ur, sendErr)

			got := final
			switch {
			case err == nil:
				got = done
			case errors.Is(err, errBootstrapTransient):
				got = transient
			case errors.Is(err, errBootstrapRefused):
				got = refused
			}
			if got != tc.want {
				t.Errorf("rcode %s, EDE %d: outcome %s (%v), want %s",
					dns.RcodeToString[tc.rcode], tc.ede, outcome[got], err, outcome[tc.want])
			}
			// The EDE is the parent's reason, and it goes into the error.
			if tc.ede != 0 && err != nil && !strings.Contains(err.Error(), fmt.Sprintf("EDE %d", tc.ede)) {
				t.Errorf("the error %q does not carry the parent's EDE %d", err, tc.ede)
			}
		})
	}
}

// A parent that cannot be reached at all is the most transient answer of the
// lot, and it used to be an unmatchable string -- so it was final too.
func TestAnUnreachableParentRetriesTheBootstrap(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	dead := ln.Addr().String()
	ln.Close()

	_, ur, sendErr := SendUpdate(context.Background(), testUpdateMsg(t), "child.parent.example.", []string{dead})
	if !errors.Is(sendErr, ErrUpdateUnreachable) {
		t.Fatalf("SendUpdate's transport failure %v does not match ErrUpdateUnreachable", sendErr)
	}
	if err := bootstrapOutcome(ur, sendErr); !errors.Is(err, errBootstrapTransient) {
		t.Errorf("got %v, want errBootstrapTransient for an unreachable parent", err)
	}
}

// And the setup arm acts on it: a transient outcome schedules one retry, and
// the retries stop at the same limit as every other non-final failure.
func TestTheSetupArmRetriesATransientBootstrapWithinItsLimit(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	conf, q := setupRig(t, true)

	transient := func() error { return errors.Join(errBootstrapTransient, errors.New("SERVFAIL")) }

	ds := DelegationSyncRequest{Command: "DELEGATION-SYNC-SETUP", ZoneName: "child.example."}
	done := handleDelegationSyncSetupWith(ctx, conf, q, ds, transient)
	if done == nil {
		t.Error("a transient bootstrap outcome scheduled no retry; the zone waits for a reload")
	}
	// Scheduled, and also stoppable: the retry is asleep in its backoff, and a
	// shutdown has to wake it rather than wait the backoff out.
	defer awaitExit(t, cancel, done)

	last := ds
	last.Attempt = delegationSyncMaxRetries - 1
	if handleDelegationSyncSetupWith(ctx, conf, q, last, transient) != nil {
		t.Error("still retrying past the limit; a parent that never answers finally would be" +
			" asked for the life of the process")
	}
}

// The wiring. DelegationSyncSetup tail-calls finishDelegationSyncSetup with the
// ceremony's result; this goes through it with the real SendUpdate result, so
// deleting the call to bootstrapOutcome -- which is the whole fix -- fails here.
// Before, the tests above called bootstrapOutcome directly and stayed green
// with the fix disconnected.
func TestSetupReportsTheParentsAnswerRatherThanCompletion(t *testing.T) {
	zd := &ZoneData{ZoneName: "child.parent.example."}

	send := func(rcode int, ede uint16) (UpdateResult, error) {
		var addr string
		if ede != 0 {
			addr = startRcodeEDEResponder(t, rcode, ede)
		} else {
			addr = startRcodeResponder(t, rcode)
		}
		_, ur, err := SendUpdate(context.Background(), testUpdateMsg(t), zd.ZoneName, []string{addr})
		return ur, err
	}

	ur, err := send(dns.RcodeServerFailure, 0)
	if got := zd.finishDelegationSyncSetup("", ur, err); !errors.Is(got, errBootstrapTransient) {
		t.Errorf("SERVFAIL: setup returned %v, want errBootstrapTransient; it used to return nil"+
			" and log \"bootstrap complete\"", got)
	}

	ur, err = send(dns.RcodeRefused, edns0.EDESig0KeyValidationFailed)
	if got := zd.finishDelegationSyncSetup("", ur, err); got == nil || errors.Is(got, errBootstrapTransient) ||
		!errors.Is(got, errBootstrapRefused) {
		t.Errorf("REFUSED: setup returned %v, want a final errBootstrapRefused", got)
	}

	ur, err = send(dns.RcodeSuccess, 0)
	if got := zd.finishDelegationSyncSetup("", ur, err); got != nil {
		t.Errorf("NOERROR: setup returned %v, want nil", got)
	}
}
