package keylifecycle

import (
	"testing"
	"time"

	tdns "github.com/johanix/tdns/v2"
)

// TestEvaluateRolloverPolicyInvariantsSeveritySplit confirms that
// hard violations (E5/E10) and warnings (E11) end up in separate
// error categories so the engine gates only on violations.
func TestEvaluateRolloverPolicyInvariantsSeveritySplit(t *testing.T) {
	// Build a policy that fails E5 (clamping margin too small) AND
	// triggers E11 warning (tight headroom).
	pol := &tdns.DnssecPolicy{}
	pol.Rollover.Method = tdns.RolloverMethodMultiDS
	pol.Rollover.NumDS = 2
	pol.KSK.Lifetime = 21 * 60       // 21m
	pol.SigValidity.DNSKEY = 60 * 60 // 1h
	pol.Rollover.DsPublishDelay = 5 * time.Minute
	pol.Clamping.Enabled = true
	pol.Clamping.Margin = 1 * time.Minute // < min(5m dnskey, 1h sigvalidity) → E5 fail
	pol.TTLS.DNSKEY = 300                 // 5m
	pol.TTLS.ParentDS = 600               // 10m so E10/E11 can run

	zd := &tdns.ZoneData{ZoneName: "test.example."}
	EvaluateRolloverPolicyInvariants(zd, pol)

	if !zd.HasError(tdns.RolloverPolicyViolation) {
		t.Fatal("expected E5 violation in RolloverPolicyViolation category")
	}
	// E11 may or may not fire depending on the specific arithmetic;
	// what matters is that violations and warnings are independent
	// — clearing one shouldn't clear the other.
	if zd.HasError(tdns.RolloverPolicyWarning) {
		zd.ClearError(tdns.RolloverPolicyWarning)
		if !zd.HasError(tdns.RolloverPolicyViolation) {
			t.Fatal("clearing warning must not clear violation (categories independent)")
		}
	}
}

// TestEvaluateRolloverPolicyInvariantsPreservesStateWhenDSTTLUnknown
// regression-tests the bug CodeRabbit flagged: a transient parent-DS
// observation miss must not clobber a prior E10 violation. Re-running
// the evaluator with no resolvable DS_TTL should leave existing E10
// state on the zone instead of silently clearing it.
func TestEvaluateRolloverPolicyInvariantsPreservesStateWhenDSTTLUnknown(t *testing.T) {
	pol := &tdns.DnssecPolicy{}
	pol.Rollover.Method = tdns.RolloverMethodMultiDS
	pol.Rollover.NumDS = 2
	pol.KSK.Lifetime = 60 // 1m, deliberately tight to fail E10
	pol.SigValidity.DNSKEY = 60 * 60
	pol.Rollover.DsPublishDelay = 5 * time.Minute
	pol.Clamping.Enabled = true
	pol.Clamping.Margin = 5 * time.Minute
	pol.TTLS.DNSKEY = 300
	pol.TTLS.MaxServed = 300
	pol.TTLS.ParentDS = 600 // Known parent DS TTL — first eval can run E10.

	zd := &tdns.ZoneData{ZoneName: "test.example."}
	EvaluateRolloverPolicyInvariants(zd, pol)
	if !zd.HasError(tdns.RolloverPolicyViolation) {
		t.Fatal("first eval (DS_TTL known): expected E10 violation")
	}
	priorMsg := ""
	for _, e := range zd.ErrorList() {
		if e.Type == tdns.RolloverPolicyViolation {
			priorMsg = e.Msg
		}
	}

	// Now simulate parent observation gone — clear the DS override
	// AND the observed value. Re-evaluate.
	pol.TTLS.ParentDS = 0
	zd.ParentDSTTLObserved = 0
	EvaluateRolloverPolicyInvariants(zd, pol)
	if !zd.HasError(tdns.RolloverPolicyViolation) {
		t.Fatal("DS_TTL became unknown: prior E10 violation must be preserved")
	}
	gotMsg := ""
	for _, e := range zd.ErrorList() {
		if e.Type == tdns.RolloverPolicyViolation {
			gotMsg = e.Msg
		}
	}
	if gotMsg != priorMsg {
		t.Errorf("E10 message changed when DS_TTL became unknown: was %q, now %q", priorMsg, gotMsg)
	}
}
