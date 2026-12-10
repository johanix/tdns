package tdns

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/johanix/tdns/v2/cache"
	"github.com/miekg/dns"
)

var childBootstrapPreference = []string{"at-apex", "via-ns", "unsigned", "manual"}

// childBootstrapMethods is the child's willing list, filtered to what this
// zone can actually satisfy. via-ns needs the child's KEY published at
// _sig0key.<child>._signal.<ns> (draft-ietf-dnsop-delegation-mgmt-via-ddns-03
// §"When Child Nameservers Are In DNSSEC-signed Zones"), which is possible
// only when canSignal: this server is primary for a zone one of the child's
// NS signal names falls in. A proxy
// never can -- _signal lives in the nameserver's zone, which a secondary
// proxying for a clueless primary does not control -- so proxy implies
// !canSignal on every path, BADKEY recovery included.
func childBootstrapMethods(proxy, canSignal bool) []string {
	methods := configuredChildBootstrapMethods()
	if !proxy && canSignal {
		return methods
	}
	out := make([]string, 0, len(methods))
	for _, m := range methods {
		if m != "via-ns" {
			out = append(out, m)
		}
	}
	return out
}

// configuredChildBootstrapMethods is the operator's list, or the omit-default
// (compileChildBootstrapMethods) when no delegationsync block has been
// installed at all.
func configuredChildBootstrapMethods() []string {
	if methods := ParentSyncConfig().CompiledMethods; methods != nil {
		return methods
	}
	return []string{"at-apex", "via-ns"}
}

func (zd *ZoneData) zoneChildBootstrapMethods() []string {
	proxy := zd != nil && zd.Option(OptParentSyncProxy)
	canSignal := !proxy && zd != nil && zd.canPublishSig0KeyAtSignal()
	methods := childBootstrapMethods(proxy, canSignal)
	if zd != nil && !proxy && !canSignal {
		for _, m := range configuredChildBootstrapMethods() {
			if m == "via-ns" {
				lgHandler.Info("via-ns dropped from the SIG(0) bootstrap willing list: no NS of the zone has its _sig0key._signal name in a zone this server is primary for",
					"zone", zd.ZoneName, "willing", methods)
				break
			}
		}
	}
	return methods
}

func intersectBootstrapMethods(advertised, willing []string) []string {
	want := make(map[string]bool, len(willing))
	for _, m := range willing {
		want[m] = true
	}
	var out []string
	seen := make(map[string]bool, len(advertised))
	for _, m := range advertised {
		if want[m] && !seen[m] {
			seen[m] = true
			out = append(out, m)
		}
	}
	return out
}

func strongestBootstrapMethod(methods []string) string {
	have := make(map[string]bool, len(methods))
	for _, m := range methods {
		have[m] = true
	}
	for _, m := range childBootstrapPreference {
		if have[m] {
			return m
		}
	}
	return ""
}

// advertisesOnlyManual reports whether manual is the one method in
// advertised (the methods the child recognizes; bootstrapMethodNames).
func advertisesOnlyManual(advertised []string) bool {
	if len(advertised) == 0 {
		return false
	}
	for _, m := range advertised {
		if m != "manual" {
			return false
		}
	}
	return true
}

// selectChildBootstrapMethod picks the strongest method the child can satisfy.
// When advertisedPresent is false (no SVCB), it falls back to the child's
// configured methods.
//
// A parent that advertises manual and no other method the child knows is
// taken up even when the child's list leaves manual out. The child's part of
// manual bootstrap is the bootstrap UPDATE alone, which starts every method
// (draft-ietf-dnsop-delegation-mgmt-via-ddns-03 §"Bootstrapping the Child's
// Key": "In both cases, it is initiated by the child issuing a self-signed
// DNS UPDATE"): it publishes nothing and lowers nothing, and without it the
// parent never holds the key its operator is to trust. An automatic method
// the child declined is not overridden that way, and an empty list still
// refuses every method.
func selectChildBootstrapMethod(advertised []string, advertisedPresent bool, willing []string) (string, error) {
	pool := willing
	if advertisedPresent {
		pool = intersectBootstrapMethods(advertised, willing)
		if len(pool) == 0 && len(willing) > 0 && advertisesOnlyManual(advertised) {
			pool = []string{"manual"}
		}
	}
	m := strongestBootstrapMethod(pool)
	if m == "" {
		if advertisedPresent {
			return "", fmt.Errorf("no overlapping SIG(0) bootstrap method (parent advertises %v, child allows %v)",
				advertised, willing)
		}
		return "", fmt.Errorf("no SIG(0) bootstrap method configured (child allows %v)", willing)
	}
	return m, nil
}

// advertisedBootstrapMethods returns the parent's SVCB bootstrap advertisement
// at the DSYNC UPDATE target (readBootstrapSVCB): the mnemonics of the
// methods it lists that this version knows, the others ignored.
// present=false means there is no advertisement the child may act on: none is
// published (no ServiceMode record with TargetName "." carries a `bootstrap`
// SvcParam), the RRset is malformed and so rejected (RFC 9460 §2.2), or the
// advertisement is unauthenticated -- the DSYNC lookup that named the target
// or the SVCB lookup itself did not DNSSEC-validate -- and allow-insecure is
// off. An unauthenticated advertisement is ignored, not honoured, so a
// forged SVCB can neither talk the child out of bootstrapping (a set that
// does not intersect the child's list refuses) nor into a method it did not
// choose; the caller then falls back to the child's own configured list,
// exactly as for a parent that publishes no advertisement.
//
// The third result separates "the parent publishes no advertisement" from
// "the lookup failed": the former falls back to the child's list, the latter
// is errBootstrapAdvertisementLookup, which the bootstrap callers treat as
// retryable rather than proceeding as if the parent had said nothing. A
// transient resolver failure must not turn a manual-only parent's refusal
// into an automatic KEY UPDATE attempt.
func advertisedBootstrapMethods(ctx context.Context, imr *Imr, target *DsyncTarget, allowInsecure bool) ([]string, bool, error) {
	if imr == nil || target == nil || target.Name == "" {
		return nil, false, nil
	}
	resp, err := imr.ImrQuery(ctx, dns.Fqdn(target.Name), dns.TypeSVCB, dns.ClassINET)
	rrs, lerr := classifyAdvertisementLookup(target.Name, resp, err)
	if lerr != nil {
		return nil, false, lerr
	}
	adv, found, ignored, merr := readBootstrapSVCB(rrs)
	if ignored > 0 {
		lgHandler.Info("ignoring SVCB records at the DSYNC UPDATE target that are not in ServiceMode with TargetName \".\"",
			"target", target.Name, "ignored", ignored)
	}
	if merr != nil {
		lgHandler.Warn("ignoring the SVCB RRset at the DSYNC UPDATE target: a record in it is malformed; falling back to the configured bootstrap methods",
			"target", target.Name, "err", merr)
		return nil, false, nil
	}
	if !found {
		return nil, false, nil
	}
	advertised := formatBootstrapMethods(adv.Methods)
	// A bogus verdict, on the SVCB or on the DSYNC that named the target, is
	// a failed chain of trust: ignored whatever allow-insecure says.
	if target.Bogus || resp.ValidationState == cache.ValidationStateBogus {
		lgHandler.Warn("ignoring SVCB bootstrap advertisement: DNSSEC validation FAILED (bogus), which no setting waives; falling back to the configured bootstrap methods",
			"target", target.Name, "advertised", advertised, "dsyncBogus", target.Bogus, "svcbBogus", resp.ValidationState == cache.ValidationStateBogus)
		return nil, false, nil
	}
	if !bootstrapAdvertisementUsable(target.Validated, resp.Validated, allowInsecure) {
		lgHandler.Warn("ignoring unauthenticated SVCB bootstrap advertisement; falling back to the configured bootstrap methods (set "+allowInsecureKnob+" to act on it)",
			"target", target.Name, "advertised", advertised, "dsyncValidated", target.Validated, "svcbValidated", resp.Validated)
		return nil, false, nil
	}
	if len(adv.Alpn) > 0 {
		// Sending over DoT, DoQ or DoH is not implemented yet. TCP to the
		// DSYNC target and port always reaches the receiver (§"Publishing
		// Supported Bootstrap Methods"), so the announcement changes nothing.
		lgHandler.Info("the UPDATE Receiver also takes UPDATEs over encrypted transports; this child sends over TCP",
			"target", target.Name, "alpn", strings.Join(adv.Alpn, ","), "port", adv.Port, "dohpath", adv.DoHPath)
	}
	known := bootstrapMethodNames(adv.Methods)
	if len(known) < len(adv.Methods) {
		lgHandler.Info("ignoring bootstrap methods this version does not recognize",
			"target", target.Name, "advertised", advertised, "recognized", strings.Join(known, ","))
	}
	return known, true, nil
}

// errBootstrapAdvertisementLookup marks a failed (not merely empty) SVCB
// bootstrap advertisement lookup. Callers with a retry loop retry on it.
var errBootstrapAdvertisementLookup = errors.New("SVCB bootstrap advertisement lookup failed")

// classifyAdvertisementLookup sorts an IMR answer into "here is what is
// published" (rrs, possibly empty: the IMR reports NXDOMAIN and NODATA as a
// non-error response with no RRset) and "the lookup failed" (a transport or
// resolver error, or resp.Error, which the IMR sets only for those).
func classifyAdvertisementLookup(target string, resp *ImrResponse, err error) ([]dns.RR, error) {
	switch {
	case err != nil:
		return nil, fmt.Errorf("%w for %s: %v", errBootstrapAdvertisementLookup, target, err)
	case resp == nil:
		return nil, fmt.Errorf("%w for %s: no response", errBootstrapAdvertisementLookup, target)
	case resp.Error:
		return nil, fmt.Errorf("%w for %s: %s", errBootstrapAdvertisementLookup, target, resp.ErrorMsg)
	case resp.RRset == nil:
		return nil, nil
	}
	return resp.RRset.RRs, nil
}

// allowInsecureKnob is the setting that lets the child act on an SVCB
// bootstrap advertisement that is not DNSSEC-secure. It is the only thing the
// setting does: answers to UPDATEs are authenticated, or acted on
// unauthenticated, by whether the UPDATE Receiver's key is trusted
// (update_response_auth.go), whatever it says.
const allowInsecureKnob = "parentsync.update.allow-insecure"

// bootstrapAdvertisementUsable is the authentication gate on the SVCB bootstrap
// advertisement: both the DSYNC that named the target and the SVCB itself must
// have DNSSEC-validated, unless the operator has opted into insecure input.
func bootstrapAdvertisementUsable(dsyncValidated, svcbValidated, allowInsecure bool) bool {
	return allowInsecure || (dsyncValidated && svcbValidated)
}
