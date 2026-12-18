/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package tdns

import (
	"fmt"
	"strings"
	"time"
)

// The signature-validity floor: a signature must stay valid for at least
// the served TTL plus the propagation delay.

type sigValidityFloorBand int

const (
	sigValidityFloorOK sigValidityFloorBand = iota
	sigValidityFloorWarning
	sigValidityFloorError
)

func checkSigValidityFloorBand(validity, servedTTL, propagationDelay time.Duration) sigValidityFloorBand {
	if servedTTL == 0 {
		return sigValidityFloorOK
	}
	if validity == 0 {
		return sigValidityFloorError
	}
	h := servedTTL + propagationDelay
	if validity <= 2*h {
		return sigValidityFloorError
	}
	if validity < 4*h {
		return sigValidityFloorWarning
	}
	return sigValidityFloorOK
}

func configuredServedTTLForSigValidity(pol *DnssecPolicy, which string) time.Duration {
	switch which {
	case "dnskey":
		return configuredServedDnskeyTTL(pol)
	case "ds":
		if pol.TTLS.DS == 0 {
			return 0
		}
		return time.Duration(pol.TTLS.DS) * time.Second
	default:
		if pol.TTLS.MaxServed == 0 {
			return 0
		}
		return time.Duration(pol.TTLS.MaxServed) * time.Second
	}
}

// UpdateSigValidityFloor applies config-load or runtime sig-validity floor
// checks and sets/clears DnssecError / DnssecPolicyWarning on zd.
// When runtime is true, maxObservedTTL is the bound for all three values.
// UpdateSigValidityFloor evaluates the sig-validity floor and records the
// resulting DnssecError / DnssecPolicyWarning. It runs both lock-free (config
// parse, refresh) and while the caller already holds zd.mu (SignZone). Pass
// zdLocked=true in the latter case so the error updates use the *Locked
// error setters and do not self-deadlock re-acquiring zd.mu.
func UpdateSigValidityFloor(zd *ZoneData, pol *DnssecPolicy, propagationDelay time.Duration, maxObservedTTL uint32, runtime bool, isLarge func(uint8) bool, zdLocked bool) {
	if zd == nil || pol == nil {
		return
	}
	if !zd.signsHere() {
		return
	}

	// Dispatch error updates to the plain (locking) or *Locked setters
	// depending on whether the caller already holds zd.mu.
	setErr := zd.SetError
	clearErr := zd.ClearError
	if zdLocked {
		setErr = zd.setErrorLocked
		clearErr = zd.clearErrorLocked
	}

	var hardMsgs, warnMsgs []string

	if runtime {
		if maxObservedTTL == 0 {
			clearErr(DnssecPolicyWarning)
			clearErr(DnssecError)
			return
		}
		served := time.Duration(maxObservedTTL) * time.Second
		for _, spec := range []struct {
			label string
			secs  uint32
		}{
			{"sigvalidity.default", pol.SigValidity.Default},
			{"sigvalidity.dnskey", pol.SigValidity.DNSKEY},
			{"sigvalidity.ds", pol.SigValidity.DS},
		} {
			validity := time.Duration(spec.secs) * time.Second
			switch checkSigValidityFloorBand(validity, served, propagationDelay) {
			case sigValidityFloorError:
				hardMsgs = append(hardMsgs, fmt.Sprintf("%s (%s) ≤ 2×(servedTTL+propagationDelay) with servedTTL=%s",
					spec.label, validity, served))
			case sigValidityFloorWarning:
				warnMsgs = append(warnMsgs, fmt.Sprintf("%s (%s) < 4×(servedTTL+propagationDelay) with servedTTL=%s",
					spec.label, validity, served))
			}
		}
	} else {
		for _, spec := range []struct {
			label    string
			secs     uint32
			whichTTL string
		}{
			{"sigvalidity.default", pol.SigValidity.Default, "default"},
			{"sigvalidity.dnskey", pol.SigValidity.DNSKEY, "dnskey"},
			{"sigvalidity.ds", pol.SigValidity.DS, "ds"},
		} {
			served := configuredServedTTLForSigValidity(pol, spec.whichTTL)
			validity := time.Duration(spec.secs) * time.Second
			if served == 0 {
				continue
			}
			switch checkSigValidityFloorBand(validity, served, propagationDelay) {
			case sigValidityFloorError:
				hardMsgs = append(hardMsgs, fmt.Sprintf("%s (%s) ≤ 2×(servedTTL+propagationDelay) with servedTTL=%s",
					spec.label, validity, served))
			case sigValidityFloorWarning:
				warnMsgs = append(warnMsgs, fmt.Sprintf("%s (%s) < 4×(servedTTL+propagationDelay) with servedTTL=%s",
					spec.label, validity, served))
			}
		}
	}

	if len(hardMsgs) == 0 {
		clearErr(DnssecError)
	} else {
		setErr(DnssecError, "sig-validity floor: %s", strings.Join(hardMsgs, "; "))
	}
	warnMsgs = appendDnssecPolicyWarnings(warnMsgs, pol, isLarge)
	if len(warnMsgs) == 0 {
		clearErr(DnssecPolicyWarning)
	} else {
		setErr(DnssecPolicyWarning, "%s", strings.Join(warnMsgs, "; "))
	}
}
