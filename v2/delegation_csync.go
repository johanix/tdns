/*
 * Copyright (c) 2026 Johan Stenstam, johani@johani.org
 */
package tdns

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"slices"
	"strings"

	core "github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
)

// The parent's half of RFC 7477 CSYNC processing, as free functions.
//
// This is the NS/glue acceptance logic that used to live inline in the
// scanner's ProcessCSYNCNotify (D-3b of the ddns/keystate alignment plan).
// draft-ietf-dnsop-delegation-mgmt-via-ddns-03 §"Processing the UPDATE in the
// UPDATE Receiver" (check 7, "Acceptance checks") requires a delegation
// change that arrives by DNS UPDATE to pass the same checks a CSYNC scanner
// would run, so the rules have to exist somewhere both callers can reach.
//
// Both now exist, and they are separate drivers on purpose. The scanner
// DERIVES a change from what the child publishes (computeCsyncDelta, below);
// the UPDATE path VALIDATES one somebody asserted
// (CheckDelegationNSCoherence, delegation_csync_update.go). What they share is
// everything under the rule: childRRsetFetcher and its agreement requirement,
// csyncTypes, inBailiwickNSNames, canonicalNameSet. What they do not share is
// the rule's expression, so a change to the RFC 7477 acceptance rule has to
// reach BOTH -- or the UPDATE path silently stops applying it.
//
// Everything that touches the network is injected (childRRsetFetcher), and
// everything that touches the parent's stored delegation is injected
// (currentGlueLookup), in the style of delegation_coherence.go's dnskeyFetcher.
// The log lines keep their ProcessCSYNCNotify prefix on purpose: this IS that
// function's body, and operators grep for it.

// childRRsetFetcher answers what the child's nameservers serve at (name,
// qtype): the RRset (nil or empty when there is none) and whether every
// nameserver that answered agreed. A nameserver that answers that there is
// none has answered, so an empty RRset in agreement means the child serves
// none. The scanner backs it with queryAllNSAndCompare; tests with a map.
type childRRsetFetcher func(ctx context.Context, name string, qtype uint16) (rrs []dns.RR, allInSync bool, err error)

// currentGlueLookup returns the glue RRset of qtype the parent currently
// publishes at owner, and whether the delegation data holds an entry for it at
// all. present is what decides whether removing an NS reports a glue change --
// an entry that exists but is empty still counts, as it always has.
type currentGlueLookup func(owner string, qtype uint16) (rrs []dns.RR, present bool)

// RFC 7477 §2.1.1.2: the two defined CSYNC flag bits.
const (
	csyncFlagImmediate  uint16 = 0x01
	csyncFlagSoaMinimum uint16 = 0x02
)

// errCsyncNotImmediate: tdns only implements immediate processing (RFC 7477
// §3.1 leaves the non-immediate schedule to the parent, and there is none).
var errCsyncNotImmediate = errors.New("CSYNC immediate flag not set, only immediate updates supported")

// csyncFlags returns the two defined flags, refusing a record that sets any
// other (RFC 7477 §2.1.1.2: a parent MUST NOT process a CSYNC with unknown
// flags).
func csyncFlags(c *dns.CSYNC) (immediate, useSoaMinimum bool, err error) {
	if c.Flags & ^(csyncFlagImmediate|csyncFlagSoaMinimum) != 0 {
		return false, false, fmt.Errorf("unknown CSYNC flags: 0x%04x", c.Flags)
	}
	return c.Flags&csyncFlagImmediate != 0, c.Flags&csyncFlagSoaMinimum != 0, nil
}

// csyncSuppressedBySoaMinimum implements the soaminimum flag (RFC 7477
// §2.1.1.2.1): with it set, a CSYNC whose serial is above the child's current
// SOA serial is not to be processed yet. The SOA serial is the one served by
// the nameserver the CSYNC came from (RFC 9975 §3.2).
func csyncSuppressedBySoaMinimum(useSoaMinimum bool, c *dns.CSYNC, soaSerial uint32) bool {
	return useSoaMinimum && c.Serial > soaSerial
}

// nsCsync is the CSYNC record one nameserver of the child serves.
type nsCsync struct {
	NS    string
	CSYNC *dns.CSYNC
}

// csyncSameRequest reports whether two CSYNC records, served by two
// nameservers of one child, ask for the same thing: RFC 9975 §3.2 requires the
// immediate flag and the type bitmap to be equal across the child's
// nameservers. The serial field and the soaminimum flag may differ. Each
// nameserver's are judged against the SOA that nameserver serves.
func csyncSameRequest(a, b *dns.CSYNC) bool {
	return a.Flags&csyncFlagImmediate == b.Flags&csyncFlagImmediate &&
		slices.Equal(csyncTypeSet(a), csyncTypeSet(b))
}

// csyncTypeSet is the type bitmap as a sorted set.
func csyncTypeSet(c *dns.CSYNC) []uint16 {
	types := slices.Clone(c.TypeBitMap)
	slices.Sort(types)
	return slices.Compact(types)
}

// csyncRequestString is what csyncSameRequest compares, for a reason text.
func csyncRequestString(c *dns.CSYNC) string {
	var types []string
	for _, t := range csyncTypeSet(c) {
		types = append(types, dns.Type(t).String())
	}
	return fmt.Sprintf("immediate=%v types=%s", c.Flags&csyncFlagImmediate != 0, strings.Join(types, ","))
}

// errCsyncUnsupportedTypes refuses a CSYNC whose type bitmap lists types this
// parent does not process. RFC 7477 §2.1.1.2.1: "If a bit has been set that a
// parental agent implementation does not understand, the parental agent MUST
// NOT act upon the record."
func errCsyncUnsupportedTypes(types []string) error {
	return fmt.Errorf("CSYNC type bitmap lists %s, which this parent does not process: the CSYNC is not acted on (RFC 7477 §2.1.1.2.1)",
		strings.Join(types, " "))
}

// csyncTypes is the CSYNC type bitmap in processing order, or a refusal.
//
//   - Only the listed types are processed. With the AAAA bit clear the parent's
//     AAAA glue stays as it is, and with the NS bit clear so does its NS RRset
//     (RFC 7477 §3.2.2).
//   - NS comes first when listed: address records are processed after NS
//     (RFC 7477 §3.2.2), because glue depends on the NS set.
//   - A bitmap that lists anything but NS, A and AAAA is refused
//     (errCsyncUnsupportedTypes).
func csyncTypes(c *dns.CSYNC) ([]uint16, error) {
	var ns, addrs []uint16
	var unsupported []string
	seen := map[uint16]bool{}
	for _, t := range c.TypeBitMap {
		if seen[t] {
			continue
		}
		seen[t] = true
		switch t {
		case dns.TypeNS:
			ns = append(ns, t)
		case dns.TypeA, dns.TypeAAAA:
			addrs = append(addrs, t)
		default:
			unsupported = append(unsupported, dns.Type(t).String())
		}
	}
	if len(unsupported) > 0 {
		return nil, errCsyncUnsupportedTypes(unsupported)
	}
	return append(ns, addrs...), nil
}

// inBailiwickNSNames returns the names of the nameservers in nsRRs that lie
// inside zone -- the ones whose addresses the parent must carry as glue.
func inBailiwickNSNames(zone string, nsRRs []dns.RR) []string {
	var names []string
	for _, rr := range nsRRs {
		if ns, ok := rr.(*dns.NS); ok && NSInBailiwick(zone, ns) {
			names = append(names, ns.Ns)
		}
	}
	return names
}

func canonicalNameSet(names []string) map[string]bool {
	set := make(map[string]bool, len(names))
	for _, n := range names {
		set[core.CanonicalizeName(dns.Fqdn(n))] = true
	}
	return set
}

// csyncDelta is the change to the parent's delegation that processing a CSYNC
// implies: NS at the child's apex, glue at the in-bailiwick nameservers' names.
type csyncDelta struct {
	NSAdds, NSRemoves     []dns.RR
	GlueAdds, GlueRemoves []dns.RR
	Changed               bool
	// GlueSkipped: glue left as the parent holds it, and why, as
	// "<nameserver> <type>: <reason>".
	GlueSkipped []string
	// GlueGone: "<nameserver> <type>" for each glue type removed because the
	// child serves none of it any more. Under a policy that requires DNSSEC,
	// each rests on a proof of that absence (proveAbsent).
	GlueGone []string
}

// computeCsyncDelta runs RFC 7477 §3.2 for the parent: for each type in
// processing order, compare what the child serves with what the parent
// publishes.
//
//   - NS: the child's apex NS RRset replaces the parent's. A fetch error, a
//     disagreement between the child's nameservers, or an empty RRset is
//     terminal (RFC 7477 §3.2.1 rejects an empty NS RRset).
//   - A / AAAA: glue only for nameservers inside the child zone, per
//     nameserver of the resulting NS set. A glue fetch that fails or on which
//     the child's nameservers disagree skips THAT nameserver's glue of that
//     type and continues; the skip is reported in GlueSkipped. An RRset they
//     agree is empty removes that type's glue (RFC 7477 §3.2.2: the result
//     "should be an empty set"). A nameserver no longer in the NS set has its
//     stored glue removed.
//   - any other type is refused. csyncTypes refuses such a bitmap before
//     anything is fetched; this refuses it too, for a caller that builds its
//     own type list.
//   - a change that would leave a nameserver it adds, or whose glue it changes,
//     with neither A nor AAAA glue is refused as a whole
//     (csyncNameserversWithoutGlue).
//   - a scan refusal from fetch (the parent's policy requires DNSSEC and the
//     data did not validate, scanner_trust.go) is terminal in both passes:
//     RFC 7477 §3 processes nothing then.
//
// The DNSSEC requirement lives in the fetcher the scanner passes, not in this
// rule. The UPDATE path (CheckDelegationNSCoherence) authenticates the change
// by the child's SIG(0) signature instead, and checks coherence with plain
// agreement. Under a policy that requires DNSSEC the fetcher hands on an
// empty RRset only when the proof of the absence validates Secure (#779), and
// reports any other as an absenceNotProven error. That glue type is then kept
// where the parent holds it, and the skip reported. Where the parent holds
// none, or the nameserver is new, there is nothing an empty RRset would
// change, and nothing is reported.
//
// currentNS is the NS RRset the parent publishes for the child now. When the
// bitmap does not list NS it is also the resulting NS set: the NS RRset stays
// as it is, and the glue passes work from it.
func computeCsyncDelta(ctx context.Context, childZone string, types []uint16, currentNS []dns.RR,
	currentGlue currentGlueLookup, fetch childRRsetFetcher, lg *log.Logger, verbose, debug bool) (csyncDelta, error) {

	// The scanner always passes a logger, but this is a free function now and
	// the next caller is a different subsystem. Defaulting costs one line and
	// turns "forgot the logger" from a panic in the middle of a delegation
	// decision into silence.
	if lg == nil {
		lg = log.New(io.Discard, "", 0)
	}

	var d csyncDelta
	var newNSRRs []dns.RR // populated by the NS pass, used by the glue passes

	for _, t := range types {
		switch t {
		case dns.TypeNS:
			childNS, nsInSync, err := fetch(ctx, childZone, dns.TypeNS)
			if isScanRefusal(err) {
				lg.Printf("ProcessCSYNCNotify: %s: NS refused: %v", childZone, err)
				return csyncDelta{}, err
			}
			if err != nil {
				lg.Printf("ProcessCSYNCNotify: %s: error querying NS: %v", childZone, err)
				return csyncDelta{}, fmt.Errorf("error querying NS: %v", err)
			}
			if !nsInSync {
				lg.Printf("ProcessCSYNCNotify: %s: child NS not in sync for NS RRset, aborting", childZone)
				return csyncDelta{}, errors.New("child nameservers not in sync for NS")
			}
			if len(childNS) == 0 {
				lg.Printf("ProcessCSYNCNotify: %s: empty NS RRset from child, rejecting per RFC 7477", childZone)
				return csyncDelta{}, errors.New("empty NS RRset from child, rejected")
			}
			newNSRRs = childNS

			changed, adds, removes := core.RRsetDiffer(childZone, newNSRRs, currentNS, dns.TypeNS, lg, verbose, debug)
			if changed {
				d.NSAdds, d.NSRemoves = adds, removes
				d.Changed = true
				lg.Printf("ProcessCSYNCNotify: %s: NS changed: %d adds, %d removes", childZone, len(adds), len(removes))
			} else {
				lg.Printf("ProcessCSYNCNotify: %s: NS unchanged", childZone)
			}

		case dns.TypeA, dns.TypeAAAA:
			typeStr := dns.TypeToString[t]

			effectiveNS := newNSRRs
			if len(effectiveNS) == 0 {
				effectiveNS = currentNS
			}
			newInBailiwick := inBailiwickNSNames(childZone, effectiveNS)
			oldInBailiwick := inBailiwickNSNames(childZone, currentNS)
			newNSSet := canonicalNameSet(newInBailiwick)
			oldNSSet := canonicalNameSet(oldInBailiwick)

			// Every in-bailiwick nameserver of the resulting NS set: glue from the child.
			for _, nsName := range newInBailiwick {
				nsCanon := core.CanonicalizeName(dns.Fqdn(nsName))

				newGlue, glueInSync, err := fetch(ctx, nsName, t)
				if isScanRefusal(err) {
					// Fetched and not trusted: RFC 7477 §3 processes nothing,
					// where a nameserver that could not be reached is only skipped.
					lg.Printf("ProcessCSYNCNotify: %s: %s for %s refused: %v", childZone, typeStr, nsName, err)
					return csyncDelta{}, err
				}
				if isAbsenceNotProven(err) {
					// Only glue the parent holds can go stale. A new nameserver
					// without this type has nothing to add, and one the parent
					// holds no such glue for has nothing to remove.
					if current, _ := currentGlue(nsName, t); !oldNSSet[nsCanon] || len(current) == 0 {
						continue
					}
				}
				if err != nil {
					lg.Printf("ProcessCSYNCNotify: %s: error querying %s for %s: %v", childZone, typeStr, nsName, err)
					d.GlueSkipped = append(d.GlueSkipped, fmt.Sprintf("%s %s: %v", nsName, typeStr, err))
					continue
				}
				if !glueInSync {
					lg.Printf("ProcessCSYNCNotify: %s: child NS not in sync for %s %s, skipping", childZone, nsName, typeStr)
					d.GlueSkipped = append(d.GlueSkipped, fmt.Sprintf("%s %s: the child's nameservers do not agree on it", nsName, typeStr))
					continue
				}

				if oldNSSet[nsCanon] {
					// Nameserver kept: diff its glue against what the parent holds.
					current, _ := currentGlue(nsName, t)
					changed, adds, removes := core.RRsetDiffer(nsName, newGlue, current, t, lg, verbose, debug)
					if changed {
						d.GlueAdds = append(d.GlueAdds, adds...)
						d.GlueRemoves = append(d.GlueRemoves, removes...)
						d.Changed = true
						if len(newGlue) == 0 {
							d.GlueGone = append(d.GlueGone, nsName+" "+typeStr)
						}
						lg.Printf("ProcessCSYNCNotify: %s: %s glue for %s changed: %d adds, %d removes", childZone, typeStr, nsName, len(adds), len(removes))
					}
				} else if len(newGlue) > 0 {
					// Nameserver new: all of its glue is an add.
					d.GlueAdds = append(d.GlueAdds, newGlue...)
					d.Changed = true
					lg.Printf("ProcessCSYNCNotify: %s: new NS %s, adding %d %s glue records", childZone, nsName, len(newGlue), typeStr)
				}
			}

			// Nameserver gone from the NS set: whatever glue the parent holds for it goes.
			for _, nsName := range oldInBailiwick {
				if newNSSet[core.CanonicalizeName(dns.Fqdn(nsName))] {
					continue
				}
				if glue, present := currentGlue(nsName, t); present {
					d.GlueRemoves = append(d.GlueRemoves, glue...)
					d.Changed = true
					lg.Printf("ProcessCSYNCNotify: %s: removed NS %s, removing %d %s glue records", childZone, nsName, len(glue), typeStr)
				}
			}

		default:
			lg.Printf("ProcessCSYNCNotify: %s: RR type %s in CSYNC bitmap is not processed here, not acting on the CSYNC", childZone, dns.Type(t).String())
			return csyncDelta{}, errCsyncUnsupportedTypes([]string{dns.Type(t).String()})
		}
	}

	if d.Changed {
		resultingNS := newNSRRs
		if len(resultingNS) == 0 {
			resultingNS = currentNS
		}
		if bare := csyncNameserversWithoutGlue(childZone, resultingNS, currentNS, currentGlue, d.GlueAdds, d.GlueRemoves); len(bare) > 0 {
			lg.Printf("ProcessCSYNCNotify: %s: the result would leave %v with no glue, not processing the CSYNC", childZone, bare)
			return csyncDelta{}, fmt.Errorf("the result would leave in-bailiwick nameserver(s) %s of %s with no A or AAAA glue, so the CSYNC is not processed (RFC 7477 §3.2.2)",
				strings.Join(bare, ", "), childZone)
		}
	}
	return d, nil
}

// csyncNameserversWithoutGlue returns the in-bailiwick nameservers of the
// resulting NS set nsRRs that the change adds or whose glue it changes, and
// that would have neither A nor AAAA glue once adds and removes are applied to
// the glue the parent holds now.
//
// RFC 7477 §3.2.2: "if the end result of processing would leave no glue
// records present in the parent zone for any of the in-bailiwick NS records,
// then the parent MUST NOT update the glue address records." It is read per
// nameserver, and computeCsyncDelta refuses the whole CSYNC rather than only
// its glue: an NS change published without its glue is the broken delegation
// the rule is there to prevent.
//
// A nameserver in currentNS whose glue the change does not touch is not
// checked, as on the UPDATE path (CheckDelegationNSCoherence). If it already
// has no glue, that delegation was broken before this CSYNC, and refusing
// every CSYNC the child sends until someone repairs it helps no one.
func csyncNameserversWithoutGlue(zone string, nsRRs, currentNS []dns.RR, currentGlue currentGlueLookup, adds, removes []dns.RR) []string {
	kept := canonicalNameSet(inBailiwickNSNames(zone, currentNS))
	touched := map[string]bool{}
	for _, set := range [][]dns.RR{adds, removes} {
		for _, rr := range set {
			touched[core.CanonicalizeName(dns.Fqdn(rr.Header().Name))] = true
		}
	}
	var bare []string
	for _, ns := range inBailiwickNSNames(zone, nsRRs) {
		if key := core.CanonicalizeName(dns.Fqdn(ns)); kept[key] && !touched[key] {
			continue
		}
		if len(csyncGlueAfter(ns, dns.TypeA, currentGlue, adds, removes))+
			len(csyncGlueAfter(ns, dns.TypeAAAA, currentGlue, adds, removes)) == 0 {
			bare = append(bare, ns)
		}
	}
	return bare
}

// csyncGlueAfter is the glue of qtype at owner once adds and removes are
// applied to what the parent holds now.
func csyncGlueAfter(owner string, qtype uint16, currentGlue currentGlueLookup, adds, removes []dns.RR) []dns.RR {
	has := func(set []dns.RR, rr dns.RR) bool {
		for _, s := range set {
			if core.IsDuplicate(s, rr) {
				return true
			}
		}
		return false
	}
	current, _ := currentGlue(owner, qtype)
	var out []dns.RR
	for _, rr := range current {
		if !has(removes, rr) {
			out = append(out, rr)
		}
	}
	for _, rr := range adds {
		if h := rr.Header(); h.Rrtype == qtype && core.EqualNames(h.Name, owner) && !has(out, rr) {
			out = append(out, rr)
		}
	}
	return out
}
