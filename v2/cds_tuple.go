/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package tdns

import (
	"fmt"
	"strings"

	"github.com/miekg/dns"
)

// The CDS RRset compared as a set of DS-shaped tuples: what the DS engine,
// the CDNSKEY check and the key lifecycle's CDS cleanup all compare by.

// cdsTuple is the comparison key for compare-on-cleanup. RFC 4034
// §5.1 defines a DS by these four fields; CDS shares the same shape.
// TTL, ownername case, and slice order are intentionally excluded so
// incidental differences (re-canonicalization on re-signing, TTL
// adjustments) don't cause false-mismatch.
type cdsTuple struct {
	KeyTag     uint16
	Algorithm  uint8
	DigestType uint8
	Digest     string // lower-case hex; build with newCdsTuple
}

// newCdsTuple is the comparison tuple of one DS-shaped record. The digest is
// hex, and hex has no case: ToDS and the wire give lower case, while the DNS
// library prints a DS digest in upper case, so a CDS read back from text -- a
// journal replay at a restart, a zone file -- carries upper case. Compared
// as written, the same CDS looked different after every restart and was
// republished.
func newCdsTuple(keyTag uint16, algorithm, digestType uint8, digest string) cdsTuple {
	return cdsTuple{KeyTag: keyTag, Algorithm: algorithm, DigestType: digestType, Digest: strings.ToLower(digest)}
}

// currentCdsTuples reads the CDS RRset from the in-memory zone apex
// and returns its DS-identifying tuples. Returns an empty map if the
// zone has no CDS RRset.
func currentCdsTuples(zd *ZoneData) (map[cdsTuple]struct{}, error) {
	apex, err := zd.GetOwner(zd.ZoneName)
	if err != nil {
		return nil, fmt.Errorf("GetOwner: %w", err)
	}
	out := make(map[cdsTuple]struct{})
	if apex == nil {
		return out, nil
	}
	rrset, exists := apex.RRtypes.Get(dns.TypeCDS)
	if !exists {
		return out, nil
	}
	for _, rr := range rrset.RRs {
		c, ok := rr.(*dns.CDS)
		if !ok {
			continue
		}
		out[newCdsTuple(c.DS.KeyTag, c.DS.Algorithm, c.DS.DigestType, c.DS.Digest)] = struct{}{}
	}
	return out, nil
}

func cdsTupleSetsEqual(a, b map[cdsTuple]struct{}) bool {
	if len(a) != len(b) {
		return false
	}
	for k := range a {
		if _, ok := b[k]; !ok {
			return false
		}
	}
	return true
}
