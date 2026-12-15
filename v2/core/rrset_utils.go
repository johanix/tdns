/*
 * Copyright (c) 2024 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */
package core

import (
	"bytes"
	"fmt"
	"log"
	"strings"

	"github.com/miekg/dns"
)

// IsDuplicate checks if two RRs are duplicates, excluding TTL.
// Wraps dns.IsDuplicate but fixes PrivateRR comparison: miekg/dns
// PrivateRR.isDuplicate always returns false, so we compare by
// wire format instead.
//
// It also fixes records whose RDATA is the same on the wire but not in the
// struct: dns.IsDuplicate compares fields the library keeps as presentation
// text as strings. A DS digest read from text (a zone file, the journal) keeps
// the case it was written in, and the library writes it upper case; one
// unpacked from the wire is lower case. The same DS then did not match itself,
// and a child's delete of it removed nothing (#843). Other hex and base32
// fields (SSHFP, TLSA, NSEC3, ...) have the same trap.
func IsDuplicate(r1, r2 dns.RR) bool {
	p1, ok1 := r1.(*dns.PrivateRR)
	p2, ok2 := r2.(*dns.PrivateRR)
	if ok1 && ok2 {
		// Both are PrivateRR — compare header (type + name) and RDATA
		if r1.Header().Rrtype != r2.Header().Rrtype {
			return false
		}
		if !dns.IsSubDomain(r1.Header().Name, r2.Header().Name) ||
			!dns.IsSubDomain(r2.Header().Name, r1.Header().Name) {
			return false
		}
		// Compare RDATA by packing to wire format
		buf1 := make([]byte, p1.Data.Len())
		buf2 := make([]byte, p2.Data.Len())
		n1, err1 := p1.Data.Pack(buf1)
		n2, err2 := p2.Data.Pack(buf2)
		if err1 != nil || err2 != nil || n1 != n2 {
			return false
		}
		return bytes.Equal(buf1[:n1], buf2[:n2])
	}
	if dns.IsDuplicate(r1, r2) {
		return true
	}
	h1, h2 := r1.Header(), r2.Header()
	if h1.Rrtype != h2.Rrtype || h1.Class != h2.Class || !EqualNames(h1.Name, h2.Name) {
		return false
	}
	// Where both hold only what dns.IsDuplicate compares in full, its no is
	// final and nothing needs to be encoded.
	if comparedInFull(r1) && comparedInFull(r2) {
		return false
	}
	// Through RFC 3597 form: the RDATA is packed and read back as hex, and the
	// records themselves are not written to (dns.PackRR sets Rdlength on its
	// argument, and these may be records a published zone is serving).
	u1, u2 := new(dns.RFC3597), new(dns.RFC3597)
	if u1.ToRFC3597(r1) != nil || u2.ToRFC3597(r2) != nil {
		return false
	}
	return u1.Rdata == u2.Rdata
}

// comparedInFull reports whether dns.IsDuplicate sees all there is to see in
// rr's RDATA: addresses, numbers, and names written without escapes. A name
// with a backslash has other spellings, which only the wire form brings
// together.
func comparedInFull(rr dns.RR) bool {
	var name string
	switch r := rr.(type) {
	case *dns.A, *dns.AAAA:
	case *dns.NS:
		name = r.Ns
	case *dns.CNAME:
		name = r.Target
	case *dns.PTR:
		name = r.Ptr
	case *dns.MX:
		name = r.Mx
	default:
		return false
	}
	return !strings.Contains(name, `\`)
}

// RRsetDiffer compares old and new DNS resource record slices for a given RR type in a zone, ignoring RRSIG records.
// It returns: a boolean that is true if the RRsets differ, a slice of records present in newrrs but not in oldrrs (adds), and a slice of records present in oldrrs but not in newrrs (removes).
// RRsetDiffer compares old and new DNS resource records of a specific type in a zone and reports whether the RRsets differ,
// returning slices of records that were added and removed.
// It ignores RRSIG records and determines equality using dns.IsDuplicate. When verbose or debug are true, comparison details
// are written to the provided logger.
func RRsetDiffer(zone string, newrrs, oldrrs []dns.RR, rrtype uint16, lg *log.Logger, verbose, debug bool) (bool, []dns.RR, []dns.RR) {
	var match, rrsets_differ bool
	typestr := dns.TypeToString[rrtype]
	adds := []dns.RR{}
	removes := []dns.RR{}

	if debug {
		lg.Printf("*** RRD: Comparing %s RRsets for %s:", typestr, zone)
		lg.Printf("-------- Old set for %s %s:", zone, typestr)
		for _, rr := range oldrrs {
			lg.Printf("%s", rr.String())
		}
		lg.Printf("-------- New set for %s %s:", zone, typestr)
		for _, rr := range newrrs {
			lg.Printf("%s", rr.String())
		}
	}
	// compare oldrrs to newrrs
	for _, orr := range oldrrs {
		if dns.TypeToString[orr.Header().Rrtype] == "RRSIG" {
			continue
		}
		match = false
		for _, nrr := range newrrs {
			if IsDuplicate(orr, nrr) {
				match = true
				break
			}
		}
		// if we get here w/o match then this orr has no equal nrr
		if !match {
			rrsets_differ = true
			removes = append(removes, orr)
		}
	}

	// compare newrrs to oldrrs
	for _, nrr := range newrrs {
		if dns.TypeToString[nrr.Header().Rrtype] == "RRSIG" {
			continue
		}
		match = false
		for _, orr := range oldrrs {
			if IsDuplicate(nrr, orr) {
				match = true
				break
			}
		}
		// if we get here w/o match then this nrr has no equal orr
		if !match {
			rrsets_differ = true
			adds = append(adds, nrr)
		}
	}
	if verbose {
		lg.Printf("*** RRD: RRsetDiffer: Zone %s %s rrsets_differ: %v\n***Adds: %v\n***Removes: %v", zone, typestr, rrsets_differ, adds, removes)
	}
	return rrsets_differ, adds, removes
}

func (rrset *RRset) RRsetDiffer(newrrset *RRset, lg *log.Logger, verbose, debug bool) (bool, []dns.RR, []dns.RR) {
	emptySlice := []dns.RR{}

	// Nil guard: if either RRset is nil, treat as no difference
	if rrset == nil && newrrset == nil {
		return false, emptySlice, emptySlice
	}
	if rrset == nil || newrrset == nil {
		// One is nil, the other is not - they differ
		return true, emptySlice, emptySlice
	}

	// Treat nil .RRs as empty slices
	oldrrs := rrset.RRs
	if oldrrs == nil {
		oldrrs = emptySlice
	}
	newrrs := newrrset.RRs
	if newrrs == nil {
		newrrs = emptySlice
	}

	var match, rrsets_differ bool
	typestr := dns.TypeToString[rrset.RRtype]
	adds := []dns.RR{}
	removes := []dns.RR{}

	if debug {
		lg.Printf("*** RRD: Comparing %s RRsets for %s:", typestr, rrset.Name)
		lg.Printf("-------- Old set for %s %s:", rrset.Name, typestr)
		for _, rr := range oldrrs {
			lg.Printf("%s", rr.String())
		}
		lg.Printf("-------- New set for %s %s:", rrset.Name, typestr)
		for _, rr := range newrrs {
			lg.Printf("%s", rr.String())
		}
	}
	// compare oldrrs to newrrs
	for _, orr := range oldrrs {
		if orr.Header().Rrtype == dns.TypeRRSIG {
			continue
		}
		match = false
		for _, nrr := range newrrs {
			if IsDuplicate(orr, nrr) {
				match = true
				break
			}
		}
		// if we get here w/o match then this orr has no equal nrr
		if !match {
			rrsets_differ = true
			removes = append(removes, orr)
		}
	}

	// compare newrrs to oldrrs
	for _, nrr := range newrrs {
		if nrr.Header().Rrtype == dns.TypeRRSIG {
			continue
		}
		match = false
		for _, orr := range oldrrs {
			if IsDuplicate(nrr, orr) {
				match = true
				break
			}
		}
		// if we get here w/o match then this nrr has no equal orr
		if !match {
			rrsets_differ = true
			adds = append(adds, nrr)
		}
	}
	if verbose {
		lg.Printf("*** RRD: RRsetDiffer: Zone %s %s rrsets_differ: %v\n***Adds: %v\n***Removes: %v", rrset.Name, typestr, rrsets_differ, adds, removes)
	}
	return rrsets_differ, adds, removes
}

// RRSIGsDiffer compares two slices of RRSIGs and returns true if they differ.
// Two RRSIG slices are considered equal if they contain the same RRSIGs (using dns.IsDuplicate for comparison),
// regardless of order. Returns true if the RRSIGs differ, false if they are the same.
func (rrset *RRset) RRSIGsDiffer(newrrset *RRset) bool {
	// Nil guard: if both RRsets are nil, RRSIGs are the same (both empty)
	if rrset == nil && newrrset == nil {
		return false
	}
	// If one is nil and the other is not, check if the non-nil one has any RRSIGs
	if rrset == nil {
		// Old is nil (no RRSIGs), check if new has any
		if len(newrrset.RRSIGs) == 0 {
			return false // Both effectively empty
		}
		return true // New has RRSIGs, old doesn't
	}
	if newrrset == nil {
		// New is nil (no RRSIGs), check if old has any
		if len(rrset.RRSIGs) == 0 {
			return false // Both effectively empty
		}
		return true // Old has RRSIGs, new doesn't
	}

	// Both are non-nil, treat nil .RRSIGs as empty slices
	oldRRSIGs := rrset.RRSIGs
	if oldRRSIGs == nil {
		oldRRSIGs = []dns.RR{}
	}
	newRRSIGs := newrrset.RRSIGs
	if newRRSIGs == nil {
		newRRSIGs = []dns.RR{}
	}

	if len(oldRRSIGs) != len(newRRSIGs) {
		return true
	}
	// Compare old RRSIGs to new RRSIGs
	for _, oldSig := range oldRRSIGs {
		found := false
		for _, newSig := range newRRSIGs {
			if dns.IsDuplicate(oldSig, newSig) {
				found = true
				break
			}
		}
		if !found {
			return true
		}
	}
	// Compare new RRSIGs to old RRSIGs (check the other direction)
	for _, newSig := range newRRSIGs {
		found := false
		for _, oldSig := range oldRRSIGs {
			if dns.IsDuplicate(newSig, oldSig) {
				found = true
				break
			}
		}
		if !found {
			return true
		}
	}
	return false
}

// RemoveRR removes rr from the RRset, and reports whether it was there.
// It does not log: the result says what it did, for the caller to log
// through its own logger. verbose and debug are unused.
func (rrset *RRset) RemoveRR(rr dns.RR, verbose, debug bool) bool {
	for i, r := range rrset.RRs {
		if IsDuplicate(r, rr) {
			rrset.RRs = append(rrset.RRs[:i], rrset.RRs[i+1:]...)
			rrset.RRSIGs = []dns.RR{}
			return true
		}
	}
	return false
}

// Add adds a RR to the RRset if it is not already present.
func (rrset *RRset) Add(rr dns.RR) {
	for _, rr2 := range rrset.RRs {
		if IsDuplicate(rr, rr2) {
			// log.Printf("rrset.Add: RR already present: %s", rr.String())
			return
		}
	}
	// log.Printf("rrset.Add: Adding RR: %s to RRset\n%v", rr.String(), rrset.RRs)
	rrset.RRs = append(rrset.RRs, rr)
}

// Delete deletes a RR from the RRset if it is present.
func (rrset *RRset) Delete(rr dns.RR) {
	for i, rr2 := range rrset.RRs {
		if IsDuplicate(rr, rr2) {
			// log.Printf("rrset.Delete: Found RR: %s in RRset\n%v", rr.String(), rrset.RRs)
			rrset.RRs = append(rrset.RRs[:i], rrset.RRs[i+1:]...)
			return
		}
	}
	// log.Printf("rrset.Delete: RR not found: %s", rr.String())
}

func (rrset *RRset) Clone() *RRset {
	if rrset == nil {
		return nil
	}

	clone := &RRset{
		Name:   rrset.Name,
		Class:  rrset.Class,
		RRtype: rrset.RRtype,
	}
	for _, rr := range rrset.RRs {
		if rr != nil {
			clone.RRs = append(clone.RRs, dns.Copy(rr))
		}
	}
	for _, sig := range rrset.RRSIGs {
		if sig != nil {
			clone.RRSIGs = append(clone.RRSIGs, dns.Copy(sig))
		}
	}
	return clone
}

func (rrset *RRset) String(maxlen int) (out string) {
	// A panic part-way (in an RR's String) is reported in the result, after
	// what was rendered before it: String has no error to return.
	defer func() {
		if r := recover(); r != nil {
			out += fmt.Sprintf("(RRset.String panic: %v)\n", r)
		}
	}()

	if rrset == nil {
		return "(nil RRset)\n"
	}

	out = ""
	rrCount := 0
	if rrset.RRs != nil {
		rrCount = len(rrset.RRs)
		for _, rr := range rrset.RRs {
			if rr == nil {
				continue
			}
			rrstr := rr.String() + "\n"
			if maxlen > 4 && len(rrstr) > maxlen {
				rrstr = rrstr[:maxlen-4] + "...\n"
			}
			out += rrstr
		}
	}
	sigCount := 0
	if rrset.RRSIGs != nil {
		sigCount = len(rrset.RRSIGs)
		for _, sig := range rrset.RRSIGs {
			if sig == nil {
				continue
			}
			sigstr := sig.String() + "\n"
			if maxlen > 4 && len(sigstr) > maxlen {
				sigstr = sigstr[:maxlen-4] + "...\n"
			}
			out += sigstr
		}
	}

	if out == "" {
		typeStr := "UNKNOWN"
		if rrset.RRtype > 0 {
			if value, ok := dns.TypeToString[rrset.RRtype]; ok && value != "" {
				typeStr = value
			} else {
				typeStr = fmt.Sprintf("TYPE%d", rrset.RRtype)
			}
		}
		name := rrset.Name
		if name == "" {
			name = "(empty)"
		}
		out = fmt.Sprintf("(empty RRset: name=%q type=%s rrs=%d rrsigs=%d)\n",
			name, typeStr, rrCount, sigCount)
	}

	return out
}
