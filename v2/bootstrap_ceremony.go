package tdns

import (
	core "github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
)

// bootstrapCeremony inspects a DNS UPDATE's Update section for the SIG(0) key
// ceremony of draft-ietf-dnsop-delegation-mgmt-via-ddns-03 §"Bootstrapping
// the Child's Key" and §"Rolling the SIG(0) Key and Re-bootstrapping":
//
//	DEL child.parent. 0     ANY KEY   (optional — remove any previous keys)
//	ADD child.parent. {ttl} IN  KEY   (the new key)
//
// Signed by the new key, it is the bootstrap UPDATE: the DEL takes effect
// only when the new key is promoted to trusted (promoteChildKey). Signed by
// the child's trusted key, it is the -03 rollover: the new key is trusted at
// once and the DEL takes effect at once (the ZoneUpdater's TRUSTSTORE-UPDATE).
//
// It accepts exactly one ADD (class INET) KEY, optionally accompanied by a
// single "DEL <name> ANY KEY" (class ANY, type KEY) for the SAME owner name.
// Any other content makes it not a ceremony (ok=false), so the strict
// single-RR key-upload rules still apply elsewhere.
//
// Note: a wire "DEL <name> ANY KEY" is a class-ANY, rdlength-0 record that
// miekg/dns (and the tdns fork) represents as *dns.ANY with the KEY type in its
// header, so this classifies on the header's Class+Rrtype, not the Go type.
func bootstrapCeremony(ns []dns.RR) (addKey *dns.KEY, hasDelAnyKey bool, ok bool) {
	var delName string
	for _, rr := range ns {
		h := rr.Header()
		switch {
		case h.Class == dns.ClassINET && h.Rrtype == dns.TypeKEY:
			k, isKey := rr.(*dns.KEY)
			if !isKey || addKey != nil {
				return nil, false, false // malformed, or more than one ADD KEY
			}
			addKey = k
		case h.Class == dns.ClassANY && h.Rrtype == dns.TypeKEY:
			if h.Rdlength != 0 {
				// RFC 2136 §2.5.2: a delete-RRset record carries RDLENGTH=0.
				// Classifying on Class+Type alone would accept a record with
				// RDATA as a wholesale "delete every KEY at this name".
				return nil, false, false
			}
			if hasDelAnyKey {
				return nil, false, false // more than one DEL ANY KEY
			}
			hasDelAnyKey = true
			delName = h.Name
		default:
			return nil, false, false // anything else disqualifies the ceremony
		}
	}
	if addKey == nil {
		return nil, false, false // must add exactly one KEY
	}
	// core.EqualNames, not strings.EqualFold. This comparison is what confines
	// the DEL half to the name the ADD half is uploading a key for, and a DEL
	// that clears the wrong owner's KEY RRset is exactly what deferring the
	// delete to promotion exists to prevent. strings.EqualFold applies Unicode simple
	// case-folding, so it calls "K.example." (U+212A KELVIN SIGN) the same name
	// as "k.example."; RFC 4343 folds US-ASCII A-Z only. See core.EqualNames and
	// tdns#415.
	if hasDelAnyKey && !core.EqualNames(delName, addKey.Header().Name) {
		return nil, false, false // the DEL must target the same owner as the ADD
	}
	return addKey, hasDelAnyKey, true
}
