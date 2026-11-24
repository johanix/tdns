package tdns

import (
	"errors"
	"fmt"
	"strings"

	core "github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
)

// An UPDATE that gets no answer is not an UPDATE that was not applied (#1158).
//
// A parent applies an UPDATE and then answers it, and the answer can come after
// the sender has stopped listening. The sender then sends the UPDATE again, and
// a tdns parent answers a delete of a record it no longer holds NXRRSET (#843).
// Read as a refusal, that turned a delete the parent had applied into one the
// child was told the parent did not confirm, and the child kept the record.
//
// So after an attempt that got no answer, what the parent serves decides, not
// what its next answer says. This file reads it.

// errUpdateOutcomeUnknown: an UPDATE got no answer, and what the parent serves
// could not be read to tell whether it was applied.
var errUpdateOutcomeUnknown = errors.New("outcome of the UPDATE unknown")

// parentServesUpdate reads what the parent's own nameservers serve and says
// whether it is what update, the update section of an UPDATE the child sent,
// asks for: every record it adds is there and no record it deletes is. An RRset
// delete (class ANY) asks for the RRset to be exactly what the update adds to
// it, which is nothing when it adds nothing.
//
// applied false comes with the first difference found in detail. An error says
// the parent could not be read; it is not a "no".
func (zd *ZoneData) parentServesUpdate(update []dns.RR) (applied bool, detail string, err error) {
	type rrsetKey struct {
		name   string
		rrtype uint16
	}
	type wanted struct {
		adds, deletes []dns.RR
		replaces      bool
	}
	var order []rrsetKey
	want := map[rrsetKey]*wanted{}
	for _, rr := range update {
		h := rr.Header()
		if h.Rrtype == dns.TypeANY {
			return false, "", fmt.Errorf("an UPDATE that deletes a whole name cannot be read back")
		}
		key := rrsetKey{core.CanonicalizeName(dns.Fqdn(h.Name)), h.Rrtype}
		w := want[key]
		if w == nil {
			w = &wanted{}
			want[key] = w
			order = append(order, key)
		}
		switch h.Class {
		case dns.ClassINET:
			w.adds = append(w.adds, rr)
		case dns.ClassNONE:
			w.deletes = append(w.deletes, rr)
		case dns.ClassANY:
			w.replaces = true
		}
	}
	if len(order) == 0 {
		return false, "", fmt.Errorf("the UPDATE changes nothing that can be read back")
	}

	if len(zd.ParentServers) == 0 {
		if Globals.ImrEngine == nil {
			return false, "", fmt.Errorf("the parent's nameservers are not known and there is no resolver to look them up")
		}
		if err := zd.FetchParentData(Globals.ImrEngine); err != nil {
			return false, "", err
		}
	}
	servers := append([]string(nil), zd.ParentServers...)
	if len(servers) == 0 {
		return false, "", fmt.Errorf("no nameserver of the parent %q is known", zd.GetParent())
	}

	for _, key := range order {
		w := want[key]
		rrs, err := parentRRset(servers, key.name, key.rrtype)
		if err != nil {
			return false, "", err
		}
		typ := dns.TypeToString[key.rrtype]
		if w.replaces && !sameRRsetContent(rrs, w.adds) {
			return false, fmt.Sprintf("%s %s: the parent serves %d record(s), the UPDATE leaves %d",
				key.name, typ, len(rrs), len(w.adds)), nil
		}
		for _, rr := range w.adds {
			if !recordIn(rrs, rr) {
				return false, fmt.Sprintf("%s %s: the parent does not serve the added record", key.name, typ), nil
			}
		}
		for _, rr := range w.deletes {
			if recordIn(rrs, rr) {
				return false, fmt.Sprintf("%s %s: the parent still serves the deleted record", key.name, typ), nil
			}
		}
	}
	return true, "", nil
}

// parentRRset asks the parent's nameservers, in turn, for the RRset at name
// and returns the first answer. It is an error only when none answered.
func parentRRset(servers []string, name string, rrtype uint16) ([]dns.RR, error) {
	var errs []string
	for _, server := range servers {
		rrs, err := AuthQuery(name, server, rrtype)
		if err == nil {
			return rrs, nil
		}
		errs = append(errs, fmt.Sprintf("%s: %v", server, err))
	}
	return nil, fmt.Errorf("could not read %s %s from the parent: %s", name, dns.TypeToString[rrtype], strings.Join(errs, "; "))
}

// confirmedByReadBack is ur for an UPDATE whose answer did not come but whose
// result the parent serves: NOERROR, which is what the parent's answer would
// have been, with the rejection it did give (NXRRSET to a resend) dropped.
func confirmedByReadBack(ur UpdateResult) UpdateResult {
	ur.Rcode = dns.RcodeSuccess
	ur.EDEFound, ur.EDECode, ur.EDEMessage, ur.EDESender = false, 0, "", ""
	ur.readBack = true
	return ur
}
