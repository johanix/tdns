package tdns

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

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
func (zd *ZoneData) parentServesUpdate(ctx context.Context, update []dns.RR) (applied bool, detail string, err error) {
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
		if err := zd.FetchParentDataContext(ctx, Globals.ImrEngine); err != nil {
			return false, "", err
		}
	}
	servers := append([]string(nil), zd.ParentServers...)
	if len(servers) == 0 {
		return false, "", fmt.Errorf("no nameserver of the parent %q is known", zd.GetParent())
	}

	// decided: something the UPDATE changes was seen in the parent's answer, so
	// that the parent's answer says it was applied. An answer that is not
	// complete (readBackQuery) shows what the parent serves and nothing about
	// what it does not: a record in it is there, and one missing from it may
	// still be served. Such an answer can refute an UPDATE, and confirm an add that
	// removes nothing from the RRset and whose every record it shows. It cannot
	// confirm a delete, an add that comes with one, or an add shown in part, and an
	// UPDATE it alone could confirm is not confirmed.
	//
	// unseen: the UPDATE removes records that an incomplete answer cannot show
	// gone, glue above all. A parent applies an UPDATE whole or not at all, so
	// they follow what else was seen, but only a removal seen carries them
	// (removalSeen): a record the UPDATE deletes, which was there before, seen
	// gone from a complete answer. What an add or a replacement leaves in place
	// does not, because the parent may have held it before the UPDATE and never
	// applied it.
	decided, unseen, removalSeen := false, false, false
	for _, key := range order {
		w := want[key]
		rrs, complete, err := parentRRset(ctx, servers, zd.ZoneName, key.name, key.rrtype)
		if err != nil {
			return false, "", err
		}
		typ := dns.TypeToString[key.rrtype]
		if w.replaces {
			if complete {
				if !sameRRsetContent(rrs, w.adds) {
					return false, fmt.Sprintf("%s %s: the parent serves %d record(s), the UPDATE leaves %d",
						key.name, typ, len(rrs), len(w.adds)), nil
				}
				decided = true
			} else {
				for _, rr := range rrs {
					if !recordIn(w.adds, rr) {
						return false, fmt.Sprintf("%s %s: the parent serves a record the UPDATE removes", key.name, typ), nil
					}
				}
				unseen = true
			}
		}
		removes := w.replaces || len(w.deletes) > 0
		shown := 0
		for _, rr := range w.adds {
			switch {
			case recordIn(rrs, rr):
				shown++
			case complete:
				return false, fmt.Sprintf("%s %s: the parent does not serve the added record", key.name, typ), nil
			}
		}
		// An add shown is there, and in an answer that is not complete that is all
		// it says. A parent that applied nothing can already hold one of the added
		// records, or all those the UPDATE keeps, and show only those: so the
		// UPDATE is confirmed only when it removes nothing from the RRset and
		// every record it adds is shown.
		if shown > 0 && (complete || (!removes && shown == len(w.adds))) {
			decided = true
		}
		for _, rr := range w.deletes {
			switch {
			case recordIn(rrs, rr):
				return false, fmt.Sprintf("%s %s: the parent still serves the deleted record", key.name, typ), nil
			case complete:
				decided, removalSeen = true, true
			default:
				unseen = true
			}
		}
	}
	if !decided {
		return false, "", fmt.Errorf("nothing the UPDATE changes can be told from what the parent serves: a referral does not show a delegation's glue completely")
	}
	if unseen && !removalSeen {
		return false, "", fmt.Errorf("what the parent serves shows nothing the UPDATE removes gone, and what it does show may have been there before the UPDATE: a referral does not show a delegation's glue completely")
	}
	return true, "", nil
}

// parentRRset asks the parent's nameservers, in turn, for the RRset at name
// and returns the first answer that can be relied on, and whether that answer
// is complete (readBackQuery). It is an error only when none gave one.
func parentRRset(ctx context.Context, servers []string, zone, name string, rrtype uint16) (rrs []dns.RR, complete bool, err error) {
	var errs []string
	for _, server := range servers {
		rrs, complete, err := readBackQuery(ctx, server, zone, name, rrtype)
		if err == nil {
			return rrs, complete, nil
		}
		if ctx.Err() != nil {
			return nil, false, ctx.Err()
		}
		errs = append(errs, fmt.Sprintf("%s: %v", server, err))
	}
	return nil, false, fmt.Errorf("could not read %s %s from the parent: %s", name, dns.TypeToString[rrtype], strings.Join(errs, "; "))
}

// readBackQuery reads the RRset at name from one of the parent's nameservers. A
// missing record reads as a deleted one, so an answer that may be missing
// records, or that does not come from the parent, is an error and never a
// "not there" (#1158):
//
//   - It goes over TCP. A delegation with many nameservers and glue does not fit
//     a UDP answer, and the part that does not is simply absent from it.
//   - At or below the delegation it must be a referral to the child zone, which
//     is what a parent answers there. An authoritative answer there comes from
//     the child's own zone when the server hosts it too, and an empty NOERROR
//     from a server that is neither says nothing about the parent. DS, which the
//     parent answers authoritatively, is the exception; names elsewhere may be
//     answered either way.
//
// complete says whether a record missing from the result is one the parent does
// not serve. It is for an authoritative answer, and for the NS RRset at the cut,
// which a referral carries in full in its authority section. Anything else read
// from a referral, the glue in its additional section above all, is only what
// the parent chose to put there: a parent may leave glue out, or serve glue for
// a nameserver that is no longer in the NS set and not show it.
func readBackQuery(ctx context.Context, server, zone, name string, rrtype uint16) (rrs []dns.RR, complete bool, err error) {
	m := new(dns.Msg)
	m.SetQuestion(name, rrtype)
	// Dialled here and closed when ctx ends: the client's own ExchangeContext
	// honours the context's deadline and not its cancellation.
	conn, err := (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "tcp", server)
	if err != nil {
		return nil, false, err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	res, _, err := (&dns.Client{Net: "tcp"}).ExchangeWithConn(m, &dns.Conn{Conn: conn})
	if err != nil {
		return nil, false, err
	}
	if res.Rcode != dns.RcodeSuccess {
		return nil, false, fmt.Errorf("rcode %s", dns.RcodeToString[res.Rcode])
	}
	if res.Truncated {
		return nil, false, fmt.Errorf("the answer is truncated")
	}
	zone = core.CanonicalizeName(dns.Fqdn(zone))
	switch {
	case res.Authoritative:
		// At or below the cut, a server that hosts the child zone as well as the
		// parent's answers from the child's own data, and that says nothing about
		// the parent's delegation. DS is the exception: it sits on the parent's
		// side of the cut.
		if dns.IsSubDomain(zone, name) && rrtype != dns.TypeDS {
			return nil, false, fmt.Errorf("an authoritative answer for %s is %s's own data, not the parent's delegation", name, zone)
		}
	case !holdsReferralToZone(res.Ns, zone):
		return nil, false, fmt.Errorf("the answer is neither authoritative nor a referral to %s", zone)
	}
	complete = res.Authoritative || (rrtype == dns.TypeNS && name == zone)
	// The first section that holds the RRset: the answer, else the referral's
	// authority, else its glue.
	for _, section := range [][]dns.RR{res.Answer, res.Ns, res.Extra} {
		var found []dns.RR
		for _, rr := range section {
			if h := rr.Header(); h.Rrtype == rrtype && core.CanonicalizeName(dns.Fqdn(h.Name)) == name {
				found = append(found, rr)
			}
		}
		if len(found) > 0 {
			return found, complete, nil
		}
	}
	return nil, complete, nil
}

// holdsReferralToZone says whether authority is a referral to zone: it holds an NS
// RRset owned by zone.
func holdsReferralToZone(authority []dns.RR, zone string) bool {
	for _, rr := range authority {
		if h := rr.Header(); h.Rrtype == dns.TypeNS && core.CanonicalizeName(dns.Fqdn(h.Name)) == zone {
			return true
		}
	}
	return false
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
