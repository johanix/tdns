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

	for _, key := range order {
		w := want[key]
		rrs, err := parentRRset(ctx, servers, zd.ZoneName, key.name, key.rrtype)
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
// and returns the first answer that can be relied on. It is an error only when
// none gave one.
func parentRRset(ctx context.Context, servers []string, zone, name string, rrtype uint16) ([]dns.RR, error) {
	var errs []string
	for _, server := range servers {
		rrs, err := readBackQuery(ctx, server, zone, name, rrtype)
		if err == nil {
			return rrs, nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		errs = append(errs, fmt.Sprintf("%s: %v", server, err))
	}
	return nil, fmt.Errorf("could not read %s %s from the parent: %s", name, dns.TypeToString[rrtype], strings.Join(errs, "; "))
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
func readBackQuery(ctx context.Context, server, zone, name string, rrtype uint16) ([]dns.RR, error) {
	m := new(dns.Msg)
	m.SetQuestion(name, rrtype)
	// Dialled here and closed when ctx ends: the client's own ExchangeContext
	// honours the context's deadline and not its cancellation.
	conn, err := (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "tcp", server)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	res, _, err := (&dns.Client{Net: "tcp"}).ExchangeWithConn(m, &dns.Conn{Conn: conn})
	if err != nil {
		return nil, err
	}
	if res.Rcode != dns.RcodeSuccess {
		return nil, fmt.Errorf("rcode %s", dns.RcodeToString[res.Rcode])
	}
	if res.Truncated {
		return nil, fmt.Errorf("the answer is truncated")
	}
	zone = core.CanonicalizeName(dns.Fqdn(zone))
	switch {
	case res.Authoritative:
		// At or below the cut, a server that hosts the child zone as well as the
		// parent's answers from the child's own data, and that says nothing about
		// the parent's delegation. DS is the exception: it sits on the parent's
		// side of the cut.
		if dns.IsSubDomain(zone, name) && rrtype != dns.TypeDS {
			return nil, fmt.Errorf("an authoritative answer for %s is %s's own data, not the parent's delegation", name, zone)
		}
	case !holdsReferralToZone(res.Ns, zone):
		return nil, fmt.Errorf("the answer is neither authoritative nor a referral to %s", zone)
	}
	// The first section that holds the RRset: the answer, else the referral's
	// authority, else its glue.
	for _, section := range [][]dns.RR{res.Answer, res.Ns, res.Extra} {
		var rrs []dns.RR
		for _, rr := range section {
			if h := rr.Header(); h.Rrtype == rrtype && core.CanonicalizeName(dns.Fqdn(h.Name)) == name {
				rrs = append(rrs, rr)
			}
		}
		if len(rrs) > 0 {
			return rrs, nil
		}
	}
	return nil, nil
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
