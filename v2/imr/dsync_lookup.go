/*
 * Copyright (c) 2024 Johan Stenstam, johani@johani.org
 */

package imr

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"

	"github.com/johanix/tdns/v2/cache"
	core "github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
)

type DsyncResult struct {
	Qname  string
	Rdata  []*core.DSYNC
	Parent string
	Error  error
	// Validated reports whether the DSYNC lookup DNSSEC-validated.
	//
	// The API scheme consults it, and it is not optional there: the DSYNC
	// record names the target whose URI says where a BEARER credential gets
	// sent, so an unvalidated chain is an attacker's endpoint. The UPDATE
	// scheme consults it for the responses it ACTS ON
	// (update_response_auth.go in package tdns): the target is the UPDATE
	// Receiver's identity, whose published KEY the child trusts to
	// authenticate the receiver's answers to UPDATEs and whose SVCB
	// advertisement steers bootstrap, so an unvalidated DSYNC would let a
	// forged target choose that identity. Sending the UPDATE itself needs no
	// gate -- a misdirected SIG(0)-signed message leaks nothing -- which is
	// why the field is additive here rather than an error.
	Validated bool
	// Bogus: the DSYNC lookup carried a DNSSEC chain and it FAILED. Not the
	// same as an unsigned parent (Validated=false, Bogus=false): a consumer
	// may be configured to waive the latter, never the former.
	Bogus bool
}

// extractDsyncFromResponse extracts DSYNC records and parent zone name from Query response
func (imr *Imr) extractDsyncFromResponse(qname string, resp *Response, verbose bool) ([]*core.DSYNC, string, error) {
	var dsyncrrs []*core.DSYNC
	var parent string

	// If we got an answer with DSYNC records in Answer section
	if resp.RRset != nil && len(resp.RRset.RRs) > 0 {
		for _, rr := range resp.RRset.RRs {
			if prr, ok := rr.(*dns.PrivateRR); ok {
				imr.lgDns().Debug("extractDsyncFromResponse: DSYNC RR", "rr", rr.String())
				if dsyncrr, ok := prr.Data.(*core.DSYNC); ok {
					dsyncrrs = append(dsyncrrs, dsyncrr)
				} else {
					imr.lgDns().Error("Error: answer is not a DSYNC RR", "rr", rr.String())
				}
			} else if _, ok := rr.(*dns.RRSIG); ok {
				// ignore RRSIGs
			} else {
				imr.lgDns().Error("Error: answer is not a DSYNC RR", "rr", rr.String())
			}
		}
		if len(dsyncrrs) > 0 {
			return dsyncrrs, "", nil
		}
	}

	// If Answer is empty, this is a negative response
	// Check the cache for negative response data - extract SOA from NegAuthority
	// The SOA owner name in the Authority section tells us the parent zone
	cached := imr.Cache.Get(qname, core.TypeDSYNC)
	if cached != nil && len(cached.NegAuthority) > 0 {
		// Look for SOA RRset in NegAuthority
		for _, negRRset := range cached.NegAuthority {
			if negRRset != nil && negRRset.RRtype == dns.TypeSOA && len(negRRset.RRs) > 0 {
				// Found SOA in negative authority
				for _, rr := range negRRset.RRs {
					if soa, ok := rr.(*dns.SOA); ok {
						parent = soa.Header().Name
						return nil, parent, nil
					}
				}
				// Use the RRset name if SOA type assertion fails
				if negRRset.Name != "" {
					parent = negRRset.Name
					return nil, parent, nil
				}
			}
		}
	}

	// Check if there was an error
	if resp.Error {
		return dsyncrrs, "", fmt.Errorf("error querying %s DSYNC: %s", qname, resp.ErrorMsg)
	}

	// If we get here and have no records, return empty result
	return dsyncrrs, "", nil
}

func (imr *Imr) DsyncDiscovery(ctx context.Context, child string, verbose bool) (DsyncResult, error) {
	var dr DsyncResult

	// Normalize child to FQDN
	child = dns.Fqdn(child)
	if child == "." || child == "" {
		return dr, fmt.Errorf("DsyncDiscovery: invalid child zone name %q", child)
	}

	imr.lgDns().Debug("discovering DSYNC for parent of child zone", "zone", child)

	// Step 1: One level up
	labels := dns.SplitDomainName(child)
	prefix := labels[0]
	parent_guess := dns.Fqdn(strings.Join(labels[1:], "."))
	name := dsyncPerChildLookupName(prefix, parent_guess)

	imr.lgDns().Debug("looking up DSYNC", "name", name)
	resp, err := imr.Query(ctx, name, core.TypeDSYNC, dns.ClassINET)
	if err != nil {
		imr.lgDns().Error("error during ImrQuery", "err", err)
		return dr, err
	}

	prrs, parent, err := imr.extractDsyncFromResponse(name, resp, verbose)
	if err != nil {
		imr.lgDns().Error("error extracting DSYNC from response", "err", err)
		return dr, err
	}
	if len(prrs) > 0 {
		dr = DsyncResult{Qname: name, Rdata: prrs, Parent: parent_guess, Validated: resp != nil && resp.Validated, Bogus: resp != nil && resp.ValidationState == cache.ValidationStateBogus}
		imr.lgDns().Debug("found DSYNC RRs", "count", len(prrs), "name", name, "rrs", prrs)
		return dr, nil
	}

	// Step 2: Under the inferred parent
	if parent != "" && parent != parent_guess {
		var ok bool
		if dns.Fqdn(parent) == "." {
			prefix, ok = strings.CutSuffix(child, ".")
		} else {
			prefix, ok = strings.CutSuffix(child, "."+parent)
		}
		if !ok {
			return dr, fmt.Errorf("misidentified parent for %s: %v", child, parent)
		}
		name = dsyncPerChildLookupName(prefix, parent)
		imr.lgDns().Debug("looking up DSYNC", "name", name)
		resp, err = imr.Query(ctx, name, core.TypeDSYNC, dns.ClassINET)
		if err != nil {
			imr.lgDns().Error("error during ImrQuery", "err", err)
			return dr, err
		}
		prrs, _, err = imr.extractDsyncFromResponse(name, resp, verbose)
		if err != nil {
			imr.lgDns().Error("error extracting DSYNC from response", "err", err)
			return dr, err
		}
		if len(prrs) > 0 {
			return DsyncResult{Qname: name, Rdata: prrs, Parent: parent, Validated: resp != nil && resp.Validated, Bogus: resp != nil && resp.ValidationState == cache.ValidationStateBogus}, nil
		}
	}

	// Step 3: At the parent apex
	if parent == "" {
		parent = parent_guess
	}
	name = DsyncOwnerName(parent)

	imr.lgDns().Debug("looking up DSYNC", "name", name)
	resp, err = imr.Query(ctx, name, core.TypeDSYNC, dns.ClassINET)
	if err != nil {
		imr.lgDns().Error("error during ImrQuery", "err", err)
		return dr, err
	}

	prrs, _, err = imr.extractDsyncFromResponse(name, resp, verbose)
	if err != nil {
		imr.lgDns().Error("error extracting DSYNC from response", "err", err)
		return dr, err
	}

	return DsyncResult{Qname: name, Rdata: prrs, Parent: parent, Validated: resp != nil && resp.Validated, Bogus: resp != nil && resp.ValidationState == cache.ValidationStateBogus}, nil
}

type DsyncTarget struct {
	Name      string
	Scheme    core.DsyncScheme
	Port      uint16
	Addresses []string // in addr:port format
	RR        *core.DSYNC
	// Validated / Bogus: what the DSYNC lookup that named this target said
	// about DNSSEC. See DsyncResult for what hangs on them.
	Validated bool
	Bogus     bool
}

// dtype = the type of DSYNC RR to look for (dns.TypeCDS, dns.TypeCSYNC, dns.TypeANY, ...)
// scheme = the DSYNC scheme (SchemeNotify | SchemeUpdate)
func (imr *Imr) LookupDSYNCTarget(ctx context.Context, childzone string, dtype uint16, scheme core.DsyncScheme) (*DsyncTarget, error) {
	var addrs []string
	var dsynctarget DsyncTarget

	// Use internal IMR to discover DSYNC records
	dsync_res, err := imr.DsyncDiscovery(ctx, childzone, imr.Verbose)
	if err != nil {
		return nil, err
	}

	imr.lgDns().Debug("DSYNC discovery results", "zone", childzone, "count", len(dsync_res.Rdata), "parent", dsync_res.Parent)

	found := false
	var dsync *core.DSYNC

	for _, dsyncrr := range dsync_res.Rdata {
		if dsyncrr.Scheme == scheme && dsyncrr.Type == dtype && dsyncrr.Usable() {
			found = true
			dsync = dsyncrr
			break
		}
	}
	if !found {
		// The discovery answered, and the parent offers no such target:
		// ErrNoUsableDsync, which a caller may take as the common case it
		// is rather than as a failure.
		return nil, fmt.Errorf("no DSYNC type %s scheme %d destination found for zone %s (parent %s): %w",
			dns.TypeToString[dtype], scheme, childzone, dsync_res.Parent, ErrNoUsableDsync)
	}

	imr.lgDns().Debug("looked up published DSYNC update target", "zone", childzone, "qname", dsync_res.Qname, "dsync", dsync.String())

	// Resolve A/AAAA for the DSYNC target via the internal IMR (not the
	// stdlib resolver, which would consult /etc/resolv.conf).
	target := dns.Fqdn(dsync.Target)
	for _, qtype := range []uint16{dns.TypeA, dns.TypeAAAA} {
		resp, qerr := imr.Query(ctx, target, qtype, dns.ClassINET)
		if qerr != nil {
			imr.lgDns().Debug("IMR address lookup failed", "target", target, "qtype", dns.TypeToString[qtype], "err", qerr)
			continue
		}
		if resp.Error || resp.RRset == nil {
			continue
		}
		for _, rr := range resp.RRset.RRs {
			switch v := rr.(type) {
			case *dns.A:
				addrs = append(addrs, v.A.String())
			case *dns.AAAA:
				addrs = append(addrs, v.AAAA.String())
			}
		}
	}
	if len(addrs) == 0 {
		return nil, fmt.Errorf("lookup DSYNC target %q: no A or AAAA records via IMR", target)
	}

	imr.lgDns().Debug("resolved DSYNC target addresses", "target", target, "addrs", addrs)

	for _, a := range addrs {
		dsynctarget.Addresses = append(dsynctarget.Addresses, net.JoinHostPort(a, strconv.Itoa(int(dsync.Port))))
	}

	dsynctarget.Port = dsync.Port
	dsynctarget.Name = dsync.Target
	dsynctarget.RR = dsync
	dsynctarget.Validated = dsync_res.Validated
	dsynctarget.Bogus = dsync_res.Bogus

	return &dsynctarget, nil
}

// ErrNoUsableDsync marks a delegation sync, or a SIG(0) bootstrap, that was
// not attempted because the parent publishes no DSYNC record this child can
// use: none at all, none for a configured scheme, or none past its gate.
// The DSYNC discovery itself succeeded; a failed discovery is a different
// error. Callers log it at DEBUG and do not retry it (the warning is given
// once per zone where the sentinel is made).
var ErrNoUsableDsync = errors.New("the parent publishes no usable DSYNC scheme")

// DsyncOwnerName is the owner of a zone's DSYNC RRset, and
// dsyncPerChildLookupName a child's own name under it: _dsync.<zone> and
// <child>._dsync.<zone>, and at the root _dsync. and <tld>._dsync. (RFC 9859).
//
// The root's used to be _dsync.root. and <tld>._dsync.root. That was a clean
// switch (#757): nothing publishes or looks up the old names.
func DsyncOwnerName(zonename string) string {
	return dsyncNameUnder("_dsync", zonename)
}

func dsyncPerChildLookupName(childLabel, parent string) string {
	return dsyncNameUnder(childLabel+"._dsync", parent)
}

func dsyncNameUnder(prefix, zonename string) string {
	if zonename = dns.Fqdn(zonename); zonename == "." {
		return prefix + "."
	}
	return prefix + "." + zonename
}
