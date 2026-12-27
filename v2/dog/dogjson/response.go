/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

// Package dogjson is what a run of dog found, in the parts a user interface
// shows: the JSON of dogPhone, and of any other program that shows answers.
package dogjson

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/johanix/tdns/v2/algorithms"
	core "github.com/johanix/tdns/v2/core"
	"github.com/johanix/tdns/v2/core/discovery"
	"github.com/johanix/tdns/v2/dog"
	"github.com/johanix/tdns/v2/xfr"
	"github.com/miekg/dns"
)

// Response is dog's own output, and what a user interface shows of it. Of the
// parts, those that the run did not produce are absent.
type Response struct {
	Text      string     `json:"text"`     // dog's standard output
	Warnings  []string   `json:"warnings"` // the lines of its standard error
	Error     string     `json:"error,omitempty"`
	Cancelled bool       `json:"cancelled,omitempty"`
	Answer    *Answer    `json:"answer,omitempty"`
	Chain     *Chain     `json:"chain,omitempty"`
	Discovery *Discovery `json:"discovery,omitempty"`
	Pin       string     `json:"pin,omitempty"`
}

// Answer is a response message.
type Answer struct {
	Name      string    `json:"name"`
	Type      string    `json:"type"`
	Rcode     string    `json:"rcode"`
	Flags     []string  `json:"flags"`
	Edns      []string  `json:"edns"`
	Zone      string    `json:"zone,omitempty"` // the zone the name is in, if the answer tells
	Millis    int64     `json:"millis"`
	Server    string    `json:"server"`
	Remote    string    `json:"remote"`
	Transport string    `json:"transport"`
	Sections  []Section `json:"sections"` // those with records in them
}

type Section struct {
	Title   string   `json:"title"`
	Records []Record `json:"records"`
}

type Record struct {
	Name string `json:"name"`
	Type string `json:"type"`
	TTL  uint32 `json:"ttl"`
	Data string `json:"data"`
	// Target is a name in Data to look up next.
	Target    string     `json:"target,omitempty"`
	Signature *Signature `json:"signature,omitempty"` // of an RRSIG
	Note      string     `json:"note,omitempty"`      // of a DNSKEY or DS
}

type Signature struct {
	Covers    string `json:"covers"`
	Signer    string `json:"signer"`
	Algorithm string `json:"algorithm"`
	KeyTag    uint16 `json:"keyTag"`
	Expires   int64  `json:"expires"` // Unix time
}

// Chain is a DNSSEC chain walk: the zones from the root down, for each name of
// a CNAME chain, and the verdict.
type Chain struct {
	Name   string `json:"name"`
	Type   string `json:"type"`
	Zone   string `json:"zone,omitempty"`
	Status string `json:"status"`
	Anchor string `json:"anchor"`
	Server string `json:"server"`
	Millis int64  `json:"millis"`
	Steps  []Step `json:"steps"`
}

type Step struct {
	Title  string   `json:"title"`
	Status string   `json:"status"`
	Lines  []string `json:"lines"`
	Notes  []string `json:"notes"`
	Answer bool     `json:"answer"` // the records of a name, not a zone
}

type Discovery struct {
	Target    string     `json:"target"`
	Kind      string     `json:"kind"`
	Summary   string     `json:"summary"`
	Endpoints []Endpoint `json:"endpoints"`
}

type Endpoint struct {
	Transport string   `json:"transport"`
	Address   string   `json:"address"`
	Port      int      `json:"port"`
	Name      string   `json:"name,omitempty"` // the TLS name
	Path      string   `json:"path,omitempty"` // for doh
	HTTP      []string `json:"http,omitempty"`
	Verdict   string   `json:"verdict,omitempty"`
	Pin       string   `json:"pin,omitempty"` // of the certificate that was verified
	Note      string   `json:"note,omitempty"`
	Percent   int      `json:"percent"`
}

// Failed is the response of a run that did not get to dog.
func Failed(why string) Response { return Response{Warnings: []string{}, Error: why} }

// New is the response of a run: its results, and what it wrote to out and
// errOut. The error Run returned is the caller's to add. A Response has room
// for one answer or chain: those of a run of several queries are in Text only,
// and a warning says so.
func New(results []dog.Result, text, errText string) Response {
	resp := Response{Text: text, Warnings: []string{}}
	for line := range strings.Lines(errText) {
		line = strings.TrimSpace(strings.TrimPrefix(line, ";;"))
		if line != "" && !strings.HasPrefix(line, "Error: ") {
			resp.Warnings = append(resp.Warnings, line)
		}
	}
	one := len(results) == 1
	if len(results) > 1 {
		resp.Warnings = append(resp.Warnings, "Several names were asked about: the answers are in the text only.")
	}
	for _, r := range results {
		if r.Msg != nil && one {
			resp.Answer = newAnswer(r)
		}
		if r.Chain != nil && one {
			resp.Chain = newChain(r)
		}
		if r.Discovery != nil {
			resp.Discovery = newDiscovery(r.Discovery)
		}
		if r.Pin != "" {
			resp.Pin = r.Pin
		}
	}
	return resp
}

func newAnswer(r dog.Result) *Answer {
	m := r.Msg
	a := &Answer{
		Name: r.Query.Name, Type: typeName(r.Query.Type), Rcode: dns.RcodeToString[m.Rcode],
		Flags: []string{}, Edns: []string{}, Zone: zoneOf(r.Query.Name, m), Millis: r.Elapsed.Milliseconds(),
		Server: r.Server, Remote: r.RemoteAddr, Transport: r.Transport, Sections: []Section{},
	}
	if a.Rcode == "" {
		a.Rcode = fmt.Sprintf("RCODE%d", m.Rcode)
	}
	for _, f := range []struct {
		set  bool
		name string
	}{{m.Authoritative, "aa"}, {m.RecursionAvailable, "ra"}, {m.AuthenticatedData, "ad"}, {m.CheckingDisabled, "cd"}, {m.Truncated, "tc"}} {
		if f.set {
			a.Flags = append(a.Flags, f.name)
		}
	}
	if opt := m.IsEdns0(); opt != nil {
		for _, o := range opt.Option {
			a.Edns = append(a.Edns, dog.EDNSOptionString(o))
		}
	}
	for _, s := range []struct {
		title string
		rrs   []dns.RR
	}{{"Answer", m.Answer}, {"Authority", m.Ns}, {"Additional", m.Extra}} {
		sec := Section{Title: s.title}
		for _, rr := range s.rrs {
			if _, opt := rr.(*dns.OPT); !opt {
				sec.Records = append(sec.Records, newRecord(rr))
			}
		}
		if len(sec.Records) > 0 {
			a.Sections = append(a.Sections, sec)
		}
	}
	return a
}

func newRecord(rr dns.RR) Record {
	h := rr.Header()
	rec := Record{Name: h.Name, Type: typeName(h.Rrtype), TTL: h.Ttl,
		Data: strings.TrimPrefix(rr.String(), h.String())}
	switch rr := rr.(type) {
	case *dns.CNAME:
		rec.Target = rr.Target
	case *dns.DNAME:
		rec.Target = rr.Target
	case *dns.NS:
		rec.Target = rr.Ns
	case *dns.PTR:
		rec.Target = rr.Ptr
	case *dns.MX:
		rec.Target = rr.Mx
	case *dns.SRV:
		rec.Target = rr.Target
	case *dns.SVCB:
		rec.Target = rr.Target
	case *dns.HTTPS:
		rec.Target = rr.Target
	case *dns.PrivateRR:
		if d, ok := rr.Data.(*core.DSYNC); ok {
			rec.Target = d.Target
		}
	case *dns.RRSIG:
		rec.Signature = &Signature{Covers: typeName(rr.TypeCovered), Signer: rr.SignerName,
			Algorithm: algName(rr.Algorithm), KeyTag: rr.KeyTag, Expires: serialTime(rr.Expiration)}
	case *dns.DNSKEY:
		rec.Note = keyNote(rr)
	case *dns.DS:
		rec.Note = fmt.Sprintf("Key %d, %s", rr.KeyTag, algName(rr.Algorithm))
	}
	if rec.Target == "." {
		rec.Target = ""
	}
	return rec
}

func keyNote(k *dns.DNSKEY) string {
	role := "ZSK"
	if k.Flags&dns.SEP != 0 {
		role = "KSK"
	}
	return fmt.Sprintf("%s %d, %s", role, k.KeyTag(), algName(k.Algorithm))
}

// zoneOf is the zone name is in, as far as the message tells: the owner of the
// SOA, or the signer of the records the name owns. "" if it does not. With a
// CNAME at the name, the SOA is of the zone its target is in.
func zoneOf(name string, m *dns.Msg) string {
	alias := slices.ContainsFunc(m.Answer, func(rr dns.RR) bool {
		return rr.Header().Rrtype == dns.TypeCNAME && strings.EqualFold(rr.Header().Name, name)
	})
	for _, rr := range append(append([]dns.RR{}, m.Answer...), m.Ns...) {
		zone := ""
		switch rr := rr.(type) {
		case *dns.SOA:
			if !alias {
				zone = rr.Hdr.Name
			}
		case *dns.RRSIG:
			if strings.EqualFold(rr.Hdr.Name, name) && rr.TypeCovered != dns.TypeDS {
				zone = rr.SignerName
			}
		}
		if zone != "" && dns.IsSubDomain(zone, name) {
			return zone
		}
	}
	return ""
}

// serialTime is the time an RRSIG field means now (RFC 4034 section 3.1.5).
func serialTime(t uint32) int64 {
	now := time.Now().Unix()
	return now + int64(int32(t-uint32(now)))
}

func typeName(t uint16) string { return dns.Type(t).String() }

func algName(alg uint8) string {
	if name, ok := algorithms.AlgorithmName(alg); ok {
		return name
	}
	if name, ok := dns.AlgorithmToString[alg]; ok {
		return name
	}
	return fmt.Sprintf("algorithm %d", alg)
}

func newChain(r dog.Result) *Chain {
	c := r.Chain
	ch := &Chain{Name: c.Qname, Type: typeName(c.Qtype), Status: c.Status.String(), Anchor: c.TrustAnchorSource,
		Server: r.Server, Millis: r.Elapsed.Milliseconds(), Steps: []Step{}}
	seen := map[string]bool{}
	hops := append(append([]dog.ChainHop{}, c.Aliases...), dog.ChainHop{Links: c.Links, Leaf: c.Leaf})
	for i, hop := range hops {
		if n := len(hop.Links); i == 0 && n > 0 {
			ch.Zone = hop.Links[n-1].Zone
		}
		for _, l := range hop.Links {
			if key := strings.ToLower(l.Zone); !seen[key] {
				seen[key] = true
				ch.Steps = append(ch.Steps, zoneStep(l))
			}
		}
		ch.Steps = append(ch.Steps, answerStep(hop.Leaf))
	}
	return ch
}

func zoneStep(l dog.ChainLink) Step {
	s := Step{Title: l.Zone, Status: l.Status.String(), Lines: []string{}, Notes: noNil(l.Notes)}
	if l.Zone == "." {
		s.Title = ". (root)"
	}
	for _, ds := range l.DS {
		s.Lines = append(s.Lines, fmt.Sprintf("DS: key %d, %s", ds.KeyTag, algName(ds.Algorithm)))
	}
	for _, k := range l.DNSKEY {
		line := keyNote(k)
		if l.MatchedKSK != nil && k.PublicKey == l.MatchedKSK.PublicKey {
			line += ", matches the DS"
		}
		s.Lines = append(s.Lines, line)
	}
	return s
}

func answerStep(l dog.ChainLeaf) Step {
	s := Step{Title: l.Qname + " " + typeName(l.Qtype), Status: l.Status.String(), Lines: []string{},
		Notes: noNil(l.Notes), Answer: true}
	switch {
	case l.Err != nil: // there is no answer, and the notes say why
	case l.RRset != nil:
		for _, rr := range l.RRset.RRs {
			s.Title = l.Qname + " " + typeName(rr.Header().Rrtype)
			s.Lines = append(s.Lines, newRecord(rr).Data)
		}
	case l.Rcode == dns.RcodeNameError:
		s.Lines = append(s.Lines, "There is no such name.")
	case l.Rcode == dns.RcodeSuccess:
		s.Lines = append(s.Lines, "The name has no "+typeName(l.Qtype)+" records.")
	default:
		s.Lines = append(s.Lines, dns.RcodeToString[l.Rcode])
	}
	return s
}

func noNil(s []string) []string { return append([]string{}, s...) }

func newDiscovery(r *discovery.Result) *Discovery {
	d := &Discovery{Target: r.Target, Kind: string(r.Type), Summary: r.Summary(), Endpoints: []Endpoint{}}
	percent := r.Percent()
	for i, e := range r.Endpoints {
		ep := Endpoint{Transport: e.Transport, Address: e.IP.String(), Port: e.Port,
			Name: e.SNI, HTTP: e.HTTP, Verdict: string(e.Verdict), Note: e.Note, Percent: percent[i]}
		if e.Transport == discovery.KindDoH {
			ep.Path = core.ExpandDoHPath(e.DoHPath)
		}
		if e.Verdict == discovery.Verified && e.Leaf != nil {
			ep.Pin = xfr.SPKISHA256(e.Leaf)
		}
		d.Endpoints = append(d.Endpoints, ep)
	}
	return d
}
