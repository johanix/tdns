/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package zonemd

import (
	"fmt"
	"strings"
	"time"

	core "github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
)

// Verifying ZONEMD (RFC 8976).
//
// One function answers the question for every caller that asks it: the gate on
// a secondary's inbound zone, `tdns-cli zone zonemd verify` against a live
// zone, and `dog` against somebody else's. They differ only in where the
// records come from.
//
// The distinction that matters throughout is between a digest that FAILS and
// one that cannot be CHECKED. A zone whose ZONEMD uses a scheme or hash this
// build does not implement is not a zone in trouble -- RFC 8976 reserves
// codepoints precisely so a publisher can say "this is not for you" -- and
// treating unsupported as invalid would make every future algorithm an outage.

// Verdict is the outcome of verifying a zone's apex ZONEMD RRset.
type Verdict int

const (
	// Absent: the apex has no ZONEMD. Not a failure; most zones do not
	// publish one.
	Absent Verdict = iota
	// Valid: every ZONEMD this build can check was checked, and all of
	// them describe the zone.
	Valid
	// Invalid: a ZONEMD this build can check does not describe the zone.
	Invalid
	// Unsupported: the zone publishes a ZONEMD, but not with any
	// (scheme, algorithm) pair this build implements. Nothing was checked and
	// nothing is known to be wrong.
	Unsupported
)

func (v Verdict) String() string {
	switch v {
	case Absent:
		return "absent"
	case Valid:
		return "valid"
	case Invalid:
		return "invalid"
	default:
		return "unsupported"
	}
}

// Check is what came of one apex ZONEMD RR.
type Check struct {
	Scheme        uint8  `json:"scheme"`
	Algorithm     uint8  `json:"algorithm"`
	AlgorithmName string `json:"algorithm_name"`
	Serial        uint32 `json:"serial"`
	Published     string `json:"published"`
	Computed      string `json:"computed,omitempty"`
	Supported     bool   `json:"supported"`
	SerialMatch   bool   `json:"serial_match"`
	DigestMatch   bool   `json:"digest_match"`
	Reason        string `json:"reason,omitempty"`
}

// OK reports whether this ZONEMD was checked and describes the zone.
func (c Check) OK() bool {
	return c.Supported && c.SerialMatch && c.DigestMatch
}

// Report is the verdict plus everything needed to explain it.
type Report struct {
	Zone      string  `json:"zone"`
	Verdict   string  `json:"verdict"`
	SoaSerial uint32  `json:"soa_serial"`
	Checks    []Check `json:"checks,omitempty"`
	// Duration is how long recomputing the digests took, which for a large
	// zone is the number an operator wants before turning verification on for
	// a whole fleet.
	Duration time.Duration `json:"duration"`
	// IgnoredSerial records that the digests were computed against the serial
	// each ZONEMD NAMES rather than the one the SOA carries. See
	// VerifyOpts.IgnoreSerial.
	IgnoredSerial bool `json:"ignored_serial,omitempty"`
}

func (r *Report) Outcome() Verdict {
	switch r.Verdict {
	case "valid":
		return Valid
	case "invalid":
		return Invalid
	case "unsupported":
		return Unsupported
	default:
		return Absent
	}
}

// Summary renders the report as one line per ZONEMD, for a CLI or a log.
func (r *Report) Summary() string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s: ZONEMD %s (SOA serial %d, %s)",
		r.Zone, r.Verdict, r.SoaSerial, r.Duration.Round(time.Millisecond))
	if r.IgnoredSerial {
		b.WriteString(" [serial ignored]")
	}
	for _, c := range r.Checks {
		fmt.Fprintf(&b, "\n   scheme %d %s serial %d: ", c.Scheme, c.AlgorithmName, c.Serial)
		switch {
		case c.OK():
			b.WriteString("OK")
		default:
			b.WriteString(c.Reason)
		}
	}
	return b.String()
}

// VerifyOpts tunes what verification means for one caller.
type VerifyOpts struct {
	// IgnoreSerial computes each digest against the serial the ZONEMD RR
	// names, substituted into the SOA, rather than the serial the SOA carries.
	//
	// It answers a different question from verification: "was this digest
	// correct for the zone at the serial it claims?" -- which is what an
	// operator wants when a pipeline digests a zone and then bumps its serial,
	// and is how labstuff's `axfr-cli zone verify --ignore-serial` behaves.
	//
	// It is NOT a laxer verification. A zone that only passes with this set is
	// a zone whose published digest does not describe what it is serving, and
	// no RFC 8976 verifier will accept it.
	IgnoreSerial bool
}

// Verify checks the apex ZONEMD RRset of the zone described by rrs.
//
// rrs is the whole zone as flat records -- the RR list a parse, an AXFR or a
// snapshot flattens to. The apex SOA must be among them: RFC 8976 binds the
// digest to a serial, and a zone with no SOA is not a zone.
func Verify(apex string, rrs []dns.RR, opts VerifyOpts) (*Report, error) {
	// The SAME folder Digest uses. Both are exported, and both decide which
	// records sit at the apex: the digest by excluding them, the verifier by
	// selecting them. Folded by two different functions they agree on every
	// ASCII name and part company on the first octet that is not valid UTF-8 --
	// at which point a zone digests one set of records and verifies another.
	apex = core.CanonicalizeName(apex)
	report := &Report{Zone: apex, Verdict: Absent.String()}

	var soa *dns.SOA
	var zonemds []*dns.ZONEMD
	for _, rr := range rrs {
		if rr == nil || !core.EqualNames(rr.Header().Name, apex) {
			continue
		}
		switch x := rr.(type) {
		case *dns.SOA:
			if soa == nil {
				soa = x
			}
		case *dns.ZONEMD:
			zonemds = append(zonemds, x)
		}
	}
	if soa == nil {
		return nil, fmt.Errorf("zone %s: no apex SOA, so there is no serial to bind a digest to", apex)
	}
	report.SoaSerial = soa.Serial
	if len(zonemds) == 0 {
		return report, nil
	}

	// A duplicate (scheme, algorithm) pair is a malformed RRset: the pair is
	// what identifies which digest a verifier is looking at, so two RRs
	// sharing one leave a verifier unable to say which it checked.
	seen := map[[2]uint8]bool{}

	started := time.Now()
	// One digest per (scheme, algorithm, effective serial), because two ZONEMD
	// RRs can name the same pair of parameters and, under IgnoreSerial,
	// different serials.
	type digestKey struct {
		scheme, alg uint8
		serial      uint32
	}
	cache := map[digestKey]string{}

	anyChecked, anyFailed := false, false
	for _, z := range zonemds {
		c := Check{
			Scheme:        z.Scheme,
			Algorithm:     z.Hash,
			AlgorithmName: AlgName(z.Hash),
			Serial:        z.Serial,
			Published:     strings.ToLower(z.Digest),
			SerialMatch:   z.Serial == soa.Serial,
		}

		pair := [2]uint8{z.Scheme, z.Hash}
		if seen[pair] {
			c.Reason = fmt.Sprintf("a second ZONEMD with scheme %d and %s is present;"+
				" the pair must be unique within the RRset", z.Scheme, c.AlgorithmName)
			anyFailed = true
			report.Checks = append(report.Checks, c)
			continue
		}
		seen[pair] = true

		// Unsupported is not invalid. RFC 8976 §5 reserves scheme 0 and hash
		// algorithm 0, and a publisher uses a reserved or unimplemented
		// codepoint to say that this digest is not one we can act on -- which
		// is a statement about us, not about the zone.
		if z.Scheme != SchemeSimple {
			c.Reason = fmt.Sprintf("scheme %d is not implemented", z.Scheme)
			report.Checks = append(report.Checks, c)
			continue
		}
		if _, herr := hasher(z.Hash); herr != nil {
			c.Reason = fmt.Sprintf("hash algorithm %d is not implemented", z.Hash)
			report.Checks = append(report.Checks, c)
			continue
		}
		c.Supported = true

		effSerial := soa.Serial
		if !c.SerialMatch {
			if !opts.IgnoreSerial {
				c.Reason = fmt.Sprintf("the ZONEMD names serial %d but the SOA carries %d,"+
					" so the digest does not describe this zone", z.Serial, soa.Serial)
				anyChecked, anyFailed = true, true
				report.Checks = append(report.Checks, c)
				continue
			}
			effSerial = z.Serial
			report.IgnoredSerial = true
		}

		key := digestKey{z.Scheme, z.Hash, effSerial}
		computed, ok := cache[key]
		if !ok {
			var derr error
			computed, derr = zoneDigestAtSerial(apex, rrs, soa, effSerial, z.Scheme, z.Hash)
			if derr != nil {
				c.Reason = derr.Error()
				anyChecked, anyFailed = true, true
				report.Checks = append(report.Checks, c)
				continue
			}
			cache[key] = computed
		}
		c.Computed = computed
		c.DigestMatch = strings.EqualFold(computed, z.Digest)
		anyChecked = true
		if !c.DigestMatch {
			c.Reason = "the digest does not describe this zone"
			anyFailed = true
		}
		// Under IgnoreSerial a digest that matches still did not describe the
		// zone as served; say so rather than reporting a bare OK.
		if c.DigestMatch && !c.SerialMatch {
			c.Reason = fmt.Sprintf("the digest is correct for serial %d, but the zone"+
				" is serving serial %d", z.Serial, soa.Serial)
		}
		report.Checks = append(report.Checks, c)
	}
	report.Duration = time.Since(started)

	switch {
	case anyFailed:
		report.Verdict = Invalid.String()
	case anyChecked:
		report.Verdict = Valid.String()
	default:
		report.Verdict = Unsupported.String()
	}
	return report, nil
}

// zoneDigestAtSerial computes the digest of rrs with the apex SOA's serial set
// to serial.
//
// When the serial already matches it is Digest unchanged. It differs only
// under IgnoreSerial, and then it rebuilds the SOA rather than mutating it: the
// caller's records may be a published snapshot that queries are being answered
// from right now, and rewriting a serial in place would tear it.
func zoneDigestAtSerial(apex string, rrs []dns.RR, soa *dns.SOA, serial uint32,
	scheme, alg uint8) (string, error) {

	if soa.Serial == serial {
		return DigestHex(apex, rrs, scheme, alg)
	}
	adjusted := make([]dns.RR, 0, len(rrs))
	for _, rr := range rrs {
		if rr == soa {
			c := dns.Copy(soa).(*dns.SOA)
			c.Serial = serial
			adjusted = append(adjusted, c)
			continue
		}
		adjusted = append(adjusted, rr)
	}
	return DigestHex(apex, adjusted, scheme, alg)
}
