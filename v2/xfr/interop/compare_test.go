package interop

import (
	"fmt"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// What a secondary serves is read by AXFR from it and compared with what was
// published, as sets of records.

// canon is rr as it reads after a trip over the wire, with its names folded to
// lower case: two records DNS holds to be the same give the same string.
func canon(rr dns.RR) string {
	buf := make([]byte, dns.Len(rr)+256)
	n, err := dns.PackRR(rr, buf, 0, nil, false)
	if err != nil {
		return "unpackable: " + rr.String()
	}
	out, _, err := dns.UnpackRR(buf[:n], 0)
	if err != nil {
		return "unpackable: " + rr.String()
	}
	low := strings.ToLower // presentation form: every non-ASCII octet is \DDD
	out.Header().Name = low(out.Header().Name)
	switch r := out.(type) {
	case *dns.NS:
		r.Ns = low(r.Ns)
	case *dns.CNAME:
		r.Target = low(r.Target)
	case *dns.DNAME:
		r.Target = low(r.Target)
	case *dns.PTR:
		r.Ptr = low(r.Ptr)
	case *dns.MX:
		r.Mx = low(r.Mx)
	case *dns.KX:
		r.Exchanger = low(r.Exchanger)
	case *dns.AFSDB:
		r.Hostname = low(r.Hostname)
	case *dns.SRV:
		r.Target = low(r.Target)
	case *dns.SOA:
		r.Ns, r.Mbox = low(r.Ns), low(r.Mbox)
	case *dns.RP:
		r.Mbox, r.Txt = low(r.Mbox), low(r.Txt)
	case *dns.NAPTR:
		r.Replacement = low(r.Replacement)
	case *dns.SVCB:
		r.Target = low(r.Target)
	case *dns.HTTPS:
		r.Target = low(r.Target)
	case *dns.RRSIG:
		r.SignerName = low(r.SignerName)
	case *dns.NSEC:
		r.NextDomain = low(r.NextDomain)
	}
	return out.String()
}

// recordSet is records as a set, their SOA carrying serial.
func recordSet(records []dns.RR, serial uint32) map[string]bool {
	out := make(map[string]bool, len(records))
	for _, rr := range records {
		if soa, ok := rr.(*dns.SOA); ok {
			soa = dns.Copy(soa).(*dns.SOA)
			soa.Serial = serial
			rr = soa
		}
		out[canon(rr)] = true
	}
	return out
}

// differences lists what is in one set and not the other.
func differences(want, got map[string]bool) (missing, extra []string) {
	for s := range want {
		if !got[s] {
			missing = append(missing, s)
		}
	}
	for s := range got {
		if !want[s] {
			extra = append(extra, s)
		}
	}
	sort.Strings(missing)
	sort.Strings(extra)
	return missing, extra
}

func first(list []string, n int) string {
	if len(list) > n {
		return strings.Join(list[:n], "\n  ") + fmt.Sprintf("\n  ... and %d more", len(list)-n)
	}
	return strings.Join(list, "\n  ")
}

// axfrEach calls each with every record of an AXFR of zone from addr.
func axfrEach(addr, zone string, each func(dns.RR)) error {
	m := new(dns.Msg)
	m.SetAxfr(zone)
	tr := &dns.Transfer{ReadTimeout: 5 * time.Minute}
	ch, err := tr.In(m, addr)
	if err != nil {
		return err
	}
	for env := range ch {
		if env.Error != nil {
			err = env.Error
			continue
		}
		for _, rr := range env.RR {
			each(rr)
		}
	}
	return err
}

func axfr(addr, zone string) ([]dns.RR, error) {
	var out []dns.RR
	err := axfrEach(addr, zone, func(rr dns.RR) { out = append(out, rr) })
	return out, err
}

func query(addr, name string, qtype uint16) (*dns.Msg, error) {
	m := new(dns.Msg)
	m.SetQuestion(name, qtype)
	m.RecursionDesired = false
	m.SetEdns0(4096, false)
	c := &dns.Client{Timeout: 2 * time.Second}
	r, _, err := c.Exchange(m, addr)
	if err == nil && r.Truncated {
		c.Net = "tcp"
		r, _, err = c.Exchange(m, addr)
	}
	return r, err
}

// served is the SOA serial addr serves for zone, and ok when it serves one.
func served(addr, zone string) (serial uint32, rcode int, ok bool) {
	r, err := query(addr, zone, dns.TypeSOA)
	if err != nil {
		return 0, -1, false
	}
	for _, rr := range r.Answer {
		if soa, isSOA := rr.(*dns.SOA); isSOA {
			return soa.Serial, r.Rcode, true
		}
	}
	return 0, r.Rcode, false
}

// waitSerial waits until s serves zone at serial, and returns how long it took.
func waitSerial(t *testing.T, s *secondary, zone string, serial uint32, limit time.Duration) (time.Duration, bool) {
	t.Helper()
	start := time.Now()
	var have uint32
	var rcode int
	for time.Since(start) < limit {
		var ok bool
		have, rcode, ok = served(s.addr(), zone)
		if ok && have == serial {
			return time.Since(start), true
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Errorf("%s: %s not at serial %d after %s: serial %d, rcode %s", s.Label, zone, serial, limit, have, dns.RcodeToString[rcode])
	return time.Since(start), false
}

// mustServe checks that s comes to serve zone at serial with exactly records.
func mustServe(t *testing.T, s *secondary, zone string, serial uint32, records []dns.RR) bool {
	t.Helper()
	if _, ok := waitSerial(t, s, zone, serial, 3*time.Minute); !ok {
		return false
	}
	return sameContent(t, s.Label, s.addr(), zone, serial, records)
}

func sameContent(t *testing.T, who, addr, zone string, serial uint32, records []dns.RR) bool {
	t.Helper()
	got, err := axfr(addr, zone)
	if err != nil {
		t.Errorf("%s: AXFR of %s: %v", who, zone, err)
		return false
	}
	// The secondary's own serial is in its SOA: recordSet must not rewrite it.
	set := map[string]bool{}
	for _, rr := range got {
		set[canon(rr)] = true
	}
	missing, extra := differences(recordSet(records, serial), set)
	if len(missing)+len(extra) == 0 {
		return true
	}
	t.Errorf("%s serves %s differently from what was published: %d missing, %d extra\nmissing:\n  %s\nextra:\n  %s",
		who, zone, len(missing), len(extra), first(missing, 10), first(extra, 10))
	return false
}

// --- zone content ---

// apexSOA refreshes once a day, so that only a NOTIFY moves a secondary.
func apexSOA(zone string, serial uint32) string {
	return fmt.Sprintf("%s 3600 IN SOA ns1.%s hostmaster.%s %d 86400 7200 1209600 300", zone, zone, zone, serial)
}

// records parses the apex SOA, asking for serial 1 every time, and lines.
func records(t *testing.T, zone string, lines []string) []dns.RR {
	t.Helper()
	out := make([]dns.RR, 0, len(lines)+1)
	for _, s := range append([]string{apexSOA(zone, 1)}, lines...) {
		rr, err := dns.NewRR(s)
		if err != nil || rr == nil {
			t.Fatalf("%q: %v", s, err)
		}
		out = append(out, rr)
	}
	return out
}

// hosts is n names with an A record each, every third with AAAA and TXT too.
func hosts(zone, prefix string, n int) []string {
	out := []string{}
	for i := range n {
		name := fmt.Sprintf("%s%d.%s", prefix, i, zone)
		out = append(out, fmt.Sprintf("%s 300 IN A 10.%d.%d.%d", name, i>>16&255, i>>8&255, i&255))
		if i%3 == 0 {
			out = append(out, fmt.Sprintf("%s 300 IN AAAA 2001:db8::%x", name, i+1),
				fmt.Sprintf("%s 300 IN TXT \"host %d\"", name, i))
		}
	}
	return out
}

func baseZone(zone string) []string {
	return []string{
		zone + " 3600 IN NS ns1." + zone,
		zone + " 3600 IN NS ns2." + zone,
		"ns1." + zone + " 3600 IN A 192.0.2.1",
		"ns2." + zone + " 3600 IN A 192.0.2.2",
		"multi." + zone + " 300 IN A 192.0.2.11",
		"multi." + zone + " 300 IN A 192.0.2.12",
		"multi." + zone + " 300 IN A 192.0.2.13",
		"multi." + zone + " 300 IN AAAA 2001:db8::11",
		"multi." + zone + " 300 IN MX 10 mail." + zone,
		"mail." + zone + " 300 IN A 192.0.2.25",
	}
}

// without returns lines less those in drop, each of which must be there.
func without(t *testing.T, lines []string, drop ...string) []string {
	t.Helper()
	gone := map[string]bool{}
	for _, d := range drop {
		gone[d] = true
	}
	var out []string
	for _, l := range lines {
		if gone[l] {
			delete(gone, l)
			continue
		}
		out = append(out, l)
	}
	if len(gone) > 0 {
		t.Fatalf("not in the zone: %v", gone)
	}
	return out
}

func with(lines []string, more ...string) []string {
	return append(append([]string(nil), lines...), more...)
}
