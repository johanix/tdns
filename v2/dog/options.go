/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package dog

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	core "github.com/johanix/tdns/v2/core"
	"github.com/johanix/tdns/v2/core/doh3"
	"github.com/johanix/tdns/v2/edns0"
	"github.com/miekg/dns"
)

// ProcessOptions interprets one +option argument. ucarg is the uppercased
// form (used for matching); arg is the original argument, needed whenever the
// option value is case-sensitive (base64 pins, file paths).
func ProcessOptions(options map[string]string, ucarg, arg string) (map[string]string, error) {
	if options == nil {
		options = make(map[string]string)
	}
	if _, ok := givenOption(ucarg); !ok {
		return nil, fmt.Errorf("Error: Unknown option: %s", ucarg)
	}

	// XoT/TLS verification options (case-sensitive values -> parse from arg).
	if strings.HasPrefix(ucarg, "+PIN=") {
		pin := arg[len("+pin="):]
		if pin == "" {
			return nil, fmt.Errorf("+pin= requires a base64 SPKI SHA-256 digest")
		}
		// Repeatable; base64 std alphabet never contains ',' so join on it.
		if options["pins"] != "" {
			options["pins"] += ","
		}
		options["pins"] += pin
		return options, nil
	}
	// dig compatibility: +time=/+timeout= bound one query, +tries=/+retry=
	// decide how many attempts it gets. Scripts reach for these when they must
	// not hang, and rejecting them fatally means a dig-shaped script dies here
	// rather than degrading.
	if strings.HasPrefix(ucarg, "+TIME=") || strings.HasPrefix(ucarg, "+TIMEOUT=") {
		v := arg[strings.Index(arg, "=")+1:]
		n, err := strconv.Atoi(v)
		if err != nil {
			return nil, fmt.Errorf("+time= requires a number of seconds, not %q", v)
		}
		// dig raises anything below 1 to 1 silently ("An attempt to set T to
		// less than 1 is silently set to 1"), and REFUSES anything above
		// MAXTIMEOUT -- 0xffff in bin/dig/dighost.h, where the +timeout case
		// does parse_uint(&timeout, value, MAXTIMEOUT, "timeout") and exits
		// when that fails. Match both. Silently shortening a timeout the
		// caller asked for is the same class of trap as reading "+time=5s" as
		// 5: the script gets a value it did not choose and no diagnostic.
		if n < 1 {
			n = 1
		}
		if n > 65535 {
			return nil, fmt.Errorf("+time= must be at most 65535 seconds, not %q", v)
		}
		options["timeout"] = strconv.Itoa(n)
		return options, nil
	}
	if strings.HasPrefix(ucarg, "+TRIES=") || strings.HasPrefix(ucarg, "+RETRY=") {
		v := arg[strings.Index(arg, "=")+1:]
		n, err := strconv.Atoi(v)
		if err != nil {
			return nil, fmt.Errorf("%s requires a number, not %q", strings.SplitN(ucarg, "=", 2)[0], v)
		}
		// dig's two spellings differ by one: +tries is the total number of
		// attempts, +retry is the number AFTER the first. Both clamp to at
		// least one attempt -- +tries=0 in dig still sends one query.
		if strings.HasPrefix(ucarg, "+RETRY=") {
			n = n + 1
		}
		if n < 1 {
			n = 1
		}
		options["tries"] = strconv.Itoa(n)
		return options, nil
	}
	if strings.HasPrefix(ucarg, "+CAFILE=") {
		path := arg[len("+cafile="):]
		if path == "" {
			return nil, fmt.Errorf("+cafile= requires a path to a PEM cert bundle")
		}
		options["cafile"] = path
		return options, nil
	}
	// Client identity for mutual TLS / a server's per-zone downstream-auth
	// (tls-pin/pkix/dane): present this cert so the server can authenticate us.
	if strings.HasPrefix(ucarg, "+CERT=") {
		path := arg[len("+cert="):]
		if path == "" {
			return nil, fmt.Errorf("+cert= requires a path to a PEM certificate")
		}
		options["clientcert"] = path
		return options, nil
	}
	if strings.HasPrefix(ucarg, "+KEY=") {
		path := arg[len("+key="):]
		if path == "" {
			return nil, fmt.Errorf("+key= requires a path to a PEM private key")
		}
		options["clientkey"] = path
		return options, nil
	}

	// +discover[=transport]: transport discovery (discover.go).
	if strings.HasPrefix(ucarg, "+DISCOVER=") {
		v := strings.ToLower(arg[len("+discover="):])
		if _, ok := discoverTransports[v]; !ok && v != discoverH3 && v != discoverList {
			return nil, fmt.Errorf("+discover= takes udp, dot, doq, doh, h3 or list, not %q", v)
		}
		options["discover"] = v
		return options, nil
	}

	switch ucarg {
	case "+DISCOVER":
		options["discover"] = "any"
		return options, nil
	case "+DDRSTRICT":
		// With +discover: refuse a resolver's unverified endpoints.
		options["ddrstrict"] = "true"
		return options, nil
	case "+TLSA":
		// DANE-verify the server cert: TLSA at _<port>._tcp.<server>,
		// chase-validated from the root trust anchors.
		options["tlsa"] = "true"
		return options, nil
	case "+SHOWPIN":
		// Connect, print the server cert's SPKI pin (and TLSA 3-1-1 rdata),
		// and exit. For bootstrapping pins: / TLSA records.
		options["showpin"] = "true"
		return options, nil
	}

	switch ucarg {
	case "+DNSSEC", "+DO":
		options["do_bit"] = "true"
		return options, nil
	case "+CD":
		options["cd_bit"] = "true"
		return options, nil
	case "+ADFLAG", "+AD":
		// The AD bit in the OUTGOING query. dig sets it by default; dog does
		// not, and this does not change that -- it makes the flag work for
		// callers that ask explicitly. Changing the default is a separate
		// decision, tracked in the issue.
		options["ad_bit"] = "true"
		return options, nil
	case "+NOADFLAG", "+NOAD":
		options["ad_bit"] = "false"
		return options, nil
	// miekg's SetQuestion sets RD, so without these there is no way to ask a
	// cache or an authoritative server a non-recursive question -- which is
	// what a debug window onto a resolver's cache is for.
	//
	// dig spells this two ways and so do we: +recurse/+norecurse (its own
	// naming, back-formed from "recursion"; the verb is "recur") and
	// +rdflag/+nordflag, which names the header bit instead and is documented
	// as a synonym. +rec/+norec are dig's abbreviations and read correctly
	// either way.
	case "+RECURSE", "+REC", "+RDFLAG":
		options["rd_bit"] = "true"
		return options, nil
	case "+NORECURSE", "+NOREC", "+NORDFLAG":
		options["rd_bit"] = "false"
		return options, nil
	case "+COMPACT", "+CO":
		options["co_bit"] = "true"
		return options, nil
	case "+DELEG", "+DE":
		options["de_bit"] = "true"
		return options, nil
	case "+MULTI":
		options["multi"] = "true"
		return options, nil
	case "+SHORT":
		// dig-compatible: only print the RDATA of the Answer RRset.
		// Acts as the +XYZ-syntax equivalent of the --short flag.
		options["short"] = "true"
		return options, nil
	case "+SIGCHASE", "+SIGCHA", "+SC":
		// drill-style: walk the DNSSEC chain for the qname/qtype and
		// emit a per-link verdict tree. Dispatches into the chase
		// library in tdns/v2/dog instead of the normal query
		// path. Verifies each (parent DS) <-> (child KSK) <-> (DNSKEY
		// RRset signature) link and the final leaf RRSIG against the
		// deepest zone's keys.
		options["sigchase"] = "true"
		return options, nil
	case "+ALGCHASE", "+ALGCHA", "+AC":
		// Annotate each algorithm number in the +sigchase chain output
		// with its algorithm name (from the in-process registry), e.g.
		// "alg=214 (CROSSRSDPG128SMALL)". Meaningless on its own — it
		// enriches what +sigchase already walks — so it implies +sigchase.
		options["sigchase"] = "true"
		options["algchase"] = "true"
		return options, nil
	case "+ZONEMD", "+ZMD":
		// Verify the transferred zone's apex ZONEMD (RFC 8976) against the
		// records that arrived. Meaningful only with AXFR: an IXFR returns a
		// difference, which has no digest, and the transfer path refuses
		// rather than producing a meaningless one.
		options["zonemd"] = "true"
		return options, nil
	case "+IGNORESERIAL", "+IGNSER":
		// Digest against the serial each ZONEMD names rather than the one the
		// SOA carries -- the question "was this digest right for the serial it
		// claims?", which is what an operator wants when a pipeline digests a
		// zone and then bumps its serial. NOT a laxer verification: a zone that
		// only passes this way is one no RFC 8976 verifier will accept.
		options["ignoreserial"] = "true"
		return options, nil
	case "+TCP":
		// A pre-existing "Do53" is the default ParseServer writes when
		// the user supplied @host without a scheme; treat it as an
		// upgrade target. Only reject when a different encrypted
		// transport was already explicitly selected.
		if transport, exists := options["transport"]; exists && transport != "Do53" {
			return nil, fmt.Errorf("Error: multiple transport options specified (%s and TCP)", transport)
		}
		options["transport"] = "Do53-TCP"
		return options, nil
	case "+TLS", "+DOT":
		if transport, exists := options["transport"]; exists && transport != "Do53" {
			return nil, fmt.Errorf("Error: multiple transport options specified (%s and DoT)", transport)
		}
		options["transport"] = "DoT"
		return options, nil
	case "+HTTPS", "+DOH":
		// DoH again is no conflict: +h3 before +doh has set it already.
		if transport, exists := options["transport"]; exists && transport != "Do53" && transport != "DoH" {
			return nil, fmt.Errorf("Error: multiple transport options specified (%s and DoH)", transport)
		}
		options["transport"] = "DoH"
		return options, nil
	case "+QUIC", "+DOQ":
		if transport, exists := options["transport"]; exists && transport != "Do53" {
			return nil, fmt.Errorf("Error: multiple transport options specified (%s and DoQ)", transport)
		}
		options["transport"] = "DoQ"
		return options, nil
	case "+H3":
		// DoH over HTTP/3. Implies DoH, beside +doh or an https:// URL.
		if transport, exists := options["transport"]; exists && transport != "Do53" && transport != "DoH" {
			return nil, fmt.Errorf("Error: +h3 is DoH over HTTP/3; not with %s", transport)
		}
		options["transport"] = "DoH"
		options["h3"] = "true"
		return options, nil
	default:
		// Cannot match on "+OPCODE=", as the string would be "+OPCODE=QUERY", etc.
		if strings.HasPrefix(ucarg, "+OPCODE=") {
			parts := strings.Split(ucarg, "=")
			if len(parts) > 1 {
				switch parts[1] {
				case "QUERY", "NOTIFY", "UPDATE":
					options["opcode"] = parts[1]
				default:
					// Try to parse as numeric opcode
					opcode, err := strconv.Atoi(parts[1])
					if err != nil {
						return nil, fmt.Errorf("invalid +OPCODE=%q: must be QUERY, NOTIFY, UPDATE, or a valid numeric opcode", parts[1])
					}
					// Validate numeric opcode is one of the accepted values
					switch opcode {
					case dns.OpcodeQuery:
						options["opcode"] = "QUERY"
					case dns.OpcodeNotify:
						options["opcode"] = "NOTIFY"
					case dns.OpcodeUpdate:
						options["opcode"] = "UPDATE"
					default:
						return nil, fmt.Errorf("invalid +OPCODE=%q: opcode %d is not supported (use QUERY, NOTIFY, or UPDATE)", parts[1], opcode)
					}
				}
			}
			return options, nil
		}

		// +OOTS: include the zero-length OOTS EDNS option (opt-in by presence).
		ucargUpper := strings.ToUpper(ucarg)
		if ucargUpper == "+OOTS" || strings.HasPrefix(ucargUpper, "+OOTS=") {
			if strings.Contains(ucarg, "=") {
				parts := strings.SplitN(ucarg, "=", 2)
				arg := strings.ToLower(parts[1])
				if arg != "" && arg != "opt_in" && arg != "1" {
					return nil, fmt.Errorf("OOTS is presence-only (-03); unsupported argument %q", arg)
				}
			}
			options["oots"] = "opt_in"
			return options, nil
		}

		// +PR / +PRIVACY: the PRIVACY EDNS(0) option, one octet.
		//
		// Bare +PR is strict, which is what the PR flag bit this option
		// replaced always meant -- an existing "+PR" on a command line keeps
		// doing what it did. Anything softer has to be asked for by name.
		if ucargUpper == "+PR" || ucargUpper == "+PRIVACY" ||
			strings.HasPrefix(ucargUpper, "+PR=") || strings.HasPrefix(ucargUpper, "+PRIVACY=") {
			level := edns0.PrivacyStrict
			if idx := strings.Index(ucarg, "="); idx >= 0 {
				parsed, err := edns0.ParsePrivacyLevel(ucarg[idx+1:])
				if err != nil {
					return nil, fmt.Errorf("Error: %v", err)
				}
				level = parsed
			}
			options["privacy"] = strconv.Itoa(int(level))
			return options, nil
		}

		// Add support for +ER={agent domain} (RFC9567: DNS Error Reporting)
		if strings.HasPrefix(strings.ToUpper(ucarg), "+ER") {
			if !strings.Contains(ucarg, "=") {
				return nil, fmt.Errorf("Error: +ER option requires an agent domain (e.g., +ER=agent.example.com)")
			}
			parts := strings.SplitN(ucarg, "=", 2)
			if len(parts) > 1 && parts[1] != "" {
				options["er"] = parts[1]
				return options, nil
			} else {
				return nil, fmt.Errorf("Error: +ER option requires a non-empty agent domain")
			}
		}

		if strings.HasPrefix(strings.ToUpper(ucarg), "+WIDTH") {
			parts := strings.SplitN(ucarg, "=", 2)
			if len(parts) > 1 {
				if _, err := strconv.Atoi(parts[1]); err != nil {
					return nil, fmt.Errorf("Error: +WIDTH option requires a valid integer width")
				}
				options["width"] = parts[1]
				return options, nil
			}
			return nil, fmt.Errorf("Error: +WIDTH option requires a valid integer width (e.g., +WIDTH=100)")
		}

		if val, ok := ParseBufsizeFlag(ucarg); ok {
			if val == "" {
				return nil, fmt.Errorf("Error: +bufsize requires a value (e.g. +bufsize=512)")
			}
			if _, err := ParseEDNSUDPSize(val); err != nil {
				return nil, fmt.Errorf("Error: %v", err)
			}
			options["bufsize"] = val
			return options, nil
		}

		return nil, fmt.Errorf("Error: Unknown option: %s", ucarg)
	}
}

// privacyLevel returns the PRIVACY level +PR put in the options map, and
// whether the option was asked for at all. An unparseable value cannot occur:
// ProcessOptions only ever writes back what edns0.ParsePrivacyLevel accepted.
func privacyLevel(options map[string]string) (edns0.PrivacyLevel, bool) {
	raw, ok := options["privacy"]
	if !ok {
		return edns0.PrivacyNone, false
	}
	level, err := edns0.ParsePrivacyLevel(raw)
	if err != nil {
		return edns0.PrivacyNone, false
	}
	return level, true
}

// verifyFlagsGiven reports whether any of the certificate-verification
// options (+tlsa, +pin=, +cafile=) was requested.
func verifyFlagsGiven(options map[string]string) bool {
	return options["tlsa"] == "true" || options["pins"] != "" || options["cafile"] != ""
}

// clientIdentityGiven reports whether a client identity (+cert=/+key=) was
// requested. Either flag alone counts, so a lone +cert or +key is also caught
// (over plaintext it would otherwise be silently dropped).
func clientIdentityGiven(options map[string]string) bool {
	return options["clientcert"] != "" || options["clientkey"] != ""
}

// dohPathOptions hands the path of an https:// or doh:// server URL to
// the client, which POSTs a DoH query there instead of /dns-query. Only
// DoH reads it, so it is safe on a client of any transport.
func dohPathOptions(options map[string]string) []core.DNSClientOption {
	if options["path"] == "" {
		return nil
	}
	return []core.DNSClientOption{core.WithDoHPath(options["path"])}
}

// h3Options makes a DoH client speak HTTP/3 when +h3 asks for it (or
// +discover=h3 chose it): the query's client and the chaser's alike. Only
// DoH reads it.
func h3Options(options map[string]string) []core.DNSClientOption {
	if options["h3"] != "true" {
		return nil
	}
	return []core.DNSClientOption{doh3.WithHTTP3()}
}

// chaserOptions is the options of the +sigchase client: +time=, -4/-6, the
// DoH path, and +h3, as the query's client takes them. A chase that
// silently went over HTTP/2 where +h3 asked for HTTP/3 would test another
// path than the one asked about.
func chaserOptions(options map[string]string, fam core.AddrFamily) []core.DNSClientOption {
	opts := append(timeoutOptions(options), familyOptions(fam)...)
	opts = append(opts, dohPathOptions(options)...)
	return append(opts, h3Options(options)...)
}

// timeoutOptions returns the client options implied by +time=, or nil.
//
// Shared because dog builds TWO clients: the one that sends the query, and the
// one that retries over TCP when the answer comes back truncated. They are
// constructed from separate option lists, and a +time= that applies to the
// first but not the second is a timeout that lapses precisely when a response
// is large enough to need the retry.
func timeoutOptions(options map[string]string) []core.DNSClientOption {
	v := options["timeout"]
	if v == "" {
		return nil
	}
	// ProcessOptions has already rejected anything unparsable and raised
	// anything below 1, so this cannot fail; it is here so a future caller
	// that has not been through the parser cannot produce an instant timeout.
	n, err := strconv.Atoi(v)
	if err != nil || n <= 0 {
		return nil
	}
	return []core.DNSClientOption{core.WithTimeout(time.Duration(n) * time.Second)}
}

// triesFrom is the +tries= budget: the TOTAL number of attempts, not the
// number after the first. One when nothing was asked for -- dog sends a single
// query by default, where dig sends three; changing that would alter every
// existing dog invocation, so it is left alone.
func triesFrom(options map[string]string) int {
	v := options["tries"]
	if v == "" {
		return 1
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 1 {
		return 1
	}
	return n
}

// parseTsigFlag parses a dig-style -y value "[algorithm:]name:secret". The
// secret is base64 and never contains ':', so a 3-way split is unambiguous. The
// returned algo is a canonical miekg TSIG algorithm name (e.g. dns.HmacSHA256).
func parseTsigFlag(s string) (name, algo, secret string, err error) {
	parts := strings.SplitN(s, ":", 3)
	switch len(parts) {
	case 2:
		name, secret = parts[0], parts[1]
		algo = dns.HmacSHA256
	case 3:
		name, secret = parts[1], parts[2]
		// A TSIG algorithm identifier is a DOMAIN NAME (hmac-sha256., ...), so
		// it folds by the DNS rule like any other: US-ASCII A-Z and nothing
		// else.
		algo = core.CanonicalizeName(dns.Fqdn(parts[0]))
	default:
		return "", "", "", fmt.Errorf("-y must be [algorithm:]name:secret")
	}
	switch algo {
	case dns.HmacSHA1, dns.HmacSHA224, dns.HmacSHA256, dns.HmacSHA384, dns.HmacSHA512:
	default:
		return "", "", "", fmt.Errorf("unsupported TSIG algorithm %q (use hmac-sha1|hmac-sha224|hmac-sha256|hmac-sha384|hmac-sha512)", algo)
	}
	if name == "" || secret == "" {
		return "", "", "", fmt.Errorf("-y must be [algorithm:]name:secret")
	}
	return name, algo, secret, nil
}
