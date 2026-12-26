/*
 * Copyright (c) 2024 Johan Stenstam, johani@johani.org
 */
package dog

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"

	algorithms "github.com/johanix/tdns/v2/algorithms"
	core "github.com/johanix/tdns/v2/core"
	"github.com/johanix/tdns/v2/edns0"
	imrcore "github.com/johanix/tdns/v2/imr"
	"github.com/johanix/tdns/v2/zonemd"
	"github.com/miekg/dns"
)

func printFieldsWithWrap(w io.Writer, initial string, fields []string, leftpad, rightmargin int, closing string) {
	spaces := strings.Repeat(" ", leftpad)
	current := initial
	if strings.TrimSpace(current) == "" {
		current = spaces
	}

	appendField := func(field string) {
		if len(field) == 0 {
			return
		}
		trimmed := strings.TrimSpace(current)
		sep := " "
		if trimmed == "" || strings.HasSuffix(strings.TrimRight(current, " "), "(") {
			sep = ""
		}
		if len(current)+len(sep)+len(field) > rightmargin && trimmed != "" {
			fmt.Fprintf(w, "%s\n", strings.TrimRight(current, " "))
			current = spaces + field
		} else {
			if sep == "" && trimmed != "" {
				current += " " + field
			} else if trimmed == "" {
				current = spaces + field
			} else {
				if sep == "" {
					current += field
				} else {
					current += sep + field
				}
			}
		}
	}

	for _, field := range fields {
		appendField(field)
	}

	if closing != "" {
		if len(current)+len(closing) > rightmargin {
			fmt.Fprintf(w, "%s\n", strings.TrimRight(current, " "))
			current = spaces + strings.TrimSpace(closing)
		} else {
			current += closing
		}
	}

	fmt.Fprintf(w, "%s\n", strings.TrimRight(current, " "))
}

func chunkString(s string, width int) []string {
	if width <= 0 || len(s) <= width {
		return []string{s}
	}
	var parts []string
	for len(s) > width {
		parts = append(parts, s[:width])
		s = s[width:]
	}
	if len(s) > 0 {
		parts = append(parts, s)
	}
	return parts
}

// leftpad = amount of white space instead of the domain name on continuation lines during multiline output
func PrintKeyRR(w io.Writer, rr dns.RR, rrtype, ktype string, keyid uint16, leftpad, rightmargin int) {
	if leftpad == 0 {
		leftpad = len(fmt.Sprintf("%s %d", rr.Header().Name, rr.Header().Ttl))
	}
	p := strings.Fields(rr.String())
	if len(p) < 8 {
		fmt.Fprintf(w, "PrintKeyRR: unexpected field count %d in %s %s (keyid=%d), need at least 8\n", len(p), rrtype, ktype, keyid)
		return
	}
	namepad := strings.Repeat(" ", leftpad-len(p[0])-len(p[1]))
	if len(namepad) < 1 {
		namepad = " "
	}
	// name ttl class type flags protocol alg
	initial := fmt.Sprintf("%s%s%s %s", p[0], namepad, p[1], p[2])
	fields := []string{p[3], p[4], p[5], p[6]}

	sigWidth := rightmargin - leftpad - 1
	if sigWidth < 10 {
		sigWidth = rightmargin - leftpad
	}
	keyparts := chunkString(p[7], sigWidth)

	// Merge tiny trailing chunk (< sigWidth/3) back into previous chunk.
	// This avoids e.g. a 4-char "k=" fragment for ED25519 keys.
	if len(keyparts) > 1 {
		last := keyparts[len(keyparts)-1]
		if len(last) < sigWidth/3 {
			keyparts[len(keyparts)-2] += last
			keyparts = keyparts[:len(keyparts)-1]
		}
	}

	fields = append(fields, "(")
	fields = append(fields, keyparts...)
	alg, _ := strconv.Atoi(p[6])
	// Resolve the algorithm name via the tdns registry (the same source as the
	// RRSIG comment and dog +algchase), so a PQ codepoint is named even when
	// this binary links no real implementation for it. Fall back to the bare
	// numeric code rather than printing a blank when the codepoint is entirely
	// unknown, matching dig.
	algstr, ok := algorithms.AlgorithmName(uint8(alg))
	if !ok {
		algstr = strconv.Itoa(alg)
	}
	commentStr := fmt.Sprintf("; %s alg = %s ; key id = %d", ktype, algstr, keyid)
	closing := " ) " + commentStr
	printFieldsWithWrap(w, initial, fields, leftpad+1, rightmargin, closing)
}

func PrintDsRR(w io.Writer, rr dns.RR, leftpad, rightmargin int) {
	if leftpad == 0 {
		leftpad = len(fmt.Sprintf("%s %d", rr.Header().Name, rr.Header().Ttl))
	}
	p := strings.Fields(rr.String())
	if len(p) < 8 {
		fmt.Fprintf(w, "%s\n", rr.String())
		return
	}
	namepad := strings.Repeat(" ", leftpad-len(p[0])-len(p[1]))
	if len(namepad) < 1 {
		namepad = " "
	}

	initial := fmt.Sprintf("%s%s%s %s %s %s", p[0], namepad, p[1], p[2], p[3], p[4])
	fields := []string{p[5], p[6]}

	sigWidth := rightmargin - leftpad - 1
	if sigWidth < 10 {
		sigWidth = rightmargin - leftpad
	}
	digestParts := chunkString(p[7], sigWidth)
	fields = append(fields, "(")
	fields = append(fields, digestParts...)

	printFieldsWithWrap(w, initial, fields, leftpad+1, rightmargin, " )")
}

func PrintRrsigRR(w io.Writer, rr dns.RR, leftpad, rightmargin int) {
	if leftpad == 0 {
		leftpad = len(fmt.Sprintf("%s %d", rr.Header().Name, rr.Header().Ttl))
	}
	p := strings.Fields(rr.String())
	// rhp := strings.Fields(p[1])
	namepad := strings.Repeat(" ", leftpad-len(p[0])-len(p[1]))
	if len(namepad) < 1 {
		namepad = " "
	}
	if len(p) < 13 {
		fmt.Fprintf(w, "%s%s%s %s\n", p[0], namepad, p[1], strings.Join(p[2:], " "))
		return
	}

	initial := fmt.Sprintf("%s%s%s %s", p[0], namepad, p[1], p[2])
	headerAndMiddle := append([]string{}, p[3:12]...)
	printFieldsWithWrap(w, initial, headerAndMiddle, leftpad+1, rightmargin, " (")

	spaces := strings.Repeat(" ", leftpad)

	sigWidth := rightmargin - leftpad - 1
	if sigWidth < 10 {
		sigWidth = rightmargin - leftpad
	}
	sigParts := chunkString(p[12], sigWidth)

	// Annotate the closing paren with the signing algorithm's name, mirroring
	// the DNSKEY comment in +multi output. The RRSIG wire form carries only the
	// numeric algorithm (p[5]); with so many PQ codepoints now in play a bare
	// number is hard to read, so append "; alg <n> = <NAME>". Resolve via the
	// tdns algorithm registry (algorithms.AlgorithmName) -- the same source dog
	// +algchase uses -- so any registry algorithm is named, not just the ones
	// this binary links a real implementation for.
	algClose := " )"
	if algnum, err := strconv.Atoi(p[5]); err == nil {
		algstr, ok := algorithms.AlgorithmName(uint8(algnum))
		if !ok {
			algstr = "unknown"
		}
		algClose = fmt.Sprintf(" ) ; alg %s = %s", p[5], algstr)
	}
	printFieldsWithWrap(w, spaces, sigParts, leftpad+1, rightmargin, algClose)
}

func PrintJwkRR(w io.Writer, rr dns.RR, leftpad, rightmargin int) {
	if leftpad == 0 {
		leftpad = len(fmt.Sprintf("%s %d", rr.Header().Name, rr.Header().Ttl))
	}
	p := strings.Fields(rr.String())
	if len(p) < 5 {
		PrintGenericRR(w, rr, leftpad, rightmargin)
		return
	}
	namepad := strings.Repeat(" ", leftpad-len(p[0])-len(p[1]))
	if len(namepad) < 1 {
		namepad = " "
	}
	// First line: name ttl IN JWK (, then fold the long quoted RDATA on continuation lines, then )
	initial := fmt.Sprintf("%s%s%s %s %s (", p[0], namepad, p[1], p[2], p[3])
	sigWidth := rightmargin - leftpad - 1
	if sigWidth < 10 {
		sigWidth = rightmargin - leftpad
	}
	jwkParts := chunkString(p[4], sigWidth)
	printFieldsWithWrap(w, initial, jwkParts, leftpad+1, rightmargin, " )")
}

func PrintSvcbRR(w io.Writer, rr dns.RR, leftpad, rightmargin int) {
	if leftpad == 0 {
		leftpad = len(fmt.Sprintf("%s %d", rr.Header().Name, rr.Header().Ttl))
	}
	p := strings.Fields(rr.String())
	namepad := strings.Repeat(" ", leftpad-len(p[0])-len(p[1]))
	if len(namepad) < 1 {
		namepad = " "
	}
	// spaces := strings.Repeat(" ", leftpad)
	if len(p) < 6 {
		fmt.Fprintf(w, "%s", rr.String())
		return
	}
	line := fmt.Sprintf("%s%s%s %s", p[0], namepad, p[1], strings.Join(p[2:6], " "))

	if len(p) == 6 {
		fmt.Fprintf(w, "%s\n", line)
		return
	}

	// Print line, then subsequent fields, wrapping at rightmargin
	//fmt.Fprintf(w, "%s (\n", line)
	fields := p[6:]
	printFieldsWithWrap(w, line+" (", fields, leftpad+1, rightmargin, " )")
}

func PrintSoaRR(w io.Writer, rr dns.RR, leftpad, rightmargin int) {
	if leftpad == 0 {
		leftpad = len(fmt.Sprintf("%s %d", rr.Header().Name, rr.Header().Ttl))
	}
	p := strings.Fields(rr.String())
	// rhp := strings.Fields(p[1])
	namepad := strings.Repeat(" ", leftpad-len(p[0])-len(p[1]))
	if len(namepad) < 1 {
		namepad = " "
	}
	spaces := strings.Repeat(" ", leftpad)
	fmt.Fprintf(w, "%s%s%s %s (\n", p[0], namepad, p[1], strings.Join(p[2:6], " "))
	fmt.Fprintf(w, "%s %s%s ; SOA serial\n", spaces, p[6], strings.Repeat(" ", 10-len(p[6])))
	fmt.Fprintf(w, "%s %s%s ; Refresh\n", spaces, p[7], strings.Repeat(" ", 10-len(p[7])))
	fmt.Fprintf(w, "%s %s%s ; Retry\n", spaces, p[8], strings.Repeat(" ", 10-len(p[8])))
	fmt.Fprintf(w, "%s %s%s ; Expire\n", spaces, p[9], strings.Repeat(" ", 10-len(p[9])))
	fmt.Fprintf(w, "%s %s )%s ; Ncache TTL\n", spaces, p[10], strings.Repeat(" ", 10-len(p[10])-2))

}

func PrintGenericRR(w io.Writer, rr dns.RR, leftpad, rightmargin int) {
	// fmt.Fprintf(w, "%s\n", rr.String())
	p := strings.Fields(rr.String())
	namepad := strings.Repeat(" ", leftpad-len(p[0])-len(p[1]))
	if len(namepad) < 1 {
		namepad = " "
	}
	fmt.Fprintf(w, "%s%s%s\n", p[0], namepad, strings.Join(p[1:], " "))
}

// xfrErrorRcode extracts the numeric rcode from a miekg/dns transfer error of
// the form "dns: bad xfr rcode: N" and returns its mnemonic (e.g. REFUSED,
// SERVFAIL, NOTAUTH). It returns ("", false) when the error is not a bad-rcode
// error, so the caller can fall back to printing the raw error.
func xfrErrorRcode(errstr string) (string, bool) {
	const marker = "bad xfr rcode: "
	i := strings.Index(errstr, marker)
	if i < 0 {
		return "", false
	}
	rcode, err := strconv.Atoi(strings.TrimSpace(errstr[i+len(marker):]))
	if err != nil {
		return "", false
	}
	if name, ok := dns.RcodeToString[rcode]; ok {
		return name, true
	}
	return fmt.Sprintf("rcode %d", rcode), true
}

// xfrDialTimeout bounds the connect of a zone transfer dialled by
// ZoneTransferPrint itself (a restricted address family, a checked address). It is miekg's own
// default for Transfer.In, so choosing -4 or -6 does not change how long a
// transfer waits to connect.
const xfrDialTimeout = 2 * time.Second

// ZoneTransferPrint fetches and prints an AXFR/IXFR. When tsigName is non-empty
// the request is TSIG-signed with that key (algorithm tsigAlgo, base64 secret
// tsigSecret) and the response envelope MACs are verified -- so a transfer gated
// by a downstreams ACL that requires a key is accepted. tsigName == "" means an
// unsigned transfer.
// ZoneTransferPrint runs an AXFR/IXFR and pretty-prints the result. A non-nil
// tlsConfig moves the transfer to TLS (XoT); nil keeps plain TCP. debug also
// prints what each envelope held. A cancelled ctx stops the transfer.
func ZoneTransferPrint(ctx context.Context, w io.Writer, zname, upstream string, serial uint32, ttype uint16, options map[string]string, tsigName, tsigAlgo, tsigSecret string, tlsConfig *tls.Config, debug bool) error {
	msg := new(dns.Msg)
	if ttype == dns.TypeIXFR {
		// NB: empty MNAME/RNAME pack to zero bytes (malformed SOA rdata →
		// FORMERR from the server); root names pack correctly.
		msg.SetIxfr(zname, serial, ".", ".")
	} else {
		msg.SetAxfr(zname)
	}

	var err error
	rightmargin := 78
	if options["width"] != "" {
		width, err := strconv.Atoi(options["width"])
		if err != nil {
			fmt.Fprintf(w, "Error from strconv.Atoi: %v\n", err)
			return err
		}
		rightmargin = width - 2
	}

	transfer := new(dns.Transfer)
	transfer.TLS = tlsConfig
	// TSIG-sign the transfer request (dog -y) so a downstreams ACL that requires
	// a key accepts it; miekg base64-decodes the secret and verifies the
	// per-envelope response MACs.
	if tsigName != "" {
		msg.SetTsig(dns.Fqdn(tsigName), tsigAlgo, 300, time.Now().Unix())
		transfer.TsigSecret = map[string]string{dns.Fqdn(tsigName): tsigSecret}
	}
	// -4/-6 (options[core.OptionAddrFamily]). Transfer.In dials for itself, as
	// "tcp" or "tcp-tls", and takes no network name, so a restricted transfer
	// dials first, on the family, and hands the connection over. It is the one
	// place dog's zone-transfer path would otherwise ignore the flag: a -6
	// AXFR that went out over IPv4 would look exactly like one that did not.
	fam, ferr := core.ParseAddrFamily(options[core.OptionAddrFamily])
	if ferr != nil {
		fmt.Fprintf(w, "Error: %v\n", ferr)
		return ferr
	}
	// So does a transfer whose address is to be checked (core.WithDialCheck).
	if fam != core.FamilyAny || core.HasDialCheck(ctx) {
		client := dns.Client{Net: fam.Network("tcp"), Dialer: core.Dialer(xfrDialTimeout), TLSConfig: tlsConfig}
		if tlsConfig != nil {
			client.Net += "-tls"
		}
		conn, err := client.DialContext(ctx, upstream)
		if err != nil {
			// Not "from transfer.In": In has not been called, and the same
			// sentence below must keep meaning that In failed.
			fmt.Fprintf(w, "Error: cannot connect to %s (%s): %v\n", upstream, fam.Network("tcp"), err)
			return err
		}
		transfer.Conn = conn
	}
	answerChan, err := transfer.In(msg, upstream)
	if err != nil {
		// In closes the connection only from the goroutine it starts after the
		// request is written, so a failure before that (the write itself)
		// leaves open the connection dialled above, or In's own. A closed
		// peer is the usual cause; dog exits next, but a library caller would
		// keep the descriptor.
		if transfer.Conn != nil {
			_ = transfer.Conn.Close()
		}
		fmt.Fprintf(w, "Error from transfer.In: %v\n", err)
		return err
	}

	// In takes no context; a read is interrupted by closing the connection.
	defer context.AfterFunc(ctx, func() { _ = transfer.Conn.Close() })()

	// +zonemd: keep the transferred records so the zone's own digest can be
	// checked against them once the transfer completes. Only when asked --
	// holding a whole zone in memory is the cost of the check, and a plain
	// `dog AXFR` streams and forgets.
	verifyZonemd := options["zonemd"] == "true"
	var collected []dns.RR

	// Track the first envelope error so a failed AXFR/IXFR (bad rcode, or a
	// failed TSIG verification on the response) is returned to the caller
	// instead of looking successful.
	var xfrErr error
	for envelope := range answerChan {
		leftpad := 20
		if envelope.Error != nil {
			xfrErr = envelope.Error
			if err := ctx.Err(); err != nil {
				xfrErr = err
			}
			errstr := xfrErr.Error()
			// miekg/dns reports a non-NOERROR AXFR response as
			// "dns: bad xfr rcode: N". Translate the numeric rcode to its
			// mnemonic (REFUSED, SERVFAIL, NOTAUTH, ...) so the error reads
			// sensibly instead of leaking a bare number.
			if rcodeName, ok := xfrErrorRcode(errstr); ok {
				fmt.Fprintf(w, "Error: AXFR of %s from %s failed: server returned %s\n",
					zname, upstream, rcodeName)
			} else {
				fmt.Fprintf(w, "Error: zone %s error: %v\n", zname, errstr)
			}
			if !debug {
				fmt.Fprintf(w, "Xfr error: breaking off\n")
				break
			} else {
				fmt.Fprintf(w, "DEBUG: envelope: %v\n", envelope)
			}
		}

		if debug {
			fmt.Fprintf(w, "Printing %d RRs in envelope\n", len(envelope.RR))
		}

		for _, rr := range envelope.RR {
			tmp := fmt.Sprintf("%s %d", rr.Header().Name, rr.Header().Ttl)
			if len(tmp) > leftpad {
				leftpad = len(tmp)
			}
		}

		if debug {
			fmt.Fprintf(w, "Using leftpad = %d\n", leftpad)
		}

		for _, rr := range envelope.RR {
			if options["multi"] == "true" {
				switch rr := rr.(type) {
				case *dns.KEY:
					keyid := rr.KeyTag()
					t := ""
					PrintKeyRR(w, rr, "KEY", t, keyid, leftpad, rightmargin)
				case *dns.DNSKEY:
					keyid := rr.KeyTag()
					t := " ZSK ;"
					if rr.Flags&0x0001 != 0 {
						t = " KSK ;"
					}
					PrintKeyRR(w, rr, "DNSKEY", t, keyid, leftpad, rightmargin)
				case *dns.CDNSKEY:
					keyid := rr.KeyTag()
					t := " CDNSKEY ;"
					PrintKeyRR(w, rr, "CDNSKEY", t, keyid, leftpad, rightmargin)

				case *dns.RRSIG:
					PrintRrsigRR(w, rr, leftpad, rightmargin)

				case *dns.SVCB, *dns.PrivateRR:
					switch rr.Header().Rrtype {
					case core.TypeDELEG, dns.TypeSVCB:
						PrintSvcbRR(w, rr, leftpad, rightmargin)
					case core.TypeJWK:
						PrintJwkRR(w, rr, leftpad, rightmargin)

					default:
						// fmt.Fprintf(w, "This is a %s RR\n", dns.TypeToString[rr.Header().Rrtype])
						// This is most likely a DSYNC
						p := strings.Fields(rr.String())
						namepad := strings.Repeat(" ", leftpad-len(p[0])-len(p[1]))
						fmt.Fprintf(w, "%s%s%s\n", p[0], namepad, strings.Join(p[1:], " "))
					}

				case *dns.SOA:
					PrintSoaRR(w, rr, leftpad, rightmargin)

				default:
					p := strings.Fields(rr.String())
					namepad := strings.Repeat(" ", leftpad-len(p[0])-len(p[1]))
					// fmt.Fprintf(w, "len(qname)=%d, len(ttl)=%d, namepad=%d\n", len(p[0]), len(p[1]), len(namepad))
					fmt.Fprintf(w, "%s%s%s\n", p[0], namepad, strings.Join(p[1:], " "))
				}
			} else {
				fmt.Fprintf(w, "%s\n", rr.String())
			}
		}
		if verifyZonemd {
			collected = append(collected, envelope.RR...)
		}
		if debug {
			fmt.Fprintf(w, "Done printing %d RRs in envelope\n", len(envelope.RR))
		}
	}
	if xfrErr != nil {
		return xfrErr
	}
	if verifyZonemd {
		return printZonemdVerification(w, zname, ttype, collected,
			options["ignoreserial"] == "true")
	}
	return nil
}

// printZonemdVerification reports whether a transferred zone's apex ZONEMD
// describes what was received.
//
// The verdict is folded into the return value, so `dog AXFR +zonemd` exits
// non-zero on a zone that fails. A check that always succeeds is not a check,
// and this is the form of the command that ends up in somebody's monitoring.
//
// An IXFR is refused rather than checked. What comes back is a difference, not
// a zone, and digesting a difference produces a number that means nothing --
// which is worse than declining, because it looks like an answer.
func printZonemdVerification(w io.Writer, zname string, ttype uint16, rrs []dns.RR, ignoreSerial bool) error {
	fmt.Fprintf(w, "\n;; ZONEMD verification\n")
	if ttype == dns.TypeIXFR {
		fmt.Fprintf(w, ";; refusing: an IXFR returns a difference, not a zone; use AXFR\n")
		return fmt.Errorf("ZONEMD cannot be verified from an IXFR")
	}

	report, err := zonemd.Verify(zname, rrs, zonemd.VerifyOpts{IgnoreSerial: ignoreSerial})
	if err != nil {
		fmt.Fprintf(w, ";; could not verify: %v\n", err)
		return err
	}
	for _, line := range strings.Split(report.Summary(), "\n") {
		fmt.Fprintf(w, ";; %s\n", line)
	}
	switch report.Outcome() {
	case zonemd.Invalid:
		return fmt.Errorf("the ZONEMD of %s does not describe the zone that was transferred", zname)
	case zonemd.Absent:
		fmt.Fprintf(w, ";; the zone publishes no ZONEMD, so there is nothing to verify\n")
	}
	return nil
}

// rdataOnly returns just the RDATA portion of an RR's presentation form,
// stripping the owner / TTL / class / type header. Used by MsgPrint's
// short mode to mimic dig's +short output.
//
// miekg/dns RR.String() returns "<name>\t<ttl>\t<class>\t<type>\t<rdata>".
// We split on tab and take everything from field index 4 onward. RDATA
// itself may contain internal whitespace; we preserve that by joining
// the tail with tabs (matching miekg/dns's own format).
func rdataOnly(rr dns.RR) string {
	if rr == nil {
		return ""
	}
	parts := strings.SplitN(rr.String(), "\t", 5)
	if len(parts) < 5 {
		// Unexpected format — fall back to the full string rather than
		// silently emit nothing.
		return rr.String()
	}
	return parts[4]
}

// OptionRemoteAddr is the options key under which a caller of MsgPrint
// passes the "ip:port" its query actually went to (core.ExchangeResult's
// RemoteAddr). MsgPrint only sees the server as the user wrote it, which for
// a name says nothing about which address was used.
const OptionRemoteAddr = "remoteaddr"

// digStyleServer formats the ;; SERVER footer like dig: address#port(name).
// host is the server as asked for, a name or an address; remote is the
// "ip:port" the query actually went to, or "" if that is not known.
//
// With remote, the address and port are the connection's and the parenthesis
// keeps what was asked for, so a query to a name shows which of its addresses
// answered: 192.36.148.17#53(i.root-servers.net). Without it host stands in
// for the address, which for a name shows the name twice and tells the
// operator nothing. For DoH host is a URL: unchanged without remote, and
// the parenthesised name with it.
func digStyleServer(host, port, remote string) string {
	if port == "" {
		port = "53"
	}
	addr := host
	if ra, rp, err := net.SplitHostPort(remote); err == nil && ra != "" {
		addr, port = ra, rp
	} else if strings.Contains(host, "://") {
		return host
	}
	return fmt.Sprintf("%s#%s(%s)", bracketIPv6(addr), port, bracketIPv6(host))
}

// bracketIPv6 puts [] around an IPv6 literal (a zone suffix included) and
// leaves names, IPv4 addresses and URLs alone.
func bracketIPv6(h string) string {
	if strings.Contains(h, ":") && !strings.Contains(h, "://") {
		return "[" + h + "]"
	}
	return h
}

// paddingOptionString formats an EDNS(0) Padding option (RFC 7830) as its
// name and length. The generic dns.EDNS0_PADDING.String() is a bare hex dump
// of the payload, which for the all-zero padding the RFC asks for is a long
// run of zeros with no hint of what option it is or how big. RFC 7830 says
// the payload SHOULD be zero, so a payload that is not is flagged.
func paddingOptionString(p *dns.EDNS0_PADDING) string {
	s := fmt.Sprintf("PADDING: %d octets", len(p.Padding))
	for _, b := range p.Padding {
		if b != 0 {
			return s + " (not all zero)"
		}
	}
	return s
}

func MsgPrint(w io.Writer, m *dns.Msg, server string, elapsed time.Duration, short bool, options map[string]string) {
	if short {
		// dig-compatible +short: print only the RDATA of each Answer RR,
		// nothing else. No headers, no flags, no AUTHORITY/ADDITIONAL, no
		// owner/TTL/class/type prefix.
		for _, rr := range m.Answer {
			fmt.Fprintln(w, rdataOnly(rr))
		}
		return
	}

	flags := ""

	if m.MsgHdr.Response {
		flags += " qr"
	}
	if m.MsgHdr.Authoritative {
		flags += " aa"
	}
	if m.MsgHdr.RecursionDesired {
		flags += " rd"
	}
	if m.MsgHdr.RecursionAvailable {
		flags += " ra"
	}
	if m.MsgHdr.AuthenticatedData {
		flags += " ad"
	}
	if m.MsgHdr.CheckingDisabled {
		flags += " cd"
	}
	if m.MsgHdr.Truncated {
		flags += " tc"
	}

	fmt.Fprintf(w, ";; opcode: %s, status: %s, id: %d\n", dns.OpcodeToString[m.Opcode], dns.RcodeToString[m.Rcode], m.Id)
	fmt.Fprintf(w, ";; flags:%s; QUERY: %d, ANSWER: %d, AUTHORITY: %d, ADDITIONAL: %d\n",
		flags, len(m.Question), len(m.Answer), len(m.Ns), len(m.Extra))

	leftpad := 0
	for _, sec := range [][]dns.RR{m.Answer, m.Ns, m.Extra} {
		for _, rr := range sec {
			tmp := fmt.Sprintf("%s %d", rr.Header().Name, rr.Header().Ttl)
			if len(tmp) > leftpad {
				leftpad = len(tmp)
			}
		}
	}
	for _, rr := range m.Extra {
		switch rr := rr.(type) {
		case *dns.OPT:
			// Extract and display EDNS0 flags
			flags := []string{}
			if rr.Do() {
				flags = append(flags, "do")
			}
			if (rr.Hdr.Ttl & (1 << 14)) != 0 {
				flags = append(flags, "co")
			}
			if (rr.Hdr.Ttl & (1 << 13)) != 0 {
				// Bit 13 is DE (Delegation Extension)
				flags = append(flags, "de")
			}
			flagsStr := ""
			if len(flags) > 0 {
				flagsStr = " " + strings.Join(flags, " ")
			}
			fmt.Fprintf(w, ";; EDNS: version: %d, flags:%s; udp: %d\n", rr.Version(), flagsStr, rr.UDPSize())
			for _, option := range rr.Option {
				// The PRIVACY option's payload is a single octet whose
				// meaning depends on direction. What lands here is a
				// response, so print the status vocabulary (what the
				// resolver did), not the level vocabulary (what a client
				// asked for). The generic dns.EDNS0_LOCAL.String() would
				// print it as an opaque hex byte.
				if localOpt, ok := option.(*dns.EDNS0_LOCAL); ok && localOpt.Code == edns0.EDNS0_PRIVACY_OPTION_CODE {
					if len(localOpt.Data) == 1 {
						status := edns0.PrivacyStatus(localOpt.Data[0])
						fmt.Fprintf(w, ";; EDNS: option: PRIVACY: %d (%s)\n", uint8(status), status)
					} else {
						fmt.Fprintf(w, ";; EDNS: option: PRIVACY: malformed (%d octets, want 1)\n", len(localOpt.Data))
					}
					continue
				}
				// Format EDE options specially to avoid duplicate text from miekg/dns library
				if ede, ok := option.(*dns.EDNS0_EDE); ok {
					edeText := ede.ExtraText
					if edeText == "" {
						// Try to get text from our mapping or miekg/dns mapping
						if s, ok := edns0.EDECodeToString[ede.InfoCode]; ok {
							edeText = s
						} else if s, ok := dns.ExtendedErrorCodeToString[ede.InfoCode]; ok {
							edeText = s
						} else {
							edeText = fmt.Sprintf("Unknown EDE code: %d", ede.InfoCode)
						}
					}
					fmt.Fprintf(w, ";; EDNS: option: %d (%s)\n", ede.InfoCode, edeText)
				} else if pad, ok := option.(*dns.EDNS0_PADDING); ok {
					fmt.Fprintf(w, ";; EDNS: option: %s\n", paddingOptionString(pad))
				} else {
					fmt.Fprintf(w, ";; EDNS: option: %s\n", option.String())
				}
			}
		}
	}

	var err error
	fmt.Fprintf(w, "\n;; QUESTION SECTION:\n")
	for _, rr := range m.Question {
		fmt.Fprintf(w, "%s\n", rr.String())
	}
	fmt.Fprintf(w, "\n;; ANSWER SECTION:\n")
	for _, rr := range m.Answer {
		if err = PrintRR(w, rr, leftpad, options); err != nil {
			fmt.Fprintf(w, "Error from PrintRR: %v\n", err)
		}
	}
	fmt.Fprintf(w, "\n;; AUTHORITY SECTION:\n")
	for _, rr := range m.Ns {
		if err = PrintRR(w, rr, leftpad, options); err != nil {
			fmt.Fprintf(w, "Error from PrintRR: %v\n", err)
		}
	}
	fmt.Fprintf(w, "\n;; ADDITIONAL SECTION:\n")
	for _, rr := range m.Extra {
		// Skip OPT RR - we already printed it above with custom format
		if _, ok := rr.(*dns.OPT); ok {
			continue
		}
		if err = PrintRR(w, rr, leftpad, options); err != nil {
			fmt.Fprintf(w, "Error from PrintRR: %v\n", err)
		}
	}

	transport := "UDP"
	switch options["transport"] {
	case "tcp", "Do53-TCP":
		transport = "TCP"
	case "dot", "DoT":
		transport = "DoT"
	case "doh", "DoH":
		transport = "DoH"
		// The path the query went to: dog's +discover sets the endpoint's
		// dohpath, which is "/dns-query" when there is none.
		server = "https://" + server + core.ExpandDoHPath(options["dohpath"])
	case "doq", "DoQ":
		transport = "DoQ"
	}

	fmt.Fprintf(w, "\n;; Query time: %d msec\n", elapsed.Milliseconds())
	fmt.Fprintf(w, ";; SERVER: %s (%s)\n", digStyleServer(server, options["port"], options[OptionRemoteAddr]), transport)
	fmt.Fprintf(w, ";; WHEN: %s\n", time.Now().Format(imrcore.TimeLayout))

	buf, err := m.Pack()
	if err != nil {
		fmt.Fprintf(w, ";; ERROR: %s\n", err)
	}
	fmt.Fprintf(w, ";; MSG SIZE rcvd: %d\n", len(buf))
}

func PrintRR(w io.Writer, rr dns.RR, leftpad int, options map[string]string) error {
	if !(options["multi"] == "true") {
		fmt.Fprintf(w, "%s\n", rr.String())
		return nil
	}

	rightmargin := 78
	if options["width"] != "" {
		width, err := strconv.Atoi(options["width"])
		if err != nil {
			fmt.Fprintf(w, "Error from strconv.Atoi: %v\n", err)
			return err
		}
		rightmargin = width - 2
	}

	switch rr := rr.(type) {
	case *dns.SOA:
		PrintSoaRR(w, rr, leftpad, rightmargin)
	case *dns.DNSKEY:
		t := " ZSK ;"
		if rr.Flags&0x0001 == 1 {
			t = " KSK ;"
		}
		PrintKeyRR(w, rr, "DNSKEY", t, rr.KeyTag(), leftpad, rightmargin)
	case *dns.KEY:
		PrintKeyRR(w, rr, "KEY", " KEY ;", rr.KeyTag(), leftpad, rightmargin)
	case *dns.CDNSKEY:
		PrintKeyRR(w, rr, "CDNSKEY", " CDNSKEY ;", rr.KeyTag(), leftpad, rightmargin)
	case *dns.DS:
		PrintDsRR(w, rr, leftpad, rightmargin)
	case *dns.RRSIG:
		PrintRrsigRR(w, rr, leftpad, rightmargin)
	case *dns.SVCB:
		PrintSvcbRR(w, rr, leftpad, rightmargin)
	case *dns.PrivateRR:
		if rr.Header().Rrtype == core.TypeJWK {
			PrintJwkRR(w, rr, leftpad, rightmargin)
		} else {
			PrintGenericRR(w, rr, leftpad, rightmargin)
		}
	case *dns.TSIG:
		// miekg's TSIG.String() already renders the dig-style ";; TSIG
		// PSEUDOSECTION"; reuse it verbatim rather than the generic multi-line
		// RR formatter, which would mangle the pseudo-RR.
		fmt.Fprintf(w, "%s\n", rr.String())
	default:
		PrintGenericRR(w, rr, leftpad, rightmargin)
	}
	return nil
}
