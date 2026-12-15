/*
 * Copyright (c) 2025 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */
package edns0

import (
	"fmt"
	"log"
	"strconv"
	"strings"

	"github.com/miekg/dns"
)

// ExtractEdns0EROption extracts the Report-Channel option (RFC 9567 §6.1,
// option code 18) from an OPT RR: the agent domain, and true if found.
//
// The option arrives in either of two forms. The johanix/dns fork unpacks a
// received option 18 as its native *dns.EDNS0_REPORTING; a message built in
// this process (or by a library without that type) carries it as a
// *dns.EDNS0_LOCAL with the agent domain in wire format. Reading only the
// second form, as this did, missed every option 18 that came off the wire.
func ExtractEdns0EROption(opt *dns.OPT) (string, bool) {
	if opt == nil {
		return "", false
	}
	for _, option := range opt.Option {
		if domain, ok := erOptionDomain(option); ok {
			return domain, true
		}
	}
	return "", false
}

// erOptionDomain is the agent domain of option, when it is a well-formed
// Report-Channel option in either form (see ExtractEdns0EROption). The limit
// is the name's wire length, 255 octets (RFC 1035 §3.1), not the length of
// its presentation form: an escaped octet takes four characters there and
// one on the wire. UnpackDomainName holds a name to that limit.
func erOptionDomain(option dns.EDNS0) (string, bool) {
	switch o := option.(type) {
	case *dns.EDNS0_REPORTING:
		if o.AgentDomain != "" && fitsInWire(o.AgentDomain) {
			return o.AgentDomain, true
		}
	case *dns.EDNS0_LOCAL:
		if o.Code != EDNS0_ER_OPTION_CODE || len(o.Data) == 0 {
			return "", false
		}
		domain, _, err := dns.UnpackDomainName(o.Data, 0)
		if err == nil && domain != "" {
			return domain, true
		}
	}
	return "", false
}

// fitsInWire reports whether name packs into the 255 octets a domain name
// may take on the wire.
func fitsInWire(name string) bool {
	buf := make([]byte, 255)
	_, err := dns.PackDomainName(dns.Fqdn(name), buf, 0, nil, false)
	return err == nil
}

// isEROption reports whether option is a Report-Channel option in either form,
// well-formed or not.
func isEROption(option dns.EDNS0) bool {
	switch o := option.(type) {
	case *dns.EDNS0_REPORTING:
		return true
	case *dns.EDNS0_LOCAL:
		return o.Code == EDNS0_ER_OPTION_CODE
	}
	return false
}

// AddEROption adds an ER (Error Reporting) EDNS0 option to an existing OPT RR
// agentDomain is the domain name of the monitoring agent (RFC9567). It refuses
// an OPT that carries one already, in either form.
func AddEROption(opt *dns.OPT, agentDomain string) error {
	if opt == nil {
		return fmt.Errorf("OPT RR is nil")
	}

	if agentDomain == "" {
		return fmt.Errorf("agent domain cannot be empty")
	}

	// Ensure domain is FQDN
	agentDomain = dns.Fqdn(agentDomain)

	// Validate domain name
	if _, ok := dns.IsDomainName(agentDomain); !ok {
		return fmt.Errorf("invalid agent domain name: %q", agentDomain)
	}

	if HasEROption(opt) {
		return fmt.Errorf("ER option already present")
	}

	// A name that does not pack (longer than 255 octets in wire format, RFC
	// 1035 §3.1) is refused here rather than when the message is packed.
	domainBytes := make([]byte, 255)
	if _, err := dns.PackDomainName(agentDomain, domainBytes, 0, nil, false); err != nil {
		return fmt.Errorf("failed to pack domain name: %w", err)
	}

	// The fork's native type: the same octets on the wire as an
	// EDNS0_LOCAL with code 18, and the type a received option arrives as.
	opt.Option = append(opt.Option, &dns.EDNS0_REPORTING{
		Code:        dns.EDNS0REPORTING,
		AgentDomain: agentDomain,
	})

	return nil
}

// HasEROption checks if an OPT RR contains an ER option, in either form.
func HasEROption(opt *dns.OPT) bool {
	if opt == nil {
		return false
	}
	for _, option := range opt.Option {
		if isEROption(option) {
			return true
		}
	}
	return false
}

// RemoveEROption removes the ER EDNS0 option, in either form, from an OPT RR
func RemoveEROption(opt *dns.OPT) {
	if opt == nil {
		return
	}

	var newOptions []dns.EDNS0
	for _, option := range opt.Option {
		if isEROption(option) {
			continue
		}
		newOptions = append(newOptions, option)
	}

	opt.Option = newOptions
}

// AddERToMessage adds an EDNS(0) OPT RR to a message and includes the ER option
func AddERToMessage(msg *dns.Msg, agentDomain string) error {
	if msg == nil {
		return fmt.Errorf("message is nil")
	}
	opt := msg.IsEdns0()
	if opt == nil {
		msg.SetEdns0(4096, true)
		opt = msg.IsEdns0()
	}

	// Avoid duplicates if called multiple times
	RemoveEROption(opt)
	return AddEROption(opt, agentDomain)
}

// sendErrorResponse sends a FormatError response for invalid error channel queries
func sendErrorResponse(w dns.ResponseWriter, r *dns.Msg, format string, args ...interface{}) {
	log.Printf(format, args...)
	m := new(dns.Msg)
	m.SetRcode(r, dns.RcodeFormatError)
	if err := w.WriteMsg(m); err != nil {
		log.Printf("ErrorChannelReporter: Error writing response: %v", err)
	}
}

// ErrorChannelReporter parses and prints an RFC9567 error channel query
// The QNAME format is: _er.<orig qtype as number>.<orig-qname>.<ede code>._er.<agent domain name>.
// This function extracts and displays the error information in a human-readable format
func ErrorChannelReporter(qname string, qtype uint16, w dns.ResponseWriter, r *dns.Msg) {
	// Remove trailing dot if present
	// qname = strings.TrimSuffix(qname, ".")

	log.Printf("ErrorChannelReporter: QNAME: %s", qname)
	// Parse the QNAME to extract error information
	// Format: _er.<orig qtype as number>.<orig-qname>.<ede code>._er.<agent domain name>
	// We need to find the second "_er" separator to split the QNAME

	// First, check that it starts with "_er."
	if !strings.HasPrefix(qname, "_er.") {
		sendErrorResponse(w, r, "ErrorChannelReporter: Invalid error channel QNAME format: %s (expected to start with '_er.')\n", qname)
		return
	}

	// Remove the leading "_er." prefix
	rest := strings.TrimPrefix(qname, "_er.")

	// Find the second "_er." separator
	erIndex := strings.LastIndex(rest, "._er.")
	if erIndex == -1 {
		sendErrorResponse(w, r, "ErrorChannelReporter: Invalid error channel QNAME format: %s (expected second '_er.' separator)\n", qname)
		return
	}

	// Split into the two parts
	firstPart := rest[:erIndex]     // <orig qtype>.<orig-qname>.<ede code>
	agentDomain := rest[erIndex+5:] // <agent domain name> (skip "._er.")

	if agentDomain == "" {
		sendErrorResponse(w, r, "ErrorChannelReporter: Empty agent domain in: %s\n", qname)
		return
	}
	agentDomain = dns.Fqdn(agentDomain)

	// Parse firstPart: <orig qtype>.<orig-qname>.<ede code>
	// We need to work backwards to find the EDE code (last component before _er)
	// and the original qname (everything between qtype and ede code)
	firstParts := strings.Split(firstPart, ".")
	if len(firstParts) < 3 {
		sendErrorResponse(w, r, "ErrorChannelReporter: Invalid error channel QNAME format: %s (expected: _er.<qtype>.<qname>.<ede>._er.<agent>)\n", qname)
		return
	}

	// Last component is the EDE code
	edeCodeStr := firstParts[len(firstParts)-1]
	edeCode, err := strconv.ParseUint(edeCodeStr, 10, 16)
	if err != nil {
		sendErrorResponse(w, r, "ErrorChannelReporter: Invalid EDE code in QNAME: %s\n", edeCodeStr)
		return
	}

	// First component is the original QTYPE
	origQtypeStr := firstParts[0]
	origQtype, err := strconv.ParseUint(origQtypeStr, 10, 16)
	if err != nil {
		sendErrorResponse(w, r, "ErrorChannelReporter: Invalid original QTYPE in QNAME: %s\n", origQtypeStr)
		return
	}

	// Everything in between is the original QNAME
	originalQname := strings.Join(firstParts[1:len(firstParts)-1], ".")
	if originalQname == "" {
		sendErrorResponse(w, r, "ErrorChannelReporter: Empty original QNAME in: %s\n", qname)
		return
	}
	originalQname = dns.Fqdn(originalQname)

	// Get EDE code description
	edeText, ok := EDEToString(uint16(edeCode))
	if !ok {
		edeText = fmt.Sprintf("Unknown EDE code: %d", edeCode)
	}

	// Get QTYPE name
	qtypeName := dns.TypeToString[uint16(origQtype)]
	if qtypeName == "" {
		qtypeName = fmt.Sprintf("TYPE%d", origQtype)
	}

	// Print the error report
	log.Printf("ErrorChannelReport: EDE Code: %d (%s), Original Query: %s %s, Agent Domain: %s, From: %s\n",
		edeCode, edeText, originalQname, qtypeName, agentDomain, w.RemoteAddr())

	// Send a successful response (the query itself is the report)
	m := new(dns.Msg)
	m.SetRcode(r, dns.RcodeSuccess)
	if err := w.WriteMsg(m); err != nil {
		log.Printf("ErrorChannelReporter: Error writing response: %v", err)
	}
}
