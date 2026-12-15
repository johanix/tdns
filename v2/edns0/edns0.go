/*
 * Copyright (c) 2025 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */
package edns0

import (
	"github.com/miekg/dns"
)

// MsgOptions is a struct that contains the EDNS0 options from a message PLUS the traditional DNS flags RD, CD,
type MsgOptions struct {
	RD            bool
	CD            bool
	DO            bool
	CO            bool            // RFC 9824: Compact Ok bit (bit 14 in OPT header TTL)
	Privacy       PrivacyLevel    // PRIVACY option: how much the client wants an encrypted upstream transport
	HasPrivacy    bool            // True if the PRIVACY option is present (at any level, PrivacyNone included)
	OotsOptIn     bool            // OOTS EDNS option present (opt-in by presence; -03)
	HasEROption   bool            // True if ER option is present
	ErAgentDomain string          // RFC9567: DNS Error Reporting agent domain
	KeyState      *KeyStateOption // KeyState option if present
	UDPSize       uint16          // Client-advertised EDNS UDP payload size (RFC 6891)
}

type EDNS0Option struct {
	Code uint16
	Data []byte
}

// coFlagBit is the Compact Answers OK flag (RFC 9824): bit 14 of the OPT
// record's TTL field, next to DO at bit 15.
const coFlagBit = uint32(1 << 14)

// SetCO sets the Compact Answers OK flag on the OPT record m already carries.
// A message without an OPT is left alone: the flag lives in the OPT, and a
// plain-DNS query gets a plain-DNS reply.
//
// This is the bit-setter and nothing more; WHEN to set it is the responder's
// decision. The flag is not copied from the query the way DO is
// (EnsureResponseOPT), because it is not an echo of a capability the client
// announced -- RFC 9824 section 5.1 defines it on a response as the RESPONDER
// saying it implements the scheme: "an authoritative server implementing both
// Compact Denial of Existence and this signaling scheme will set the Compact
// Answers OK EDNS header flag and, for nonexistent names, will additionally
// set the response code field to NXDOMAIN". Two acts, and this is only the
// first. tdns sets it on every response to a query that carried CO; see
// QueryResponder and (*imr.Imr).Responder.
func SetCO(m *dns.Msg) {
	if m == nil {
		return
	}
	if opt := m.IsEdns0(); opt != nil {
		opt.Hdr.Ttl |= coFlagBit
	}
}

// HasCO reports whether m carries an OPT with the Compact Answers OK flag.
func HasCO(m *dns.Msg) bool {
	if m == nil {
		return false
	}
	opt := m.IsEdns0()
	return opt != nil && (opt.Hdr.Ttl&coFlagBit) != 0
}

func ExtractFlagsAndEDNS0Options(r *dns.Msg) (*MsgOptions, error) {
	msgoptions := &MsgOptions{}
	msgoptions.CD = r.MsgHdr.CheckingDisabled
	msgoptions.RD = r.MsgHdr.RecursionDesired

	opt := r.IsEdns0()
	if opt == nil {
		msgoptions.UDPSize = dns.MinMsgSize
		return msgoptions, nil
	}

	msgoptions.UDPSize = RequestUDPSize(r)

	// Extract DO bit (DNSSEC OK) - bit 15
	msgoptions.DO = opt.Do()

	// Extract CO bit (Compact Ok) - bit 14 (RFC 9824)
	msgoptions.CO = (opt.Hdr.Ttl & coFlagBit) != 0

	// PRIVACY option: one octet, 0 = no opinion, 1 = opportunistic, 2 = strict.
	// Presence is recorded separately from the level, because a response only
	// carries the privacy status back to a client that asked -- and "asked for
	// nothing" is still asking. Extracted here rather than in the loop below
	// because ExtractPrivacyLevel does its own scan: it has to skip a
	// malformed option to reach a well-formed one behind it.
	msgoptions.Privacy, msgoptions.HasPrivacy = ExtractPrivacyLevel(opt)

	// Loop once through all EDNS0 options and extract them based on their code
	for _, option := range opt.Option {
		// The Report-Channel option comes off the wire as the fork's
		// *dns.EDNS0_REPORTING, not as an EDNS0_LOCAL; erOptionDomain reads
		// both forms (see ExtractEdns0EROption).
		if !msgoptions.HasEROption {
			if domain, ok := erOptionDomain(option); ok {
				msgoptions.ErAgentDomain = domain
				msgoptions.HasEROption = true
				continue
			}
		}
		if localOpt, ok := option.(*dns.EDNS0_LOCAL); ok {
			switch localOpt.Code {
			case EDNS0_OOTS_OPTION_CODE:
				// -03: OPTION-LENGTH MUST be 0; presence alone is opt-in.
				msgoptions.OotsOptIn = true
			case EDNS0_KEYSTATE_OPTION_CODE:
				// Extract KeyState option
				keystate, err := ParseKeyStateOption(localOpt)
				if err == nil {
					msgoptions.KeyState = keystate
				}
			}
		}
	}

	return msgoptions, nil
}

// RequestUDPSize returns the EDNS UDP payload size advertised in r. Per RFC
// 6891: no OPT ⇒ 512; OPT UDP size < 512 ⇒ treat as 512.
func RequestUDPSize(r *dns.Msg) uint16 {
	if r == nil {
		return dns.MinMsgSize
	}
	opt := r.IsEdns0()
	if opt == nil {
		return dns.MinMsgSize
	}
	size := opt.UDPSize()
	if size < dns.MinMsgSize {
		return dns.MinMsgSize
	}
	return size
}

// EnsureResponseOPT makes the response m carry an EDNS(0) OPT record whenever
// the query r carried one. RFC 6891 §6.1.1 requires a compliant responder to
// include an OPT in the response to any request that carried an OPT; omitting
// it can make a strict resolver downgrade to plain DNS (dropping the DO bit and
// breaking DNSSEC validation). The OPT advertises version 0 and udpsize (the
// server's own reassembly capacity) and copies the DO bit from the query, as
// mandated by RFC 3225 §3.
//
// It is deliberately a no-op in two cases:
//   - the query carried no OPT: a plain-DNS query gets a plain-DNS reply; and
//   - m already carries an OPT: the EDE / KeyState paths build their own OPT,
//     and a second SetEdns0 would append a duplicate OPT to the Additional
//     section.
//
// The OPT is attached with an empty option list, leaving room for EDE (or any
// other option) to be appended later on error paths (AttachEDEToResponse finds
// and reuses this OPT rather than creating a second one).
func EnsureResponseOPT(m, r *dns.Msg, udpsize uint16) {
	if m == nil || r == nil {
		return
	}
	reqOpt := r.IsEdns0()
	if reqOpt == nil {
		return
	}
	if m.IsEdns0() != nil {
		return
	}
	m.SetEdns0(udpsize, reqOpt.Do())
}

// EDNSVersion is the highest EDNS version tdns implements. Version 0 is the
// only one RFC 6891 defines.
const EDNSVersion = 0

// BadVersResponse returns the response RFC 6891 §6.1.3 requires to a request
// whose OPT carries an EDNS version above EDNSVersion: "If a responder does
// not implement the VERSION level of the request, then it MUST respond with
// RCODE=BADVERS". It returns nil for any other request (no OPT, or version
// 0), which the caller answers as usual.
//
// The response is the question and an OPT, nothing else. BADVERS is the
// extended RCODE 16: its upper eight bits travel in the OPT, which is why
// the OPT is always there. The OPT is version 0, the version tdns speaks,
// advertises udpsize, and copies the DO bit from the request (RFC 3225 §3),
// as EnsureResponseOPT does. No other EDNS flag and no option of the request
// is copied: they belong to a version this responder does not implement.
func BadVersResponse(r *dns.Msg, udpsize uint16) *dns.Msg {
	if r == nil {
		return nil
	}
	reqOpt := r.IsEdns0()
	if reqOpt == nil || reqOpt.Version() <= EDNSVersion {
		return nil
	}
	m := new(dns.Msg)
	m.SetRcode(r, dns.RcodeBadVers)
	m.SetEdns0(udpsize, reqOpt.Do())
	return m
}
