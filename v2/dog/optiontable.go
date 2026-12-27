/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package dog

import (
	"slices"
	"strings"
)

// Option is one of dog's +options, for a program that offers them as buttons
// or decides which it lets through.
type Option struct {
	Name    string   `json:"name"`              // "+dnssec"
	Aliases []string `json:"aliases,omitempty"` // the other spellings: "+do"
	// Value is what follows the "=", "" for an option that takes none, and
	// in brackets if it may be left out. Fixed values are listed: "a|b".
	Value string `json:"value,omitempty"`
	Label string `json:"label"` // what a button says
	Help  string `json:"help"`
}

// Options are all the +options dog takes. ProcessOptions refuses what is not
// here.
var Options = []Option{
	{Name: "+dnssec", Aliases: []string{"+do"}, Label: "DNSSEC", Help: "Ask for DNSSEC records (the DO bit)"},
	{Name: "+cd", Label: "Checking disabled", Help: "Ask the resolver not to validate (the CD bit)"},
	{Name: "+adflag", Aliases: []string{"+ad"}, Label: "AD flag", Help: "Set the AD bit in the query"},
	{Name: "+noadflag", Aliases: []string{"+noad"}, Label: "No AD flag", Help: "Clear the AD bit in the query (the default)"},
	{Name: "+recurse", Aliases: []string{"+rec", "+rdflag"}, Label: "Recursion", Help: "Ask for recursion (the default)"},
	{Name: "+norecurse", Aliases: []string{"+norec", "+nordflag"}, Label: "No recursion", Help: "Ask only for what the server has"},
	{Name: "+compact", Aliases: []string{"+co"}, Label: "Compact denial", Help: "Set the CO bit (RFC 9824)"},
	{Name: "+deleg", Aliases: []string{"+de"}, Label: "DELEG", Help: "Set the DE bit"},
	{Name: "+bufsize", Aliases: []string{"+bufsiz"}, Value: "N", Label: "Buffer size", Help: "EDNS(0) UDP payload size"},
	{Name: "+oots", Value: "[opt_in]", Label: "OOTS", Help: "Ask which transports the server offers"},
	{Name: "+er", Value: "agent.domain", Label: "Error reporting", Help: "EDNS(0) error reporting (RFC 9567)"},
	{Name: "+privacy", Aliases: []string{"+pr"}, Value: "[strict|opportunistic|none]", Label: "Privacy", Help: "Ask the resolver to use encrypted transports"},
	{Name: "+opcode", Value: "QUERY|NOTIFY|UPDATE", Label: "Opcode", Help: "The kind of message to send"},

	{Name: "+tcp", Label: "TCP", Help: "DNS over TCP"},
	{Name: "+dot", Aliases: []string{"+tls"}, Label: "DoT", Help: "DNS over TLS"},
	{Name: "+doh", Aliases: []string{"+https"}, Label: "DoH", Help: "DNS over HTTPS"},
	{Name: "+h3", Label: "H3", Help: "DNS over HTTPS, over HTTP/3"},
	{Name: "+doq", Aliases: []string{"+quic"}, Label: "DoQ", Help: "DNS over QUIC"},
	{Name: "+discover", Value: "[udp|dot|doq|doh|h3|list]", Label: "Auto", Help: "Ask the server which transports it offers, and use the best"},
	{Name: "+ddrstrict", Label: "Strict discovery", Help: "Refuse a resolver's endpoints that are neither verified nor opportunistic (RFC 9462)"},

	{Name: "+time", Aliases: []string{"+timeout"}, Value: "seconds", Label: "Timeout", Help: "How long to wait for each attempt"},
	{Name: "+tries", Value: "N", Label: "Attempts", Help: "How many times to ask"},
	{Name: "+retry", Value: "N", Label: "Retries", Help: "How many times to ask again"},

	{Name: "+cert", Value: "file", Label: "Client certificate", Help: "Present this certificate"},
	{Name: "+key", Value: "file", Label: "Client key", Help: "The key of the client certificate"},
	{Name: "+cafile", Value: "file", Label: "CA file", Help: "Verify the server's certificate against these CAs"},
	{Name: "+pin", Value: "digest", Label: "Pin", Help: "Verify the server's certificate by its SPKI pin"},
	{Name: "+tlsa", Label: "TLSA", Help: "Verify the server's certificate by its TLSA record"},
	{Name: "+showpin", Label: "Show pin", Help: "Print the pin of the server's certificate"},

	{Name: "+zonemd", Aliases: []string{"+zmd"}, Label: "ZONEMD", Help: "Verify the digest of a transferred zone"},
	{Name: "+ignoreserial", Aliases: []string{"+ignser"}, Label: "Ignore serial", Help: "Verify the ZONEMD for the serial it names"},
	{Name: "+sigchase", Aliases: []string{"+sigcha", "+sc"}, Label: "Chase", Help: "Validate the DNSSEC chain from the root down"},
	{Name: "+algchase", Aliases: []string{"+algcha", "+ac"}, Label: "Chase, algorithms", Help: "As Chase, naming the algorithms"},

	{Name: "+short", Label: "Short", Help: "Print only the data of the answer"},
	{Name: "+multi", Label: "Multi-line", Help: "Print long records on several lines"},
	{Name: "+width", Value: "N", Label: "Width", Help: "The right margin of multi-line output"},
}

// Rule is a combination of options dog refuses. The names are those in Options, and -4 and -6; no transport
// option is plain DNS over UDP. A transport that the server's URL chose counts
// as its option: "+pin" is allowed with @https://..., as Command.Transport is
// DoH.
type Rule struct {
	Option string   `json:"option"`
	Not    []string `json:"not,omitempty"`   // refused beside any of these
	Needs  []string `json:"needs,omitempty"` // refused without one of these
	Why    string   `json:"why"`
}

var encryptedOptions = []string{"+dot", "+doh", "+h3", "+doq"}

const (
	whyPicks  = "+discover chooses the transport by itself."
	whyPlain  = "A certificate can only be used over an encrypted transport."
	whyOneWay = "Only one way to verify the server's certificate can be used at a time."
	whyOne    = "Only one transport can be used at a time."
)

// Rules are the combinations of options that dog refuses whatever the server
// and the name. Run is what enforces them.
var Rules = []Rule{
	{Option: "+discover", Not: append([]string{"+tcp"}, encryptedOptions...), Why: whyPicks},
	{Option: "+discover", Not: []string{"+pin"}, Why: "+discover has its own way to verify what it finds."},
	{Option: "+discover", Not: []string{"+sigchase", "+algchase"}, Why: "+discover cannot be combined with a chase."},
	{Option: "+discover", Not: []string{"+showpin"}, Why: "+discover cannot be combined with +showpin."},
	{Option: "+ddrstrict", Needs: []string{"+discover"}, Why: "+ddrstrict is about what +discover finds."},
	{Option: "+ddrstrict", Not: []string{"+tlsa"}, Why: "+tlsa refuses what the TLSA record does not verify."},
	{Option: "+tcp", Not: encryptedOptions, Why: whyOne},
	{Option: "+dot", Not: []string{"+doh", "+h3", "+doq"}, Why: whyOne},
	{Option: "+doq", Not: []string{"+doh", "+h3"}, Why: whyOne},
	{Option: "+pin", Needs: encryptedOptions, Why: whyPlain},
	{Option: "+tlsa", Needs: append([]string{"+discover"}, encryptedOptions...), Why: whyPlain},
	{Option: "+cafile", Needs: append([]string{"+discover"}, encryptedOptions...), Why: whyPlain},
	{Option: "+cert", Needs: append([]string{"+discover"}, encryptedOptions...), Why: whyPlain},
	{Option: "+cert", Needs: []string{"+key"}, Why: "A client certificate needs its key."},
	{Option: "+key", Needs: []string{"+cert"}, Why: "A client key needs its certificate."},
	{Option: "+pin", Not: []string{"+tlsa", "+cafile"}, Why: whyOneWay},
	{Option: "+tlsa", Not: []string{"+cafile"}, Why: whyOneWay},
	{Option: "-4", Not: []string{"-6"}, Why: "Only one address family can be asked for."},
}

// GivenOption is a +option as a command line has it, under its Name in
// Options.
type GivenOption struct {
	Name  string `json:"name"`
	Value string `json:"value,omitempty"`
}

// givenOption finds arg, a +option, in Options.
func givenOption(arg string) (GivenOption, bool) {
	name, value, _ := strings.Cut(arg, "=")
	name = strings.ToLower(name)
	for _, o := range Options {
		if o.Name == name || slices.Contains(o.Aliases, name) {
			return GivenOption{o.Name, value}, true
		}
	}
	return GivenOption{}, false
}
