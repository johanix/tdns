/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package dog

import (
	"errors"
	"io"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/miekg/dns"
	"github.com/spf13/pflag"
)

// Command is what a dog command line says. Nothing in it has been tried: Run
// refuses combinations that Parse lets through.
type Command struct {
	Request Request

	Server    string // the host, "" if none was given
	Port      string // "" for the default of the transport
	Path      string // of an https:// or doh:// server
	Transport string // Do53, Do53-TCP, DoT, DoH or DoQ

	Names   []string // every name, as given; the -x ones are in Request.Reverse
	Type    uint16   // 0 if none was given
	Serial  uint32   // of an IXFR
	Queries []Query  // what the names and the -x ask, one each

	Options []GivenOption // every +option, in order
	Tries   int           // what +tries and +retry come to: 1 without them
	Timeout time.Duration // 0 without +time

	options     map[string]string // what the options say to Run
	serialGiven bool
}

// AddFlags defines dog's flags, -x to -d, in fs. They are read into rq.
func (rq *Request) AddFlags(fs *pflag.FlagSet) {
	fs.BoolVarP(&rq.Verbose, "verbose", "v", false, "Verbose mode")
	fs.BoolVarP(&rq.Debug, "debug", "d", false, "Debugging output")
	fs.BoolVar(&rq.Short, "short", false, "Only list RRs that are part of the Answer section")
	fs.StringVarP(&rq.Port, "port", "p", "", "Port to send DNS query to (default that of the transport)")
	fs.StringVarP(&rq.TrustAnchorFile, "trust-anchor", "k", "", "Path to DNSSEC trust anchor file (zone-file format DS or DNSKEY records). Used by +sigchase, which prints the source it used. Default: read from "+DefaultImrCfgFile+" or fall back to compiled-in root KSK DS records.")
	fs.StringVarP(&rq.TsigKey, "tsig", "y", "", "TSIG-sign the query. Format [algorithm:]name:secret (dig-compatible); algorithm defaults to hmac-sha256. Do53/Do53-TCP/DoT only.")
	fs.BoolVarP(&rq.IPv4Only, "ipv4", "4", false, "Use IPv4 only (dig-compatible); cannot be combined with -6")
	fs.BoolVarP(&rq.IPv6Only, "ipv6", "6", false, "Use IPv6 only (dig-compatible); cannot be combined with -4")
	fs.StringArrayVarP(&rq.Reverse, "reverse", "x", nil, "Reverse lookup (dig-compatible): ask for the PTR record of an IPv4 or IPv6 address. Repeatable.")
}

// ParseLine reads a command line as it is typed or pasted, with or without
// "dog" or "dig" in front. The words are what is between the spaces; there is
// no shell, so quotes are refused rather than taken as part of a name.
func ParseLine(line string) (*Command, error) {
	if strings.ContainsAny(line, "'\"`") {
		return nil, errors.New("leave out the quotes")
	}
	words := strings.Fields(line)
	if len(words) > 0 && (strings.EqualFold(words[0], "dog") || strings.EqualFold(words[0], "dig")) {
		words = words[1:]
	}
	var rq Request
	fs := pflag.NewFlagSet("dog", pflag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.Usage = func() {}
	rq.AddFlags(fs)
	if err := fs.Parse(words); err != nil {
		return nil, err
	}
	rq.Args = fs.Args()
	return rq.Parse()
}

// argError is an error in an @server or a +option.
type argError struct{ error }

// Parse reads the request's Args. Run does the same first.
func (rq Request) Parse() (*Command, error) {
	c := &Command{Request: rq, options: map[string]string{}}
	var err error
	for _, arg := range rq.Args {
		if strings.HasPrefix(arg, "@") || strings.Contains(arg, "://") {
			if c.options, err = ParseServer(strings.TrimPrefix(arg, "@"), c.options); err != nil {
				return nil, argError{err}
			}
			continue
		}

		ucarg := strings.ToUpper(arg)
		if t, exist := dns.StringToType[ucarg]; exist {
			c.Type = t
			continue
		}

		if serialstr, ok := strings.CutPrefix(ucarg, "IXFR="); ok {
			n, err := strconv.Atoi(serialstr)
			if err != nil {
				return nil, err
			}
			c.Serial, c.serialGiven = uint32(n), true
			c.Type = dns.TypeIXFR
			continue
		}

		if strings.HasPrefix(ucarg, "+") {
			if c.options, err = ProcessOptions(c.options, ucarg, arg); err != nil {
				return nil, argError{err}
			}
			// In the table: ProcessOptions refuses what is not.
			o, _ := givenOption(arg)
			c.Options = append(c.Options, o)
			continue
		}

		c.Names = append(c.Names, arg)
	}

	// -x names first, then the names given as they are. Each one keeps
	// the type given on the command line, or defaults by kind.
	if c.Queries, err = buildQueries(rq.Reverse, c.Names, c.Type); err != nil {
		return nil, err
	}
	if c.options["transport"] == "" {
		c.options["transport"] = "Do53"
	}
	if rq.Port != "" {
		c.options["port"] = rq.Port
	}
	c.Server, c.Port, c.Path = c.options["server"], c.options["port"], c.options["path"]
	c.Transport = c.options["transport"]
	c.Tries = triesFrom(c.options)
	if n, err := strconv.Atoi(c.options["timeout"]); err == nil {
		c.Timeout = time.Duration(n) * time.Second
	}
	return c, nil
}

// TypeNames are the record types a query can ask for, by name.
func TypeNames() []string {
	names := make([]string, 0, len(dns.StringToType))
	for name, t := range dns.StringToType {
		if t != dns.TypeNone && t != dns.TypeReserved && t != dns.TypeOPT && t != dns.TypeTSIG {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	return names
}
