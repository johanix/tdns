/*
 * Copyright (c) 2024 Johan Stenstam, johani@johani.org
 */

package main

import (
	"context"
	"fmt"
	"os"

	"github.com/johanix/tdns/v2/dog"

	"github.com/spf13/cobra"
)

var short bool

var port = "53"

var cfgFile string
var trustAnchorFile string // -k / --trust-anchor
var tsigKeyFlag string     // -y / --tsig : [algorithm:]name:secret (dig-compatible)
var verbose, debug bool    // -v, -d
var showVersion bool       // --version : print version + supported algorithms, then exit
var ipv4Only bool          // -4 : use IPv4 only (dig-compatible)
var ipv6Only bool          // -6 : use IPv6 only (dig-compatible)
var reverseAddrs []string  // -x : reverse lookup of an address (dig-compatible), repeatable

var rootCmd = &cobra.Command{
	Use:   "dog",
	Short: "CLI utility used to issue DNS queries and present the result",
	Long: `dog issues DNS queries and presents the result. The CLI is as close to
dig's as possible; arguments are case-insensitive and may appear in any order.

  dog [-4 | -6] [@server] [name | -x addr] [type] [+option ...]

@server takes @host, @host:port, @[ipv6], @[ipv6]:port, or a URL form that
selects the transport directly: dns:// udp:// tcp:// tls:// dot:// https://
doh:// quic:// doq://. udp:// is dns://, UDP with a TCP retry after truncation:
the oots tokens udp and tcp name the two cleartext transports. Queries are
always class IN.

A DoH query is POSTed to the path of an https:// or doh:// URL:
@https://doh.example/u/abc123 goes to /u/abc123, and no path (or just /)
goes to /dns-query. The question itself always goes in the POST body. A
?query on the URL is sent as typed, for a server that wants parameters.

Reverse lookups:
  -x addr, --reverse addr ask for the PTR record of an address, as dig -x:
                          192.0.2.1 becomes 1.2.0.192.in-addr.arpa., and an
                          IPv6 address its nibble name under ip6.arpa. A type
                          given as well replaces PTR. Fewer than four IPv4
                          octets name the reverse zone: -x 192.0.2 SOA.
                          Repeatable; the -x queries are sent first.

Query:
  +opcode=QUERY|NOTIFY|UPDATE
                          set the opcode (numeric 0/4/5 also accepted)
  +recurse, +rec, +rdflag set the RD (Recursion Desired) bit (the default)
  +norecurse, +norec, +nordflag
                          clear it: ask a cache or an authoritative server a
                          non-recursive question

DNSSEC and EDNS flags:
  +dnssec, +do            set the DO (DNSSEC OK) bit
  +cd                     set the CD (Checking Disabled) bit
  +adflag, +ad            set the AD bit on the outgoing query
  +noadflag, +noad        clear it (the default)
  +compact, +co           set the CO bit (RFC 9824 compact denial of existence)
  +deleg, +de             set the DE (Delegation Extension) bit
  +bufsize=N, +bufsiz=N   EDNS(0) UDP payload size (default 4096, floor 512)
  +oots, +oots=opt_in     EDNS(0) transport-signaling option. Presence-only in
                          the -03 draft: there is no opt-out value, and
                          +oots=opt_out is rejected
  +er=<agent.domain>      EDNS(0) Error Reporting (RFC 9567)
  +privacy, +pr[=strict|opportunistic|none]
                          PRIVACY EDNS(0) option; bare +pr is strict

Transport:
  +tcp                    force Do53 over TCP
  +tls, +dot              DoT (default port 853)
  +https, +doh            DoH (default port 443, path /dns-query)
  +h3                     DoH over HTTP/3: QUIC, on UDP at the DoH port
  +quic, +doq             DoQ (default port 853)

Address family:
  -4, --ipv4              use IPv4 only: a server name is resolved to its A
                          records only, and with no @server the first IPv4
                          nameserver in /etc/resolv.conf is used
  -6, --ipv6              the same for IPv6 and AAAA
                          Both at once is an error, as in dig. An @server that
                          is an address of the other family is refused. Holds
                          for every transport, zone transfers, +sigchase,
                          +tlsa and +showpin.

Timeouts and retries:
  +time=T, +timeout=T     per-attempt timeout in seconds (below 1 becomes 1,
                          above 65535 is refused, as in dig)
  +tries=A                total attempts, default 1 (dig's default is 3)
  +retry=T                retries after the first, i.e. tries = T+1
                          Only a transport failure is retried; a response that
                          came back is an answer.

Server certificate (encrypted transports only):
  +cert=<file>, +key=<file>
                          present a client certificate (XoT / mutual DoT)
  +cafile=<file>          verify the server cert against a PEM CA bundle
  +pin=<spki-b64>         verify the server cert by SPKI pin (repeatable)
  +tlsa                   DANE-verify against _port._tcp.<server>
  +showpin                print the server cert's SPKI pin and exit

Zone transfers:
  AXFR, IXFR=<serial>     as the query type; both run over Do53-TCP and DoT
  +zonemd, +zmd           after an AXFR, verify the apex ZONEMD (RFC 8976);
                          exits non-zero if it does not verify
  +ignoreserial, +ignser  with +zonemd, digest against the serial each ZONEMD
                          names rather than the SOA's

DNSSEC chain validation:
  +sigchase, +sigcha, +sc walk and validate the chain, per-link verdict;
                          asks with DO and CD set, follows CNAMEs, and
                          names the trust anchor it used (-k)
  +algchase, +algcha, +ac as +sigchase, naming each algorithm number

Transport discovery:
  +discover               ask @server which transports it offers and print
                          what it finds: a resolver through _dns.resolver.arpa
                          SVCB (RFC 9462), an auth server through the oots
                          signal at _dns.<name>, or given as an address, at
                          _dns.authoritative.arpa; the RA bit and the data
                          tell which. With a query, send it over the
                          encrypted endpoint with the largest share
  +discover=udp|dot|doq|doh|h3
                          the same, but send the query over that transport:
                          doh is DoH over HTTP/2, h3 DoH over HTTP/3, at an
                          endpoint that offers h3
  +discover=list          ask @server only, and list what it says about
                          itself, with its records; send no query. No PTR,
                          no system resolver, no verdict handshakes
  +ddrstrict              with +discover, refuse a resolver's endpoints that
                          are neither verified nor opportunistic (RFC 9462);
                          +cafile= gives the verdict its roots, and without
                          +ddrstrict it refuses nothing

Output:
  +short                  print only the answer RDATA (same as --short)
  +multi                  multi-line RR output
  +width=N                right margin for +multi

Anything else is rejected. A truncated UDP response is retried over TCP.
See guide/app-dog.md for the long form.
	`,

	Run: func(cmd *cobra.Command, args []string) {
		if showVersion {
			printVersion(os.Stdout)
			return
		}

		req := dog.Request{
			Args:            args,
			Reverse:         reverseAddrs,
			Short:           short,
			IPv4Only:        ipv4Only,
			IPv6Only:        ipv6Only,
			TrustAnchorFile: trustAnchorFile,
			TsigKey:         tsigKeyFlag,
			Verbose:         verbose,
			Debug:           debug,
		}
		if cmd.Flags().Changed("port") {
			req.Port = port
		}
		if _, err := req.Run(cmd.Context(), os.Stdout, os.Stderr); err != nil {
			os.Exit(1)
		}
	},
}

// Execute adds all child commands to the root command and sets flags appropriately.
// This is called by main.main(). It only needs to happen once to the rootCmd.
func Execute() {
	if err := rootCmd.Execute(); err != nil {
		fmt.Println(err)
		os.Exit(1)
	}
}

// ExecuteContext adds all child commands to the root command and sets flags appropriately.
// This is called by main.main() with a context for signal handling.
func ExecuteContext(ctx context.Context) {
	if err := rootCmd.ExecuteContext(ctx); err != nil {
		fmt.Println(err)
		os.Exit(1)
	}
}

func init() {
	//	rootCmd.AddCommand(cli.VersionCmd)

	rootCmd.PersistentFlags().BoolVarP(&verbose, "verbose", "v", false, "Verbose mode")
	rootCmd.PersistentFlags().BoolVarP(&debug, "debug", "d", false, "Debugging output")
	rootCmd.PersistentFlags().BoolVar(&showVersion, "version", false, "print version and supported algorithms, then exit")
	rootCmd.PersistentFlags().BoolVarP(&short, "short", "", false, "Only list RRs that are part of the Answer section")
	rootCmd.PersistentFlags().StringVarP(&port, "port", "p", "53", "Port to send DNS query to")
	rootCmd.PersistentFlags().StringVarP(&trustAnchorFile, "trust-anchor", "k", "", "Path to DNSSEC trust anchor file (zone-file format DS or DNSKEY records). Used by +sigchase, which prints the source it used. Default: read from "+dog.DefaultImrCfgFile+" or fall back to compiled-in root KSK DS records.")
	rootCmd.PersistentFlags().StringVarP(&tsigKeyFlag, "tsig", "y", "", "TSIG-sign the query. Format [algorithm:]name:secret (dig-compatible); algorithm defaults to hmac-sha256. Do53/Do53-TCP/DoT only.")
	rootCmd.PersistentFlags().BoolVarP(&ipv4Only, "ipv4", "4", false, "Use IPv4 only (dig-compatible); cannot be combined with -6")
	rootCmd.PersistentFlags().BoolVarP(&ipv6Only, "ipv6", "6", false, "Use IPv6 only (dig-compatible); cannot be combined with -4")
	rootCmd.PersistentFlags().StringArrayVarP(&reverseAddrs, "reverse", "x", nil, "Reverse lookup (dig-compatible): ask for the PTR record of an IPv4 or IPv6 address. Repeatable.")
}
