module github.com/johanix/tdns/v2

go 1.25.2

replace (
	github.com/johanix/tdns/v2/algorithms => ./algorithms
	github.com/johanix/tdns/v2/cache => ./cache
	github.com/johanix/tdns/v2/core => ./core
	github.com/johanix/tdns/v2/edns0 => ./edns0
	github.com/johanix/tdns/v2/imr => ./imr
)

require (
	github.com/cloudflare/circl v1.6.3
	github.com/go-playground/validator/v10 v10.22.1
	github.com/gookit/goutil v0.6.15
	github.com/gorilla/mux v1.8.1
	github.com/johanix/dnssec-algorithms v0.0.0-20261111143226-7198849ded4b
	github.com/johanix/tdns/v2/algorithms v0.0.0-00010101000000-000000000000
	github.com/johanix/tdns/v2/cache v0.0.0-00010101000000-000000000000
	github.com/johanix/tdns/v2/core v0.0.0-00010101000000-000000000000
	github.com/johanix/tdns/v2/edns0 v0.0.0-00010101000000-000000000000
	github.com/johanix/tdns/v2/imr v0.0.0-00010101000000-000000000000
	github.com/mattn/go-sqlite3 v1.14.52
	github.com/miekg/dns v1.1.70
	github.com/mitchellh/mapstructure v1.5.0
	github.com/quic-go/quic-go v0.59.1
	github.com/spf13/pflag v1.0.6
	github.com/spf13/viper v1.16.0
	gopkg.in/natefinch/lumberjack.v2 v2.0.0
	gopkg.in/yaml.v3 v3.0.1
)

require (
	github.com/fsnotify/fsnotify v1.6.0 // indirect
	github.com/gabriel-vasile/mimetype v1.4.3 // indirect
	github.com/go-playground/locales v0.14.1 // indirect
	github.com/go-playground/universal-translator v0.18.1 // indirect
	github.com/gookit/color v1.5.4 // indirect
	github.com/hashicorp/hcl v1.0.0 // indirect
	github.com/leodido/go-urn v1.4.0 // indirect
	github.com/magiconair/properties v1.8.7 // indirect
	github.com/pelletier/go-toml/v2 v2.0.8 // indirect
	github.com/spf13/afero v1.9.5 // indirect
	github.com/spf13/cast v1.5.1 // indirect
	github.com/spf13/jwalterweatherman v1.1.0 // indirect
	github.com/subosito/gotenv v1.4.2 // indirect
	github.com/xo/terminfo v0.0.0-20220910002029-abceb7e1c41e // indirect
	golang.org/x/crypto v0.52.0 // indirect
	golang.org/x/exp v0.0.0-20240506185415-9bf2ced13842 // indirect
	golang.org/x/mod v0.35.0 // indirect
	golang.org/x/net v0.55.0 // indirect
	golang.org/x/sync v0.20.0 // indirect
	golang.org/x/sys v0.45.0 // indirect
	golang.org/x/text v0.37.0 // indirect
	golang.org/x/tools v0.44.0 // indirect
	gopkg.in/ini.v1 v1.67.0 // indirect
	gopkg.in/yaml.v2 v2.4.0 // indirect
)

// Pinned at johanix/dns commit 868eeca2 (v1.1.72-johanix.6 plus SIG(0)
// SignResponse/VerifyResponse), by pseudo-version until it is tagged
// v1.1.72-johanix.7. The fork provides the pluggable
// Algorithm interface and the registered oots SvcParamKey (12) /
// dns.SVCBOots. The algorithms it does not implement are registered
// through that interface: ED448 and ML-DSA-44 by v2/algorithms in every
// binary, the rest by each binary's generated registration code.
// .3 over .2: KeyTag() (and ToDS() through it) no longer panics on an
// RSAMD5 DNSKEY whose public key is shorter than 3 bytes; it returns 0.
// .4 over .3: a parse error from a private RR type's Parse (and from
// IPSECKEY, AMTRELAY, APL and SVCB values) keeps its reason through the
// zone parser instead of reading `dns: : "\n" at line: ...`; errors.Is
// reaches it.
// .5 over .4: the server hands a handler a SIG(0)-signed request as
// received (dns.RawRequester), so SIG(0) is verified over the bytes the
// sender signed, not over a re-pack (tdns #1028).
// .6 over .5: the oots codec is lossless. It keeps every entry, known
// token or not, and the weight octet as received (0-255, on the wire and
// in zone text), so a node that re-packs
// a _dns SVCB serves the bytes it was signed as; ignoring other tokens and
// clamping weights are svcbOotsToRawMap's job (tdns #1043, section 8).
// 868eeca2 over .6: (*SIG).SignResponse and (*SIG).VerifyResponse sign
// and verify a SIG(0) response over the request as well (RFC 2931
// §3.1), which the UPDATE Receiver's response signatures need
// (draft-ietf-dnsop-delegation-mgmt-via-ddns-03 §"Mutual
// Authentication").
// Every module that requires miekg/dns carries this same replace, which
// TestEveryLiveModuleUsesTheDNSFork (v2) checks.
replace github.com/miekg/dns => github.com/johanix/dns v1.1.72-johanix.6.0.20261210064518-868eeca28b64
