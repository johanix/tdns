module github.com/johanix/tdns/v2/algorithms

go 1.26.0

require (
	github.com/cloudflare/circl v1.6.3
	github.com/johanix/dnssec-algorithms v0.0.0-20261111143226-7198849ded4b
	github.com/miekg/dns v1.1.70
)

require (
	golang.org/x/crypto v0.62.0 // indirect
	golang.org/x/mod v0.34.0 // indirect
	golang.org/x/net v0.65.0 // indirect
	golang.org/x/sync v0.20.0 // indirect
	golang.org/x/sys v0.51.0 // indirect
	golang.org/x/tools v0.43.0 // indirect
)

replace github.com/miekg/dns => github.com/johanix/dns v1.1.72-johanix.6
