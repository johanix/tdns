module github.com/johanix/tdns/v2/core

go 1.26.0

require (
	github.com/cloudflare/circl v1.6.3
	github.com/miekg/dns v1.1.68
	github.com/quic-go/quic-go v0.67.0
)

require (
	github.com/quic-go/qpack v0.6.0 // indirect
	golang.org/x/crypto v0.60.0 // indirect
	golang.org/x/mod v0.42.0 // indirect
	golang.org/x/net v0.64.0 // indirect
	golang.org/x/sync v0.25.0 // indirect
	golang.org/x/sys v0.50.0 // indirect
	golang.org/x/text v0.44.0 // indirect
	golang.org/x/tools v0.52.0 // indirect
)

replace github.com/miekg/dns => github.com/johanix/dns v1.1.72-johanix.6
