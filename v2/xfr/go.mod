module github.com/johanix/tdns/v2/xfr

go 1.27

replace (
	github.com/johanix/tdns/v2/core => ../core
	github.com/johanix/tdns/v2/edns0 => ../edns0
)

require (
	github.com/johanix/tdns/v2/core v0.0.0-00010101000000-000000000000
	github.com/johanix/tdns/v2/edns0 v0.0.0-00010101000000-000000000000
	github.com/miekg/dns v1.1.70
)

require (
	github.com/quic-go/quic-go v0.59.1 // indirect
	golang.org/x/crypto v0.52.0 // indirect
	golang.org/x/mod v0.35.0 // indirect
	golang.org/x/net v0.55.0 // indirect
	golang.org/x/sync v0.20.0 // indirect
	golang.org/x/sys v0.45.0 // indirect
	golang.org/x/tools v0.44.0 // indirect
)

// The fork every module that requires miekg/dns carries (see ../go.mod).
replace github.com/miekg/dns => github.com/johanix/dns v1.1.72-johanix.6
