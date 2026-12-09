/*
 * Copyright (c) 2024 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package imr

type Option uint8

const (
	OptRevalidateNS Option = iota + 1
	OptQueryForTransport
	OptAlwaysQueryForTransport
	OptTransportSignalType
	OptQueryForTransportTLSA
	OptUseTransportSignals
	OptAllowLoopbackNameservers
	OptQnameMinimisation
	// OptPreferDoHH3 is the preference for HTTP/3 when a server offers DoH
	// over both h2 and h3 (the DoH design of 2026-12-09, R9 and Q5). On
	// unless set to "false": then h2 is used wherever it is offered, and h3
	// only for a server that offers DoH over h3 alone.
	OptPreferDoHH3
)
