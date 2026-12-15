/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package keylifecycle

import tdns "github.com/johanix/tdns/v2"

// The subsystems this package logs under; tdns.Logger shares each one's level
// with tdns's own logger of the same name.
var (
	lgSigner   = tdns.Logger("signer")
	lgRollover = tdns.Logger("rollover")
	lgApi      = tdns.Logger("api")
	lgDns      = tdns.Logger("dns")
)
