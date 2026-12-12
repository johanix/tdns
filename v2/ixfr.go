/*
 * Copyright (c) 2026 Johan Stenstam, johani@johani.org
 */
package tdns

// Outbound IXFR (RFC 1995): the delta history and the incremental serving are
// in v2/xfr (see xfr/ixfr.go for the invariants). updateIxfrChainLocked and
// ZoneTransferOut in xfr_zone.go are tdns's side of it.

// ixfrBudget returns the effective retention budget for the zone:
// 0/unset => default; negative => retention disabled.
func (zd *ZoneData) ixfrBudget() int {
	if zd.ixfrChainMaxBytes == 0 {
		return DefaultIxfrChainMaxBytes
	}
	return zd.ixfrChainMaxBytes
}
