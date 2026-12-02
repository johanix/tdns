/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package discovery

import (
	"sort"

	core "github.com/johanix/tdns/v2/core"
)

// PoolScale is the factor TransportPool scales its weights by without
// privacy, so that a Do53 weight cut to the udp cap keeps its precision.
const PoolScale = 100

// PoolEntry is a transport and its weight in the draw a resolver makes for a
// server's first transport.
type PoolEntry struct {
	Transport core.Transport
	Weight    int
}

// TransportPool is the weighted pool a resolver draws a server's first
// transport from, given the server's signal (transports and weights, absence
// defaults included). tdns-imr draws from it (candidateTransports), its
// transport stats show the shares it implies, and discovery gives a server's
// endpoints those shares, so that the three cannot drift apart.
//
// Each encrypted transport with a weight above 1 is in the pool with its
// weight. Without encryptedOnly, Do53 is in it with what the encrypted
// weights leave of 100, cut so that its share of the draw is no more than the
// signal's udp weight: a udp weight caps the share of queries the resolver
// sends over UDP by its own choice (design 2026-11-14, sections 2 and 3). The
// cap is on the share, not the weight: udp:20,dot:60 gives UDP 20% of first
// picks and DoT 80%, not 20 parts in 80. udp:0 sends none that way. A signal
// that names no udp weight has 100 by the absence default
// (core.ApplyTransportDefaults), which caps nothing; so does one whose
// weights map has no Do53 entry. tcp is never in the pool: its weight caps
// only the TCP a resolver chooses to start, and tdns chooses none.
//
// With encryptedOnly (tdns-imr's opportunistic and strict privacy) only the
// encrypted transports are in the pool. An empty pool means Do53 alone, for a
// caller that allows it.
//
// Without encryptedOnly the weights are scaled by PoolScale, so that a Do53
// weight cut to a share rounds down, never above the cap.
func TransportPool(transports []core.Transport, weights map[core.Transport]uint8, encryptedOnly bool) []PoolEntry {
	seen := map[core.Transport]bool{}
	var encrypted []PoolEntry
	encSum := 0
	consider := func(t core.Transport) {
		if seen[t] || !core.IsEncryptedTransport(t) {
			return
		}
		seen[t] = true
		w := weights[t]
		// -03: MAY attempt connections over any transport with weight > 1.
		if w <= 1 {
			return
		}
		encrypted = append(encrypted, PoolEntry{Transport: t, Weight: int(w)})
		encSum += int(w)
	}
	for _, t := range transports {
		consider(t)
	}
	for t := range weights {
		consider(t)
	}
	sort.SliceStable(encrypted, func(i, j int) bool {
		return encrypted[i].Transport < encrypted[j].Transport
	})

	if encryptedOnly {
		return encrypted
	}
	var pool []PoolEntry
	do53Share := (100 - encSum) * PoolScale
	if c, ok := weights[core.TransportDo53]; ok && c < 100 {
		// Do53's share of the draw is do53/(do53+encSum); at most c/100
		// means do53 <= c*encSum/(100-c).
		if capped := int(c) * encSum * PoolScale / (100 - int(c)); capped < do53Share {
			do53Share = capped
		}
	}
	for i := range encrypted {
		encrypted[i].Weight *= PoolScale
	}
	if do53Share > 0 {
		pool = append(pool, PoolEntry{Transport: core.TransportDo53, Weight: do53Share})
	}
	return append(pool, encrypted...)
}

// Shares is the share of the draw, in percent and rounded, that each
// transport of pool gets: the pool's weights, normalised. nil for an empty
// pool, which the caller reads as Do53 alone or as no transport at all.
func Shares(pool []PoolEntry) map[core.Transport]uint8 {
	total := 0
	for _, e := range pool {
		total += e.Weight
	}
	if total == 0 {
		return nil
	}
	out := make(map[core.Transport]uint8, len(pool))
	for _, e := range pool {
		out[e.Transport] = uint8((e.Weight*100 + total/2) / total)
	}
	return out
}
