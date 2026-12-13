package xfr

import "fmt"

// Counting what a transfer brings, and a cap on it.
//
// A secondary loads whatever its primary sends, into memory. A zone of tens of
// millions of records, by accident or on purpose, can take the program down
// with it. Inbound.MaxRecords bounds what one transfer may bring; the count a
// transfer reports is what a program keeps if it wants to know how big a zone
// is, without walking it.
//
// A zone's records are every record a transfer carries, less the closing SOA:
// data, RRSIG, NSEC, NSEC3, the SOA once. A record outside the zone, which
// SortFunc drops, is counted too; a sound transfer has none.
//
// What the program does about a refusal -- keep the copy it serves, remember
// the serial so as not to pull it again, report it -- is its own business: xfr
// only stops the stream and says why.

// overCap reports whether a transfer that has received n records, both SOAs
// included, has passed limit. The zone's records are the received ones less
// the closing SOA, and that cannot be told from the opening one until the
// stream ends; so a stream is over only once even the last record so far, were
// it the closing SOA, leaves more than limit. A zone of exactly limit records
// is let through. A limit of 0, or less, is no cap.
func overCap(n, limit int) bool {
	return limit > 0 && n > limit+1
}

// CapError is a transfer refused because of a record cap: stopped while it
// streamed in, or, with Result, refused by the caller once it was in because
// of the zone it would leave.
type CapError struct {
	Zone     string
	Upstream string
	Serial   uint32 // the serial of the opening SOA: the version refused
	Records  int64  // the zone's records counted when it was stopped
	Max      int    // the cap that stopped it
	// Delta: an IXFR answer that was a difference sequence. Its size is the
	// size of a change, not of the zone -- a zone that shrinks by most of its
	// records sends a delta far bigger than itself -- so a caller may still
	// try a full transfer, which the cap governs too. Records is then the
	// number of records of the answer, less one.
	Delta bool
	// Result: the transfer came in under the cap, but the zone it would
	// leave, as the caller counts it, has Records records, more than Max. Set
	// by a caller that holds the zone it builds to the cap; xfr's own loops
	// stop a stream and never set it.
	Result bool
}

func (e *CapError) Error() string {
	what := "transfer"
	if e.Delta {
		what = "incremental transfer"
	}
	if e.Result {
		return fmt.Sprintf("%s of %s serial %d from %s refused: the zone would have %d records, more than %d",
			what, e.Zone, e.Serial, e.Upstream, e.Records, e.Max)
	}
	return fmt.Sprintf("%s of %s serial %d from %s stopped: more than %d records",
		what, e.Zone, e.Serial, e.Upstream, e.Max)
}
