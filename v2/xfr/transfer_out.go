package xfr

import (
	"fmt"
	"log"
	"sort"
	"strings"
	"sync"

	core "github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
)

const (
	// SafeMessageSize bounds one transfer envelope: ~1.5 KB headroom for the
	// per-envelope question + TSIG.
	SafeMessageSize = 64000
)

// Refuse writes a REFUSED reply to an AXFR/IXFR request (signed when the request
// itself carried a verified TSIG, per RFC 8945) and reports zero RRs sent.
func Refuse(w dns.ResponseWriter, r *dns.Msg, zoneName string, logger *log.Logger) (int, error) {
	m := new(dns.Msg)
	m.SetRcode(r, dns.RcodeRefused)
	SignResponseLikeRequest(w, r, m)
	if err := w.WriteMsg(m); err != nil {
		loggerOr(logger).Printf("ZoneTransferOut: %s: WriteMsg on REFUSED failed: %v", dns.Fqdn(zoneName), err)
		return 0, err
	}
	return 0, nil
}

// Outbound is one zone version to send to a downstream that has already been
// authorized.
type Outbound struct {
	ZoneName string // canonical apex name
	Snapshot *Snapshot
	Logger   *log.Logger
	Verbose  bool // log every envelope
}

// SendZone answers an AXFR or IXFR request from one pinned snapshot: a delta
// when the request is an IXFR and the history reaches back far enough, the whole
// zone otherwise. It does not authorize: that is AuthorizeTransfer's job.
func SendZone(w dns.ResponseWriter, r *dns.Msg, out Outbound) (sent int, err error) {
	zone := dns.Fqdn(out.ZoneName)
	out.Logger = loggerOr(out.Logger)
	snap := out.Snapshot
	apex := snap.Owner(out.ZoneName)
	if apex == nil || apex.RRtypes == nil {
		out.Logger.Printf("ZoneTransferOut: %s: refusing transfer, missing apex", zone)
		return Refuse(w, r, out.ZoneName, out.Logger)
	}
	soaRRset := apex.RRtypes.GetOnlyRRSet(dns.TypeSOA)
	if len(soaRRset.RRs) == 0 {
		out.Logger.Printf("ZoneTransferOut: %s: refusing transfer, empty SOA RRset", zone)
		return Refuse(w, r, out.ZoneName, out.Logger)
	}
	soaOrig, ok := soaRRset.RRs[0].(*dns.SOA)
	if !ok {
		out.Logger.Printf("ZoneTransferOut: %s: refusing transfer, invalid SOA RR", zone)
		return Refuse(w, r, out.ZoneName, out.Logger)
	}
	soaCopy := dns.Copy(soaOrig).(*dns.SOA)
	transferSOA := core.RRset{
		Name:   out.ZoneName,
		Class:  dns.ClassINET,
		RRtype: dns.TypeSOA,
		RRs:    []dns.RR{soaCopy},
		RRSIGs: soaRRset.RRSIGs,
	}
	// Outbound IXFR (RFC 1995, Project C). Decided before the envelope stream
	// is set up: single-SOA answers short-circuit entirely; a provable delta
	// (contiguous chain from the client's serial to the pinned snapshot's
	// serial) is streamed below; anything else falls through to the full
	// transfer, which IS the RFC 1995 §4 fallback shape. All decisions key on
	// the pinned snapshot only.
	var ixfrSteps []Ixfr
	if len(r.Question) > 0 && r.Question[0].Qtype == dns.TypeIXFR && snap.SOA != nil {
		clientSOA := ixfrQuerySOA(r)
		switch {
		case clientSOA == nil:
			out.Logger.Printf("ZoneTransferOut: %s: IXFR query from %s carries no SOA in the authority section; serving full zone",
				zone, w.RemoteAddr())
		case !SerialNewer(snap.Serial, clientSOA.Serial):
			// Client is same-or-newer than us: single SOA (RFC 1995 §2).
			return singleSOAReply(w, r, out.ZoneName, out.Logger, dns.Copy(snap.SOA).(*dns.SOA))
		case isUDPTransport(w):
			// v1 never streams deltas over UDP: a single SOA at the current
			// serial tells the client to retry over TCP (RFC 1995 §4).
			return singleSOAReply(w, r, out.ZoneName, out.Logger, dns.Copy(snap.SOA).(*dns.SOA))
		default:
			if steps, ok := DeltaSteps(snap, clientSOA.Serial); ok {
				ixfrSteps = steps
			} else {
				out.Logger.Printf("ZoneTransferOut: %s: no contiguous IXFR history from serial %d to %d; falling back to full transfer",
					zone, clientSOA.Serial, snap.Serial)
			}
		}
	}

	outbound_xfr := make(chan *dns.Envelope)
	done := make(chan struct{})
	var closeOnce sync.Once
	closeOutbound := func() { closeOnce.Do(func() { close(outbound_xfr) }) }

	tr := new(dns.Transfer)
	var wg sync.WaitGroup
	wg.Add(1)
	var writeErr error // the writer's, to be read after wg.Wait
	go func() {
		defer wg.Done()
		if writeErr = tr.Out(w, r, outbound_xfr); writeErr != nil {
			out.Logger.Printf("Error from transfer.Out(): %v", writeErr)
			close(done)
		}
	}()

	totalSent := 0
	count := 0
	batchNum := 1
	estimatedSize := 0
	rrs := []dns.RR{}

	bs := &batchState{
		rrs:           &rrs,
		count:         &count,
		estimatedSize: &estimatedSize,
		batchNum:      &batchNum,
		totalSent:     &totalSent,
		outbound:      outbound_xfr,
		done:          done,
		zone:          out.ZoneName,
		logger:        out.Logger,
		verbose:       out.Verbose,
		overhead:      MessageOverhead(r),
	}

	defer func() {
		closeOutbound()
		wg.Wait()
		w.Close()
		// Success is every envelope written. An emission that stopped short
		// returns no error of its own.
		switch {
		case writeErr != nil:
			sent, err = 0, fmt.Errorf("ZoneTransferOut: %s: writing the transfer: %w", zone, writeErr)
		case bs.err != nil:
			sent, err = 0, bs.err
		}
	}()

	if ixfrSteps != nil {
		return emitIxfrDelta(bs, dns.Copy(snap.SOA).(*dns.SOA), ixfrSteps)
	}

	if !appendRRset(bs, transferSOA) {
		return 0, nil
	}
	for _, rrt := range apex.RRtypes.Keys() {
		if rrt == dns.TypeSOA {
			continue
		}
		if !appendRRset(bs, apex.RRtypes.GetOnlyRRSet(rrt)) {
			return 0, nil
		}
	}
	// The NSEC property travels in the transfer like any other record. The
	// receiving secondary has no private key and cannot synthesise denial, so
	// the chain it gets here is the only one it will ever have.
	if len(apex.NSEC.RRs) > 0 && !appendRRset(bs, apex.NSEC) {
		return 0, nil
	}

	names := make([]string, 0, len(snap.Data))
	for name := range snap.Data {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, owner := range names {
		if owner == out.ZoneName {
			continue
		}
		omap := snap.Owner(owner)
		if omap == nil {
			continue
		}
		for _, rrt := range omap.RRtypes.Keys() {
			rrset := omap.RRtypes.GetOnlyRRSet(uint16(rrt))
			if !appendRRset(bs, rrset) {
				return 0, nil
			}
		}
		if len(omap.NSEC.RRs) > 0 && !appendRRset(bs, omap.NSEC) {
			return 0, nil
		}
	}

	return finishTransferWithTrailingSOA(bs, dns.Copy(soaCopy).(*dns.SOA))
}

// batchState holds the state for zone transfer batching
type batchState struct {
	rrs           *[]dns.RR
	count         *int
	estimatedSize *int
	batchNum      *int
	totalSent     *int
	outbound      chan<- *dns.Envelope
	done          <-chan struct{}
	zone          string
	logger        *log.Logger
	verbose       bool
	err           error // why the emission stopped, when the records are why
	overhead      int   // what each message takes besides header and records
}

func (bs *batchState) sendEnvelope(rrs []dns.RR) bool {
	select {
	case bs.outbound <- &dns.Envelope{RR: rrs}:
		return true
	case <-bs.done:
		return false
	}
}

func (bs *batchState) flushBatch() bool {
	if len(*bs.rrs) == 0 {
		return true
	}
	*bs.totalSent += *bs.count
	if bs.verbose {
		bs.logger.Printf("XfrOut: Zone %s: Sending batch #%d: %d RRs, about %d bytes",
			bs.zone, *bs.batchNum, *bs.count, DNSHeaderSize+*bs.estimatedSize)
	}
	if !bs.sendEnvelope(*bs.rrs) {
		return false
	}
	*bs.rrs = []dns.RR{}
	*bs.count = 0
	*bs.estimatedSize = 0
	(*bs.batchNum)++
	return true
}

// DNSHeaderSize is what a message takes before its first record.
const DNSHeaderSize = 12

// NameLen is what a name takes in a message that is not compressed, however it
// is written: an escape such as \. or \105 is one byte there.
func NameLen(name string) int {
	if name == "." {
		return 1
	}
	if strings.Contains(name, `\`) {
		var buf [256]byte
		if n, err := dns.PackDomainName(name, buf[:], 0, nil, false); err == nil {
			return n
		}
	}
	return len(name) + 1
}

// MessageOverhead is what each message of the transfer that answers r takes
// besides its header and its records: the question and, for a signed request, a
// TSIG the size of the request's.
func MessageOverhead(r *dns.Msg) int {
	size := 0
	if len(r.Question) > 0 {
		size = NameLen(r.Question[0].Name) + 4
	}
	if t := r.IsTsig(); t != nil {
		size += dns.Len(t)
	}
	return size
}

// maybeFlushBatch sends the current batch if newRRSize more bytes would take
// the message to SafeMessageSize. It goes by the running total of record
// lengths: packing the batch to measure it, for every RRset, costs hundreds of
// times what sending it does.
func maybeFlushBatch(bs *batchState, newRRSize int) bool {
	if len(*bs.rrs) == 0 || DNSHeaderSize+*bs.estimatedSize+newRRSize < SafeMessageSize {
		return true
	}
	return bs.flushBatch()
}

func appendRRset(bs *batchState, rrset core.RRset) bool {
	newRRSize := 0
	for _, rr := range rrset.RRs {
		newRRSize += estimateRRSize(rr)
	}
	for _, sig := range rrset.RRSIGs {
		newRRSize += estimateRRSize(sig)
	}
	// A set larger than SafeMessageSize goes in a message of its own; one
	// larger than a message carries cannot go at all.
	if newRRSize >= SafeMessageSize {
		newRRSize = PackedSize(rrset.RRs) + PackedSize(rrset.RRSIGs)
	}
	if newRRSize > dns.MaxMsgSize-DNSHeaderSize-bs.overhead {
		owner, rrtype := oversizeRRsetOwner(append([]dns.RR(nil), rrset.RRs...))
		if owner == "" && len(rrset.RRs) > 0 {
			owner = rrset.RRs[0].Header().Name
			rrtype = dns.TypeToString[rrset.RRs[0].Header().Rrtype]
		}
		bs.logger.Printf("ZoneTransferOut: %s: aborting transfer, oversize RRset owner=%s type=%s size~=%d",
			bs.zone, owner, rrtype, newRRSize)
		bs.err = fmt.Errorf("ZoneTransferOut: %s: oversize RRset owner=%s type=%s (~%d bytes)",
			dns.Fqdn(bs.zone), owner, rrtype, newRRSize)
		return false
	}
	if !maybeFlushBatch(bs, newRRSize) {
		return false
	}
	*bs.rrs = append(*bs.rrs, rrset.RRs...)
	*bs.rrs = append(*bs.rrs, rrset.RRSIGs...)
	*bs.count += len(rrset.RRs) + len(rrset.RRSIGs)
	*bs.estimatedSize += newRRSize
	return true
}

// estimateRRSize is the size of rr in a message that is not compressed, as
// outbound transfers are not. It is not under, and may be over: by a few bytes
// for base64 padding, and up to four times for text data with escaped bytes.
func estimateRRSize(rr dns.RR) int {
	return dns.Len(rr)
}

// PackedSize is what rrs take in such a message, measured by packing each.
// It is what decides that a set is too large: the estimate alone can refuse one
// that fits.
func PackedSize(rrs []dns.RR) int {
	size := 0
	for _, rr := range rrs {
		buf := make([]byte, dns.Len(rr)+1)
		n, err := dns.PackRR(rr, buf, 0, nil, false)
		if err != nil {
			n = len(buf)
		}
		size += n
	}
	return size
}

// estimateEnvelopeSize estimates the size of a DNS envelope by serializing it.
// It is used on the last message of a transfer only.
func estimateEnvelopeSize(rrs []dns.RR) int {
	if len(rrs) == 0 {
		return 0
	}
	// Build a test message with the RRs to estimate size
	msg := new(dns.Msg)
	msg.Answer = rrs
	packed, err := msg.Pack()
	if err != nil {
		// If packing fails, return a conservative estimate
		return len(rrs) * 100 // Rough estimate: ~100 bytes per RR
	}
	return len(packed)
}

// finishTransferWithTrailingSOA appends the trailing SOA (flushing first when
// it would not fit), runs the final oversize check, and sends the last
// envelope. Shared by the AXFR and IXFR emission paths.
func finishTransferWithTrailingSOA(bs *batchState, trailingSOA *dns.SOA) (int, error) {
	zone := dns.Fqdn(bs.zone)
	trailingSize := estimateRRSize(trailingSOA)
	if !maybeFlushBatch(bs, trailingSize) {
		return 0, nil
	}
	*bs.rrs = append(*bs.rrs, trailingSOA)
	*bs.count++
	*bs.estimatedSize += trailingSize

	finalSize := estimateEnvelopeSize(*bs.rrs)
	if finalSize >= SafeMessageSize {
		if len(*bs.rrs) > 1 {
			withoutTrailing := (*bs.rrs)[:len(*bs.rrs)-1]
			savedCount := *bs.count - 1
			*bs.rrs = withoutTrailing
			*bs.count = savedCount
			if !bs.flushBatch() {
				return 0, nil
			}
			*bs.rrs = []dns.RR{trailingSOA}
			*bs.count = 1
			*bs.estimatedSize = trailingSize
			finalSize = estimateEnvelopeSize(*bs.rrs)
		}
	}
	if finalSize > dns.MaxMsgSize-bs.overhead {
		owner, rrtype := oversizeRRsetOwner(*bs.rrs)
		bs.logger.Printf("ZoneTransferOut: %s: aborting transfer, oversize RRset owner=%s type=%s size=%d",
			zone, owner, rrtype, finalSize)
		return 0, fmt.Errorf("ZoneTransferOut: %s: oversize transfer envelope (%d bytes)", zone, finalSize)
	}

	*bs.totalSent += *bs.count
	if bs.verbose {
		bs.logger.Printf("XfrOut: Zone %s: Sending final batch #%d: %d RRs, %d bytes (total sent: %d RRs)",
			bs.zone, *bs.batchNum, len(*bs.rrs), finalSize, *bs.totalSent)
	} else {
		bs.logger.Printf("XfrOut: Zone %s: Sending final %d RRs (including trailing SOA, total sent %d)",
			bs.zone, len(*bs.rrs), *bs.totalSent)
	}
	if !bs.sendEnvelope(*bs.rrs) {
		return 0, nil
	}

	bs.logger.Printf("ZoneTransferOut: %s: Sent %d RRs.", zone, *bs.totalSent)
	return *bs.totalSent, nil
}

func oversizeRRsetOwner(rrs []dns.RR) (owner, rrtype string) {
	if len(rrs) == 0 {
		return "", ""
	}
	rr := rrs[0]
	return rr.Header().Name, dns.TypeToString[rr.Header().Rrtype]
}
