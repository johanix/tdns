package xfr

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	core "github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
)

// Inbound is what an inbound transfer needs besides the zone itself.
type Inbound struct {
	Security Security
	// Sources are the addresses to bind, one per family; SourceTier names where
	// they came from, for the log.
	Sources    []string
	SourceTier string
	// MaxRecords is the most records the zone a transfer brings may have, the
	// SOA once (count.go); 0, or less, is no cap. A transfer that passes it is
	// stopped as soon as it does, the way a cancelled one is, and returns a
	// *CapError.
	MaxRecords int
	// DialTimeout bounds the connect and, over TLS, the handshake. A lookup
	// the certificate check makes inside the handshake is not cut short by
	// it: a DANE peer's TLSA lookup has a bound of its own (5 seconds in
	// tdns/v2), and the dial can return up to that much later.
	// ReadTimeout bounds the wait for each message of the answer. 0 for
	// either is 2 seconds, the DNS library's default.
	DialTimeout time.Duration
	ReadTimeout time.Duration
}

// RcodeError is a transfer the upstream answered with an rcode instead of the
// zone.
type RcodeError struct {
	Zone, Upstream string
	Rcode          int
}

func (e *RcodeError) Error() string {
	name := dns.RcodeToString[e.Rcode]
	if name == "" {
		name = fmt.Sprintf("rcode %d", e.Rcode)
	}
	return fmt.Sprintf("inbound zone transfer of %s from %s failed: %s", e.Zone, e.Upstream, name)
}

// ClarifyError turns the opaque miekg/dns "bad xfr rcode: N" transfer
// error into a human-readable failure that names the rcode, e.g.
// "inbound zone transfer of dingo.dnago.dungo. from <upstream> failed: REFUSED"
// instead of "dns: bad xfr rcode: 5". Non-transfer errors pass through
// unchanged. Applied at the source so every transfer caller (refresh
// engine, etc.) reports the clear message.
func ClarifyError(zone, upstream string, err error) error {
	if err == nil {
		return nil
	}
	const marker = "bad xfr rcode: "
	if i := strings.Index(err.Error(), marker); i >= 0 {
		if code, perr := strconv.Atoi(strings.TrimSpace(err.Error()[i+len(marker):])); perr == nil {
			return &RcodeError{Zone: zone, Upstream: upstream, Rcode: code}
		}
	}
	return err
}

// DrainTransferEnvelopes consumes the AXFR/IXFR envelope stream, feeding each
// RR to the zone's sort function, and stops early if ctx is cancelled.
//
// Extracted from ZoneTransferIn so the cancellation behaviour is reachable from
// a test: driving it through ZoneTransferIn means dialling a real upstream, and
// a test that cannot reach the loop cannot prove anything about it.
//
// On cancellation it does NOT simply walk away. abort() closes the transfer
// connection, then the remaining envelopes are drained until the library's
// reader closes the channel. That sequence is required, not tidiness:
// dns.Transfer.inAxfr sends on an UNBUFFERED channel, so a receiver that stops
// receiving parks it forever on its next send, its deferred t.Close()/close(c)
// never run, and the goroutine AND socket are retained for the life of the
// process. Closing the connection makes the reader's next ReadMsg fail, which
// puts it one send away from returning.
//
// (dns.Transfer.In has no context-aware variant and adding one to the
// johanix/dns fork was rejected -- every fork line is re-applied on every
// upstream sync -- which is why cancellation is handled here rather than in the
// library.)
//
// limit is the record cap (Inbound.MaxRecords), 0 for none. A stream that
// passes it is stopped the same way, as soon as it passes (overCap), and
// returns a *CapError. The count returned is every record received, both SOAs
// included.
func (zd *Zone) DrainTransferEnvelopes(ctx context.Context, answerChan <-chan *dns.Envelope,
	upstream string, firstSoaSeen bool, abort func(), limit int) (int, error) {
	count, _, err := zd.drainTransfer(ctx, answerChan, upstream, firstSoaSeen, abort, limit)
	return count, err
}

// drainTransfer is DrainTransferEnvelopes, and also returns the stream's
// opening SOA, nil if it did not open with one.
func (zd *Zone) drainTransfer(ctx context.Context, answerChan <-chan *dns.Envelope,
	upstream string, firstSoaSeen bool, abort func(), limit int) (int, *dns.SOA, error) {

	count := 0
	// The stream's first and last records, to compare when it has ended.
	var opening *dns.SOA
	var last dns.RR
	for {
		select {
		case <-ctx.Done():
			// Abandoning the stream here is NOT enough, and getting this wrong
			// is worse than not cancelling at all. dns.Transfer's reader
			// goroutine sends on an UNBUFFERED channel (xfr.go inAxfr:
			// `c <- &Envelope{...}`), so if we simply stop receiving it parks
			// forever on its next send. Its deferred t.Close()/close(c) never
			// run, and the goroutine AND its socket leak for the life of the
			// process -- once per cancelled transfer.
			//
			// So: close the connection first, which makes the reader's next
			// ReadMsg fail immediately, then keep receiving until it has sent
			// that final error envelope and closed the channel. Bounded, because
			// after the close the reader is at most one send from returning.
			if abort != nil {
				abort()
			}
			drained := DrainRemainder(answerChan, transferDrainGrace)
			if !drained {
				// Should not happen: the reader is one send from exiting once
				// the connection is closed. Say so rather than leak silently.
				lg.Warn("ZoneTransferIn: transfer reader did not exit after cancellation; goroutine may be retained",
					"zone", zd.ZoneName, "upstream", upstream, "grace", transferDrainGrace)
			}
			return count, opening, fmt.Errorf("ZoneTransferIn %s from %s: %w", zd.ZoneName, upstream, ctx.Err())

		case envelope, ok := <-answerChan:
			if !ok {
				// Channel closed: the stream finished. The library ends an AXFR
				// at any SOA, the zone's version or another.
				if closing, isSOA := last.(*dns.SOA); isSOA && opening != nil && !dns.IsDuplicate(opening, closing) {
					return count, opening, fmt.Errorf("ZoneTransferIn %s from %s: the closing SOA, serial %d, does not match the opening one, serial %d",
						zd.ZoneName, upstream, closing.Serial, opening.Serial)
				}
				return count, opening, nil
			}
			if envelope.Error != nil {
				loggerOr(zd.Logger).Printf("ZoneTransfer: zone %s error: %v", zd.ZoneName, envelope.Error)
				return count, opening, ClarifyError(zd.ZoneName, upstream, envelope.Error)
			}
			for _, rr := range envelope.RR {
				if count == 0 && !firstSoaSeen {
					opening, _ = rr.(*dns.SOA)
				}
				last = rr
				count++
				if overCap(count, limit) {
					// Stopped exactly as a cancelled transfer is, and for the
					// same reason: walking away from the stream parks the
					// library's reader on its next send, goroutine and socket
					// both, for the life of the process. Nothing received goes
					// anywhere but this Zone, which the caller drops.
					if abort != nil {
						abort()
					}
					if !DrainRemainder(answerChan, transferDrainGrace) {
						lg.Warn("ZoneTransferIn: transfer reader did not exit after the record cap; goroutine may be retained",
							"zone", zd.ZoneName, "upstream", upstream, "grace", transferDrainGrace)
					}
					capErr := &CapError{Zone: zd.ZoneName, Upstream: upstream, Records: int64(count - 1), Max: limit}
					if opening != nil {
						capErr.Serial = opening.Serial
					}
					return count, opening, capErr
				}
				firstSoaSeen = zd.SortFunc(rr, firstSoaSeen)
			}
		}
	}
}

// transferDrainGrace bounds how long a cancelled transfer waits for the
// library's reader goroutine to notice the closed connection and exit. It is
// short on purpose: the reader is at most one channel send away from returning
// once the socket is closed, so anything longer would be waiting on a bug.
const transferDrainGrace = 5 * time.Second

// DrainRemainder consumes and discards whatever the reader still sends, until
// it closes the channel or the grace period expires. Reports whether the
// channel actually closed (i.e. the reader goroutine finished).
func DrainRemainder(ch <-chan *dns.Envelope, grace time.Duration) bool {
	timer := time.NewTimer(grace)
	defer timer.Stop()
	for {
		select {
		case _, ok := <-ch:
			if !ok {
				return true
			}
			// discard; we are on the way out
		case <-timer.C:
			return false
		}
	}
}

// OpenTransferStream performs the setup every inbound transfer needs -- XoT TLS
// config, TSIG signing, the bound source address -- and starts the stream.
//
// Extracted so the AXFR and IXFR paths cannot drift apart on any of it. All
// three are invisible from the outside until something refuses us, and then the
// only evidence is in the far end's log.
//
// ctx bounds the transfer. An AXFR of a large zone is the longest-running
// network operation in the daemon, so a shutdown landing mid-stream should stop
// it rather than let it run to completion against an engine that is going away.
func (zd *Zone) OpenTransferStream(ctx context.Context, up PeerConf, msg *dns.Msg, in Inbound) (<-chan *dns.Envelope, *dns.Transfer, error) {
	upstream := up.Addr
	transfer := &dns.Transfer{DialTimeout: in.DialTimeout, ReadTimeout: in.ReadTimeout}
	if in.Security == nil {
		in.Security = &Keys{} // no keys and no TLS
	}
	// XoT: a DoT peer gets a verifying TLS config (pin/dane/pkix), and the dial
	// below is tcp-tls with it. nil => plain TCP (Do53).
	tlsCfg, terr := clientTLS(in.Security, up)
	if terr != nil {
		return nil, nil, &PeerConfigError{Err: fmt.Errorf("ZoneTransferIn %s: TLS setup for %s: %w", zd.ZoneName, upstream, terr)}
	}
	transfer.TLS = tlsCfg
	// Sign the AXFR/IXFR request under this upstream's key (NOKEY => unsigned).
	// The provider also verifies the TSIG on the inbound envelopes.
	provider, serr := SignForPeer(msg, up.Key, in.Security)
	if serr != nil {
		return nil, nil, &PeerConfigError{Err: fmt.Errorf("ZoneTransferIn %s: TSIG sign setup: %w", zd.ZoneName, serr)}
	}
	transfer.TsigProvider = provider

	// Bind the local (source) address when the zone or the server names one.
	// This is what the upstream's allow-transfer/provide-xfr ACL sees; without
	// it the kernel picks a source from the outgoing interface, which on a
	// multi-homed server is generally not the address we advertise as our
	// identity -- so an ACL naming that address refuses us.
	//
	// dns.Transfer.In only dials when Conn is nil, and its dial takes no
	// context. So the connection is made here, bound or not: cancelling ctx
	// then ends a connect that hangs, and no fork change is needed.
	//
	// Logged either way. Whether a source was bound is invisible from the
	// outside until an upstream ACL refuses the transfer, and then the only
	// evidence is in the far end's log -- which is where an afternoon goes.
	src, tier := in.Sources, in.SourceTier
	conn, bound, derr := DialTransferConn(ctx, upstream, tlsCfg, src, transfer.DialTimeout)
	if derr != nil {
		return nil, nil, fmt.Errorf("ZoneTransferIn %s: dial %s: %w", zd.ZoneName, upstream, derr)
	}
	transfer.Conn = conn
	switch {
	case bound:
		lgDns.Info("ZoneTransferIn: bound source address", "zone", zd.ZoneName,
			"upstream", upstream, "src", conn.LocalAddr().String(), "from", tier)
	case len(src) > 0:
		lgDns.Warn("ZoneTransferIn: no configured transfer-src matches this upstream's family; dialling unbound",
			"zone", zd.ZoneName, "upstream", upstream, "configured", src, "from", tier)
	default:
		lgDns.Debug("ZoneTransferIn: no transfer-src configured; dialling unbound",
			"zone", zd.ZoneName, "upstream", upstream)
	}

	answerChan, err := transfer.In(msg, upstream)
	if err != nil {
		// In leaves open what it could not write the request to, and started no
		// reader that would close it.
		_ = transfer.Close()
		loggerOr(zd.Logger).Printf("Error from transfer.In: %v\n", err)
		return nil, nil, ClarifyError(zd.ZoneName, upstream, err)
	}
	return answerChan, transfer, nil
}

// AxfrIn pulls the whole zone from the upstream primary described by up: AXFR
// over Do53, or over TLS (XoT, RFC 9103) when up.Transport is dot. TSIG (up.Key)
// and TLS are independent layers and may be combined.
//
// It streams straight into zd.Data and sets the zone's serials, so call it on a
// Zone nobody else is reading. An incremental transfer goes through IxfrIn,
// which has to buffer: whether a reply is a difference sequence or a whole zone
// is not knowable until the second record.
//
// It returns the serial, and the zone's record count: every record received
// less the closing SOA (count.go). A zone of more than in.MaxRecords is
// stopped as soon as it passes the cap, with a *CapError; what was received
// is in zd.Data, which the caller drops.
func (zd *Zone) AxfrIn(ctx context.Context, up PeerConf, in Inbound) (uint32, int64, error) {
	upstream := up.Addr
	if upstream == "" {
		return 0, 0, fmt.Errorf("AxfrIn %s: upstream not set", zd.ZoneName)
	}

	// A Zone that says nothing keeps what it receives.
	if zd.ZoneStore == 0 {
		zd.ZoneStore = MapZone
	}
	if zd.ZoneStore != MapZone {
		return 0, 0, fmt.Errorf("AxfrIn %s: a %s keeps no records to receive into; use MapZone",
			zd.ZoneName, ZoneStoreToString[zd.ZoneStore])
	}

	msg := new(dns.Msg)
	msg.SetAxfr(zd.ZoneName)

	zd.Data = core.NewNameMap[OwnerData]()
	lgDns.Info("ZoneTransferIn", "zone", zd.ZoneName, "store", ZoneStoreToString[zd.ZoneStore], "transport", TransportLabel(up))

	answerChan, transfer, err := zd.OpenTransferStream(ctx, up, msg, in)
	if err != nil {
		return 0, 0, err
	}

	count, err := zd.DrainTransferEnvelopes(ctx, answerChan, upstream, false, func() { _ = transfer.Close() },
		in.MaxRecords)
	if err != nil {
		return 0, 0, err
	}
	lg.Debug("ZoneTransferIn: stream drained", "zone", zd.ZoneName, "upstream", upstream, "rrs", count)

	// A completed transfer always carries the apex SOA -- for AXFR the closing
	// SOA is what ends the stream, and dns.Transfer.In reports a stream that
	// ends without it as an error, handled above. So reaching this point
	// without one means the peer sent something that is not this zone.
	//
	// This used to take the lookup result unchecked and index the SOA RRset
	// directly. Both steps panic on the way through: a miss leaves RRtypes nil,
	// and an apex without an SOA leaves the RRset empty. That is a panic on the
	// success path of every zone transfer, reachable only through a peer that
	// is already misbehaving -- which is precisely when a nameserver must stay
	// up. An error discards the data, which is what a transfer that did not
	// deliver a zone deserves.
	soa, serr := zd.TransferredApexSOA(upstream)
	if serr != nil {
		return 0, 0, serr
	}

	zd.CurrentSerial = soa.Serial
	zd.IncomingSerial = soa.Serial

	loggerOr(zd.Logger).Printf("*** Zone %s transferred from upstream %s. No errors.", zd.ZoneName, upstream)

	// The zone's records: everything received, less the closing SOA.
	// dns.Transfer.In reports a stream that ends without one as an error,
	// handled above.
	return soa.Serial, int64(count - 1), nil
}
