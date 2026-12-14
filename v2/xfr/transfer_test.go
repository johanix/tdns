package xfr

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

type unsigning struct{}

func (unsigning) Generate([]byte, *dns.TSIG) ([]byte, error) { return nil, errors.New("cannot sign") }
func (unsigning) Verify([]byte, *dns.TSIG) error             { return nil }

type unsigningSecurity struct{ *Keys }

func (unsigningSecurity) TsigForPeer(string) (dns.TsigProvider, string, error) {
	return unsigning{}, dns.HmacSHA256, nil
}

// A request that cannot be written leaves no connection behind.
func TestTransferStreamClosesWhatItCannotWriteTo(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	ended := make(chan error, 1)
	go func() {
		c, err := l.Accept()
		if err != nil {
			ended <- err
			return
		}
		defer c.Close()
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		_, err = c.Read(make([]byte, 512))
		ended <- err
	}()

	msg := new(dns.Msg)
	msg.SetAxfr(testZone)
	_, _, err = (&Zone{ZoneName: testZone}).OpenTransferStream(context.Background(),
		PeerConf{Addr: l.Addr().String(), Key: "k."}, msg, Inbound{Security: unsigningSecurity{&Keys{}}})
	if err == nil {
		t.Fatal("a request that could not be signed was sent")
	}
	if err := <-ended; !errors.Is(err, io.EOF) {
		t.Errorf("the connection was left open: %v", err)
	}
}

// The dial of a transfer is under the caller's context, with a source address to
// bind or without one: the library's own dial would connect whatever ctx says.
func TestTransferStreamDialsUnderTheContext(t *testing.T) {
	for what, sources := range map[string][]string{"no source": nil, "a source": {"127.0.0.1"}} {
		t.Run(what, func(t *testing.T) {
			l, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer l.Close()
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			msg := new(dns.Msg)
			msg.SetAxfr(testZone)
			_, _, err = (&Zone{ZoneName: testZone}).OpenTransferStream(ctx,
				PeerConf{Addr: l.Addr().String(), Key: NOKEY}, msg, Inbound{Sources: sources})
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("with a cancelled context: %v", err)
			}
		})
	}
}

// client is a ResponseWriter whose writes fail with err.
type client struct{ err error }

func (client) LocalAddr() net.Addr { return &net.TCPAddr{} }
func (client) RemoteAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1}
}
func (c client) WriteMsg(*dns.Msg) error   { return c.err }
func (c client) Write([]byte) (int, error) { return 0, c.err }
func (client) Close() error                { return nil }
func (client) TsigStatus() error           { return nil }
func (client) TsigTimersOnly(bool)         {}
func (client) Hijack()                     {}

func sendZone(t *testing.T, w dns.ResponseWriter, snap *Snapshot) (int, error) {
	t.Helper()
	req := new(dns.Msg)
	req.SetAxfr(testZone)
	return SendZone(w, req, Outbound{ZoneName: testZone, Snapshot: snap, Logger: log.New(io.Discard, "", 0)})
}

func TestSendZoneReturnsTheWritersError(t *testing.T) {
	gone := errors.New("the client has gone")
	sent, err := sendZone(t, client{gone}, testSnapshot(t, 1, "example. 60 IN NS ns.example."))
	if sent != 0 || !errors.Is(err, gone) {
		t.Errorf("sent %d, %v", sent, err)
	}
}

// An RRset that fits in no message ends the transfer, which is then not a
// success.
func TestSendZoneReportsAnOversizeRRset(t *testing.T) {
	var records []string
	for i := range 300 {
		records = append(records, fmt.Sprintf(`big.example. 60 IN TXT "%03d%s"`, i, strings.Repeat("x", 250)))
	}
	sent, err := sendZone(t, client{}, testSnapshot(t, 1, records...))
	if sent != 0 || err == nil {
		t.Errorf("sent %d, %v", sent, err)
	}
}

// dns.Len counts an escaped byte of text data as it is written, so such a
// record can look four times its size. It is measured before it is refused.
func TestSendZoneSendsRRsetThatOnlyLooksTooLarge(t *testing.T) {
	record := "big.example. 60 IN TXT" + strings.Repeat(` "`+strings.Repeat(`\000`, 250)+`"`, 64)
	sent, err := sendZone(t, client{}, testSnapshot(t, 1, record))
	if sent == 0 || err != nil {
		t.Errorf("a record of 16 kB: sent %d, %v", sent, err)
	}
}

// SafeMessageSize is how full a message is made with many sets, not how large
// one set may be: a set between the two goes in a message of its own.
func TestSendZoneSendsRRsetAboveTheFillLevel(t *testing.T) {
	record := "big.example. 60 IN TXT" + strings.Repeat(` "`+strings.Repeat("x", 250)+`"`, 259)
	sent, err := sendZone(t, client{}, testSnapshot(t, 1, record))
	if sent == 0 || err != nil {
		t.Errorf("a record of 65 kB: sent %d, %v", sent, err)
	}
}
