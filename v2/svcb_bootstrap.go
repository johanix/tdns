/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */
package tdns

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"

	"github.com/miekg/dns"
)

// The SVCB record at the DSYNC UPDATE target
// (draft-ietf-dnsop-delegation-mgmt-via-ddns-03 §"Publishing Supported
// Bootstrap Methods"): a ServiceMode record with TargetName "." that carries
// the bootstrap methods the UPDATE Receiver supports in the `bootstrap`
// SvcParam, and the encrypted transports it also accepts UPDATEs over in
// `alpn` (with `port` and `dohpath` where needed).
//
// The `bootstrap` value is a list of method numbers from the "DSYNC SIG(0)
// Bootstrap Mechanisms" registry (§"IANA Considerations"), one octet each on
// the wire. Until IANA assigns the SvcParamKey it is the private-use key
// 65282 (SvcbBootstrapKey), and zone files and nsupdate text carry it in the
// generic form key65282="\001\002", which other software reads as the same
// octets. Only tdns's own output (logs) spells it with the mnemonics
// (formatBootstrapMethods).

// The method numbers of the registry's initial contents. 0 and 255 are
// reserved.
const (
	bootstrapMethodAtApex   uint8 = 1
	bootstrapMethodViaNs    uint8 = 2
	bootstrapMethodUnsigned uint8 = 3
	bootstrapMethodManual   uint8 = 4
)

// bootstrapMethodNumber maps a method's mnemonic to its number; the mnemonics
// are also the tokens of the config (delegation policy mechanisms, the
// child's parentsync.update.bootstrap.methods).
var bootstrapMethodNumber = map[string]uint8{
	"at-apex":  bootstrapMethodAtApex,
	"via-ns":   bootstrapMethodViaNs,
	"unsigned": bootstrapMethodUnsigned,
	"manual":   bootstrapMethodManual,
}

// bootstrapMethodMnemonic is bootstrapMethodNumber the other way.
var bootstrapMethodMnemonic = func() map[uint8]string {
	m := make(map[uint8]string, len(bootstrapMethodNumber))
	for name, n := range bootstrapMethodNumber {
		m[n] = name
	}
	return m
}()

// errBootstrapSVCBMalformed: a `bootstrap` SvcParam that does not have the
// draft's wire format. A recipient MUST treat the record as malformed and
// reject the SVCB RRset it is in (RFC 9460 §2.2).
var errBootstrapSVCBMalformed = errors.New("malformed bootstrap SvcParam")

// encodeBootstrapMethods is the wire form of the `bootstrap` SvcParam: one
// octet per method, in the order given, each at most once. methods are
// mnemonics; one this version does not know is a programming error, not
// something to publish. No methods is an error too: an empty value is
// malformed, so there is no record to write.
func encodeBootstrapMethods(methods []string) ([]byte, error) {
	if len(methods) == 0 {
		return nil, fmt.Errorf("%w: no methods to publish", errBootstrapSVCBMalformed)
	}
	out := make([]byte, 0, len(methods))
	for _, m := range methods {
		n, ok := bootstrapMethodNumber[m]
		if !ok {
			return nil, fmt.Errorf("unknown bootstrap method %q", m)
		}
		if !slices.Contains(out, n) {
			out = append(out, n)
		}
	}
	return out, nil
}

// decodeBootstrapMethods reads the wire form of the `bootstrap` SvcParam.
// An empty value, the reserved values 0 and 255, and a method listed twice
// make it malformed. A number the registry has not assigned (or this version
// does not know) is returned like any other: a child ignores it
// (bootstrapMethodNames), and the log shows it (formatBootstrapMethods).
func decodeBootstrapMethods(data []byte) ([]uint8, error) {
	if len(data) == 0 {
		return nil, fmt.Errorf("%w: empty value", errBootstrapSVCBMalformed)
	}
	var seen [256]bool
	out := make([]uint8, 0, len(data))
	for _, n := range data {
		switch {
		case n == 0 || n == 255:
			return nil, fmt.Errorf("%w: reserved method number %d", errBootstrapSVCBMalformed, n)
		case seen[n]:
			return nil, fmt.Errorf("%w: method %d listed twice", errBootstrapSVCBMalformed, n)
		}
		seen[n] = true
		out = append(out, n)
	}
	return out, nil
}

// bootstrapMethodNames is the mnemonics of the methods this version knows,
// in the order given. "A child MUST ignore methods it does not recognize."
func bootstrapMethodNames(methods []uint8) []string {
	out := make([]string, 0, len(methods))
	for _, n := range methods {
		if name, ok := bootstrapMethodMnemonic[n]; ok {
			out = append(out, name)
		}
	}
	return out
}

// formatBootstrapMethods is the `bootstrap` value as tdns shows it in its own
// output: the methods' mnemonics, comma-separated, and a method without one
// as its decimal number -- the draft's presentation format.
func formatBootstrapMethods(methods []uint8) string {
	parts := make([]string, 0, len(methods))
	for _, n := range methods {
		if name, ok := bootstrapMethodMnemonic[n]; ok {
			parts = append(parts, name)
		} else {
			parts = append(parts, strconv.Itoa(int(n)))
		}
	}
	return strings.Join(parts, ",")
}

// bootstrapSVCBValue returns the raw `bootstrap` SvcParam of one SVCB record.
func bootstrapSVCBValue(svcb *dns.SVCB) ([]byte, bool) {
	for _, kv := range svcb.Value {
		if loc, ok := kv.(*dns.SVCBLocal); ok && loc.KeyCode == dns.SVCBKey(SvcbBootstrapKey) {
			return loc.Data, true
		}
	}
	return nil, false
}

// carriesBootstrapSVCB reports whether any record of rrs has a `bootstrap`
// SvcParam, whatever its value or mode: a record this server, or an earlier
// version of it, published.
func carriesBootstrapSVCB(rrs []dns.RR) bool {
	for _, rr := range rrs {
		if svcb, ok := rr.(*dns.SVCB); ok {
			if _, ok := bootstrapSVCBValue(svcb); ok {
				return true
			}
		}
	}
	return false
}

// bootstrapAdvert is what a child reads from the SVCB record at the DSYNC
// target.
type bootstrapAdvert struct {
	// Methods is the `bootstrap` value, numbers this version does not know
	// included.
	Methods []uint8
	// Alpn, Port and DoHPath are the encrypted transports the receiver
	// announces (§"Publishing Supported Bootstrap Methods", RFC 9461). The
	// child only logs them: it sends over TCP.
	Alpn    []string
	Port    uint16
	DoHPath string
}

// readBootstrapSVCB reads the bootstrap advertisement from the SVCB RRset at
// the DSYNC target. The record "MUST be in ServiceMode with TargetName '.'"
// (§"Publishing Supported Bootstrap Methods"), so a record in AliasMode or
// with any other TargetName is ignored, and counted in ignored for the log.
//
// found is false when no record the child may use carries a `bootstrap`
// SvcParam: the receiver announces no methods, as when it publishes no SVCB
// at all. A usable record whose `bootstrap` value is malformed rejects the
// whole RRset (RFC 9460 §2.2), with an error wrapping
// errBootstrapSVCBMalformed. With more than one usable record, the one with
// the lowest SvcPriority is read (RFC 9460 §2.4.1).
func readBootstrapSVCB(rrs []dns.RR) (adv bootstrapAdvert, found bool, ignored int, err error) {
	var best *dns.SVCB
	var bestMethods []uint8
	for _, rr := range rrs {
		svcb, ok := rr.(*dns.SVCB)
		if !ok {
			continue
		}
		if svcb.Priority == 0 || svcb.Target != "." {
			ignored++
			continue
		}
		data, ok := bootstrapSVCBValue(svcb)
		if !ok {
			continue
		}
		methods, derr := decodeBootstrapMethods(data)
		if derr != nil {
			return bootstrapAdvert{}, false, ignored, derr
		}
		if best == nil || svcb.Priority < best.Priority {
			best, bestMethods = svcb, methods
		}
	}
	if best == nil {
		return bootstrapAdvert{}, false, ignored, nil
	}
	adv.Methods = bestMethods
	for _, kv := range best.Value {
		switch v := kv.(type) {
		case *dns.SVCBAlpn:
			adv.Alpn = append(adv.Alpn, v.Alpn...)
		case *dns.SVCBPort:
			adv.Port = v.Port
		case *dns.SVCBDoHPath:
			adv.DoHPath = v.Template
		}
	}
	return adv, true, ignored, nil
}

// updateReceiverTransports is what the UPDATE Receiver announces about its
// encrypted transports in the bootstrap SVCB record: alpn, and port and
// dohpath where needed. The zero value announces none.
type updateReceiverTransports struct {
	Alpn    []string
	Port    uint16
	DoHPath string
}

// updateReceiverAlpn is the ALPN of each encrypted transport, in the order
// they are announced (RFC 9461 §4.1 for DoT and DoH, RFC 9250 §4.1 for DoQ).
// DoH is named by its HTTP version: h2 always, and h3 after the rest when the
// DoH port announced serves HTTP/3 too (deriveUpdateReceiverTransports).
var updateReceiverAlpn = []struct{ transport, alpn string }{
	{"dot", "dot"},
	{"doq", "doq"},
	{"doh", "h2"},
}

// deriveUpdateReceiverTransports derives the bootstrap SVCB's alpn, port and
// dohpath from the listeners: block. The UPDATE Receiver is this server's DNS
// service, which takes an UPDATE over every transport the listeners offer, on
// the listener addresses that also carry the TCP service the DSYNC record
// names.
//
// One SVCB record has one `port` for all its `alpn` values, and without it
// each transport is on its default port (853 for DoT and DoQ, 443 for DoH).
// So (tdns choice):
//   - every encrypted transport listens on its default port: all of them,
//     no port;
//   - all of them listen on one other port: all of them, with that port (the
//     lowest, should they share several);
//   - otherwise: only the transports that listen on their default port, no
//     port.
//
// A transport with no ports listed listens on its default port, as the
// engines do. Without a certificate and key the encrypted listeners do not
// start, so nothing is announced; nor when the files are named but missing
// (updateReceiverTransportsFor).
//
// With DoH announced, h3 joins the alpn when listeners.ports.doh-h3 lists the
// DoH port the record names (its port, or 443), as in the transport signal
// (withDoHKeys): the HTTP/3 listener there serves the same handler, UPDATE
// included. It comes from the configuration, not from whether the UDP socket
// bound; a client that fails HTTP/3 falls back to the h2 beside it.
func deriveUpdateReceiverTransports(l ListenersConf) updateReceiverTransports {
	if l.CertFile == "" || l.KeyFile == "" {
		return updateReceiverTransports{}
	}
	var on []encryptedListener
	for _, t := range updateReceiverAlpn {
		if !CaseFoldContains(l.Transports, t.transport) {
			continue
		}
		var ports []uint16
		switch t.transport {
		case "dot":
			ports = l.Ports.DoT
		case "doq":
			ports = l.Ports.DoQ
		case "doh":
			ports = l.Ports.DoH
		}
		if len(ports) == 0 {
			ports = []uint16{signalStandardPorts[t.transport]}
		}
		on = append(on, encryptedListener{t.transport, t.alpn, ports})
	}

	var chosen []encryptedListener
	var port uint16
	switch {
	case len(on) == 0:
	case !slices.ContainsFunc(on, func(o encryptedListener) bool { return !o.onDefaultPort() }):
		chosen = on
	case commonListenerPort(on) != 0:
		chosen, port = on, commonListenerPort(on)
	default:
		for _, o := range on {
			if o.onDefaultPort() {
				chosen = append(chosen, o)
			}
		}
	}

	var tr updateReceiverTransports
	doh := false
	for _, o := range chosen {
		tr.Alpn = append(tr.Alpn, o.alpn)
		if o.transport == "doh" {
			doh = true
			// RFC 9461 §5: a URI template relative to the endpoint, with the
			// "dns" variable. The listener answers on one literal path.
			path := l.DoHPath
			if path == "" {
				path = DefaultDoHPath
			}
			tr.DoHPath = path + "{?dns}"
		}
	}
	if doh {
		dohPort := port
		if dohPort == 0 {
			dohPort = signalStandardPorts["doh"]
		}
		if l.dohH3On(dohPort) {
			tr.Alpn = append(tr.Alpn, "h3")
		}
	}
	if len(tr.Alpn) > 0 {
		tr.Port = port
	}
	return tr
}

// encryptedListener is one encrypted transport the listeners offer, with the
// ports it listens on.
type encryptedListener struct {
	transport, alpn string
	ports           []uint16
}

func (o encryptedListener) onDefaultPort() bool {
	return slices.Contains(o.ports, signalStandardPorts[o.transport])
}

// commonListenerPort is the lowest port every listener of on listens on, or
// 0 when they share none.
func commonListenerPort(on []encryptedListener) uint16 {
	if len(on) == 0 {
		return 0
	}
	var best uint16
	for _, p := range on[0].ports {
		shared := !slices.ContainsFunc(on[1:], func(o encryptedListener) bool { return !slices.Contains(o.ports, p) })
		if shared && (best == 0 || p < best) {
			best = p
		}
	}
	return best
}

// updateReceiverTransportsFor is what the bootstrap SVCB announces for the
// listeners: block of conf: deriveUpdateReceiverTransports, or nothing when
// the listener cert check (validateListenerCerts, run earlier in the same
// parse) found the certfile or keyfile missing or out of reach (os.Stat
// fails). The DNS engine then starts no encrypted listener, so there is none
// to announce.
//
// Not covered: a file that is there but that the engine cannot read (its own
// permissions) or load as a certificate and key, and a listener that fails
// to bind. The
// record then names a transport that is not open; a child that cannot reach
// it uses TCP (draft-ietf-dnsop-delegation-mgmt-via-ddns-03 §"Publishing
// Supported Bootstrap Methods").
func updateReceiverTransportsFor(conf *Config) updateReceiverTransports {
	for _, e := range conf.Internal.ServerErrors.List() {
		if e.Category == ErrCatConfig && e.Subtype == ErrSubCertMissing {
			return updateReceiverTransports{}
		}
	}
	return deriveUpdateReceiverTransports(conf.Listeners)
}

// updateReceiverTransportsLive holds the encrypted transports the bootstrap
// SVCB announces: derived from the listeners: block the DNS engine started
// with. A changed listeners: block takes a restart, so a reload leaves it as
// it is rather than announcing listeners that are not open
// (setUpdateReceiverTransports is called on the first parse only).
var updateReceiverTransportsLive atomic.Pointer[updateReceiverTransports]

func setUpdateReceiverTransports(tr updateReceiverTransports) {
	updateReceiverTransportsLive.Store(&tr)
}

// currentUpdateReceiverTransports is what the bootstrap SVCB announces now;
// none before the first parse.
func currentUpdateReceiverTransports() updateReceiverTransports {
	if tr := updateReceiverTransportsLive.Load(); tr != nil {
		return *tr
	}
	return updateReceiverTransports{}
}
