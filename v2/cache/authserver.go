/*
 * Copyright (c) 2024 Johan Stenstam, johani@johani.org
 */
package cache

import (
	"fmt"
	"log"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	core "github.com/johanix/tdns/v2/core"
)

// AddressBackoff tracks backoff state for a single (address, transport) tuple.
// Used to avoid repeatedly querying addresses that don't respond or have routing issues.
type AddressBackoff struct {
	NextTry      time.Time // When this address can be tried again
	FailureCount uint8     // Number of consecutive failures (1 = first failure, 2+ = second+ failure)
	LastError    string    // Last error message (stored when debug mode is enabled)
	// lame is whether the backoff holds the address back as lame or broken
	// (RcodeIsLame) rather than on the ordinary failure schedule. A lame
	// address is not probed while it is in backoff (claimProbe).
	lame bool
	// probeUntil is when the last probe of the address while it is in
	// backoff (ClaimEndpointBackoffProbe) stops holding the next one back.
	probeUntil time.Time
}

// AddrXport keys backoff state by both address and transport. A timeout on
// (1.2.3.4:53, DoT) does not poison (1.2.3.4:53, Do53) or vice versa: that
// would conflate problems with the TLS path with problems with the address.
//
// Port is the port the attempt dialed, 0 for the transport's default, at the
// server's own address and at a target's alike (endpoint.go): a udp endpoint
// on port 5353 that fails does not back off the fallback on port 53, one
// host's endpoints on different ports are backed off apart, and a changed
// port starts clean. Addr is always a bare IP.
type AddrXport struct {
	Addr      string
	Port      uint16
	Transport core.Transport
}

// HostPort is the key's address with its port joined on, as dialed: the
// bare address for the transport's default port.
func (k AddrXport) HostPort() string {
	return JoinDialAddr(k.Addr, k.Port)
}

// RTTEstimate is an exponentially-weighted moving average of observed
// round-trip times for one (address, transport) tuple. It feeds the
// prioritizeServers sort so the IMR prefers faster paths.
type RTTEstimate struct {
	EMA          time.Duration // exponential moving average
	Samples      uint32        // number of samples folded in
	LastSample   time.Duration // most recent observation
	LastSampleAt time.Time     // wall-clock time of LastSample
}

type AuthServer struct {
	Name string
	// Addrs holds BARE IP literals (e.g. "192.0.2.1" or "2001:db8::1"),
	// NOT host:port. DialAddr joins a port the latest oots signal assigned
	// to the transport being dialed at the server's own name (endpoint.go),
	// udp and tcp included; otherwise the client adds its default
	// via net.JoinHostPort(addr, c.Port). A port joined on here would be
	// joined on again ("[1.2.3.4:53]:853"), and an IPv6 address kept in
	// brackets was wrapped twice ("[[2001:db8::1]]:853"): AddAddr and
	// SetAddrs store an address in brackets bare and refuse one that carries
	// a port (bareAddr). Always pass bare IPs.
	Addrs []string
	// TransportSignal is configuration only, a stub's (AddStub): its
	// transports and their weights as a string, e.g. "doq:30,dot:70". What
	// the server holds is its signal.
	TransportSignal string   `yaml:"transport" mapstructure:"transport"`
	ConnMode        ConnMode `yaml:"connmode" mapstructure:"connmode"`
	// signal is the transport signal the server holds (ServerSignal):
	// replaced whole under mu, read without it.
	signal atomic.Pointer[ServerSignal]
	// Stats (guarded by mu)
	mu                 sync.Mutex
	TransportCounters  map[core.Transport]uint64                    // queries ATTEMPTED per transport (transport chosen)
	UsedCounters       map[core.Transport]uint64                    // queries whose answer was CARRIED, by actual wire transport
	LastUsed           map[core.Transport]time.Time                 // when an answer was last CARRIED, by actual wire transport
	UsedByClass        [NumTrafficClasses]map[core.Transport]uint64 // UsedCounters split by whose query it was
	FailedCounters     map[core.Transport]uint64                    // attempts that ERRORED, by actual wire transport (see tryServer)
	TruncatedCount     uint64                                       // Do53/UDP responses TC=1 truncated and retried over TCP
	H3UsedByClass      [NumTrafficClasses]uint64                    // DoH answers carried over HTTP/3, by whose query it was (in UsedCounters as DoH too)
	fails              []FailDetail                                 // the latest distinct fails, latest first (RecordFail)
	evictedFails       []EvictedFail                                // on the holder of the evicted instances' counts only: their fails (addEvictedFailsLocked)
	H3FailedCount      uint64                                       // DoH attempts over HTTP/3 that failed, whether HTTP/2 then answered or not
	RedirectedCounters map[core.Transport]uint64                    // answers a redirect target carried for this server, by actual wire transport (the target's instance counts them as used)
	IgnoredRedirects   uint64                                       // signal records with a target ignored for want of a Secure path
	Src                string                                       // "answer", "glue", "hint", "priming", "stub", ...
	// configuredAddrs holds the addresses the operator configured for this
	// server (a stub's, via AddStub), in canonical form. Addresses added
	// later, from glue or a lookup, are not in it.
	configuredAddrs map[string]struct{}
	// families is the policy of the cache that created the server
	// (familyPolicy): AddAddr and SetAddrs drop an address of a family it
	// leaves out. Nil allows every family.
	families *familyPolicy
	Expire   time.Time
	Debug    bool // If true, store error messages in AddressBackoff.LastError
	// Backoff tracking (guarded by mu). Keyed by (address, transport): a
	// failure on (1.2.3.4:53, DoT) does not block (1.2.3.4:53, Do53).
	AddressBackoffs map[AddrXport]*AddressBackoff
	// RTT estimates (guarded by mu). Used by prioritizeServers to prefer
	// faster (address, transport) tuples.
	RTTEstimates map[AddrXport]*RTTEstimate
	// lastUse is when GetOrCreateAuthServer last handed the instance out,
	// on the cache's use clock: what the auth-server slots evict by.
	lastUse atomic.Uint64
	// handedOut is the same moment as elapsed time since authServerEpoch,
	// in nanoseconds: an instance handed out within the auth-server hold is
	// not evicted (authserver_slots.go).
	handedOut atomic.Int64
	// foldedInto is set, under mu, when the instance is evicted from
	// AuthServerMap: its counters were folded into that holder of the
	// evicted instances' counts, and whatever a query still holding the
	// instance counts afterwards goes there too (retire).
	foldedInto *AuthServer
}

// NewAuthServer creates a new AuthServer instance with default values.
// The name parameter is required and identifies the nameserver.
// All other fields are initialized with safe defaults:
//   - the signal: BuildSignal's default, transports [TransportDo53] (ALPN
//     ["do53"]), no weights, nothing received
//   - Src: "unknown"
//   - ConnMode: ConnModeLegacy
//   - Other fields: nil or zero values
func NewAuthServer(name string) *AuthServer {
	if name == "" {
		log.Printf("NewAuthServer: called with empty name, returning nil")
		return nil
	}
	as := &AuthServer{
		Name:     name,
		Src:      "unknown",
		ConnMode: ConnModeLegacy,
	}
	as.signal.Store(BuildSignal(SignalSpec{}))
	return as
}

func (as *AuthServer) ConnectionMode() ConnMode {
	if as == nil {
		return ConnModeLegacy
	}
	as.mu.Lock()
	defer as.mu.Unlock()
	return as.ConnMode
}

// GetAddrs returns a copy of the addresses slice. Thread-safe.
func (as *AuthServer) GetAddrs() []string {
	if as == nil {
		return nil
	}
	as.mu.Lock()
	defer as.mu.Unlock()
	if len(as.Addrs) == 0 {
		return nil
	}
	addrs := make([]string, len(as.Addrs))
	copy(addrs, as.Addrs)
	return addrs
}

// bareAddr is addr as Addrs holds it: a bare IP. An address in brackets,
// "[2001:db8::1]", is the bare one: the client adds the brackets when it
// joins the port, and kept in them, the address was wrapped twice,
// "[[2001:db8::1]]:853", and could not be dialed (#1203). An address that
// carries a port is refused (ok false): the port is the transport's, or the
// one the server's signal gives (DialAddr), and one joined on here would be
// joined on again. So is the empty string.
func bareAddr(addr string) (string, bool) {
	addr = unbracket(addr)
	if _, _, err := net.SplitHostPort(addr); err == nil {
		return "", false
	}
	return addr, addr != ""
}

// unbracket is addr without the brackets around it, "[2001:db8::1]" →
// "2001:db8::1", and anything else unchanged. "[2001:db8::1]:853" is not in
// brackets as a whole and is left as it is.
func unbracket(addr string) string {
	if n := len(addr); n > 2 && addr[0] == '[' && addr[n-1] == ']' {
		return addr[1 : n-1]
	}
	return addr
}

// bareAddrs returns the addresses in addrs as Addrs holds them (bareAddr),
// and those it refuses for carrying a port. An empty address is in neither.
func bareAddrs(addrs []string) (kept, refused []string) {
	for _, a := range addrs {
		if b, ok := bareAddr(a); ok {
			kept = append(kept, b)
		} else if a != "" {
			refused = append(refused, a)
		}
	}
	return kept, refused
}

// AddAddr adds an address if it doesn't already exist, and if the server's
// address-family policy allows it. The address is stored bare, and one that
// carries a port is not added (bareAddr). Thread-safe.
func (as *AuthServer) AddAddr(addr string) {
	addr, ok := bareAddr(addr)
	if as == nil || !ok || !as.families.allows(addr) {
		return
	}
	as.mu.Lock()
	defer as.mu.Unlock()
	for _, a := range as.Addrs {
		if a == addr {
			return // Already exists
		}
	}
	as.Addrs = append(as.Addrs, addr)
}

// SetAddrs sets the addresses slice, stored bare, less those that carry a
// port (bareAddr) and those the server's address-family policy leaves out.
// Thread-safe.
func (as *AuthServer) SetAddrs(addrs []string) {
	if as == nil {
		return
	}
	addrs, _ = bareAddrs(addrs)
	addrs = as.families.filter(addrs)
	as.mu.Lock()
	defer as.mu.Unlock()
	if len(addrs) == 0 {
		as.Addrs = nil
		return
	}
	as.Addrs = make([]string, len(addrs))
	copy(as.Addrs, addrs)
}

// canonicalAddr returns an IP literal in canonical form ("0:0::1" → "::1"),
// one in brackets included, and anything else unchanged.
func canonicalAddr(addr string) string {
	if b, ok := bareAddr(addr); ok {
		addr = b
	}
	if ip := net.ParseIP(addr); ip != nil {
		return ip.String()
	}
	return addr
}

// hasConfiguredAddrs reports whether the operator configured addresses for
// this server. Those addresses stay when a learned delegation expires.
func (as *AuthServer) hasConfiguredAddrs() bool {
	if as == nil {
		return false
	}
	as.mu.Lock()
	defer as.mu.Unlock()
	return len(as.configuredAddrs) > 0
}

// SetConfiguredAddrs records addrs as the addresses the operator configured
// for this server. Thread-safe.
func (as *AuthServer) SetConfiguredAddrs(addrs []string) {
	if as == nil {
		return
	}
	as.mu.Lock()
	defer as.mu.Unlock()
	as.configuredAddrs = make(map[string]struct{}, len(addrs))
	for _, a := range addrs {
		as.configuredAddrs[canonicalAddr(a)] = struct{}{}
	}
}

// IsConfiguredAddr reports whether the operator configured addr for this
// server (SetConfiguredAddrs). Thread-safe.
func (as *AuthServer) IsConfiguredAddr(addr string) bool {
	if as == nil {
		return false
	}
	as.mu.Lock()
	defer as.mu.Unlock()
	_, ok := as.configuredAddrs[canonicalAddr(addr)]
	return ok
}

// GetAlpn returns the names of the transports the server's signal holds.
// Thread-safe.
func (as *AuthServer) GetAlpn() []string {
	return cloneSlice(as.Signal().Alpn)
}

// GetTransports returns the transports the server's signal holds.
// Thread-safe.
func (as *AuthServer) GetTransports() []core.Transport {
	return cloneSlice(as.Signal().Transports)
}

// SetTransports replaces the transports the server's signal holds, and
// nothing else. Thread-safe.
func (as *AuthServer) SetTransports(transports []core.Transport) {
	as.updateSignal(func(sig *ServerSignal) { sig.Transports = cloneSlice(transports) })
}

// SetTransportsIfNone sets the transports only when the server has none,
// checking and setting under one lock so that a transport signal installed
// meanwhile is not replaced. Thread-safe.
func (as *AuthServer) SetTransportsIfNone(transports []core.Transport) {
	if len(transports) == 0 {
		return
	}
	as.updateSignal(func(sig *ServerSignal) {
		if len(sig.Transports) == 0 {
			sig.Transports = cloneSlice(transports)
		}
	})
}

// GetSrc returns the source string. Thread-safe.
func (as *AuthServer) GetSrc() string {
	if as == nil {
		return ""
	}
	as.mu.Lock()
	defer as.mu.Unlock()
	return as.Src
}

// SetSrc sets the source string if it's more specific than the current value. Thread-safe.
func (as *AuthServer) SetSrc(src string) {
	if as == nil || src == "" {
		return
	}
	as.mu.Lock()
	defer as.mu.Unlock()
	if as.Src == "" || as.Src == "unknown" {
		as.Src = src
	}
}

// ForceSetSrc sets the source string unconditionally. Thread-safe.
func (as *AuthServer) ForceSetSrc(src string) {
	if as == nil {
		return
	}
	as.mu.Lock()
	defer as.mu.Unlock()
	as.Src = src
}

// GetDebug returns the debug flag. Thread-safe.
func (as *AuthServer) GetDebug() bool {
	if as == nil {
		return false
	}
	as.mu.Lock()
	defer as.mu.Unlock()
	return as.Debug
}

// SetDebug sets the debug flag. Thread-safe.
func (as *AuthServer) SetDebug(debug bool) {
	if as == nil {
		return
	}
	as.mu.Lock()
	defer as.mu.Unlock()
	as.Debug = debug
}

// PromoteDebug sets debug to true if not already set. Thread-safe.
func (as *AuthServer) PromoteDebug() {
	if as == nil {
		return
	}
	as.mu.Lock()
	defer as.mu.Unlock()
	if !as.Debug {
		as.Debug = true
	}
}

// GetExpire returns the expiration time. Thread-safe.
func (as *AuthServer) GetExpire() time.Time {
	if as == nil {
		return time.Time{}
	}
	as.mu.Lock()
	defer as.mu.Unlock()
	return as.Expire
}

// SetExpire sets the expiration time. Thread-safe.
func (as *AuthServer) SetExpire(expire time.Time) {
	if as == nil {
		return
	}
	as.mu.Lock()
	defer as.mu.Unlock()
	as.Expire = expire
}

// GetTransportWeights returns a copy of the weights the server's signal
// holds. Thread-safe.
func (as *AuthServer) GetTransportWeights() map[core.Transport]uint8 {
	return copyMap(as.Signal().Weights)
}

// SetTransportWeight sets one weight of the server's signal, and nothing
// else. Thread-safe.
func (as *AuthServer) SetTransportWeight(t core.Transport, weight uint8) {
	as.updateSignal(func(sig *ServerSignal) {
		w := copyMap(sig.Weights)
		if w == nil {
			w = map[core.Transport]uint8{}
		}
		w[t] = weight
		sig.Weights = w
	})
}

// SetTransportWeights replaces the weights of the server's signal, and
// nothing else. Thread-safe.
func (as *AuthServer) SetTransportWeights(weights map[core.Transport]uint8) {
	as.updateSignal(func(sig *ServerSignal) { sig.Weights = copyMap(weights) })
}

// SetTransportSignal installs the parts given as the server's signal, as
// they are: for a state no decoded signal gives (tests, mostly). A signal
// decoded from where it came is built by BuildSignal and installed with
// InstallSignal. The arguments are the caller's to give away. Thread-safe.
func (as *AuthServer) SetTransportSignal(transports []core.Transport, alpn []string, weights map[core.Transport]uint8, received *ReceivedSignal) {
	as.InstallSignal(nil, &ServerSignal{Transports: transports, Alpn: alpn, Weights: weights, Received: received,
		Endpoints: endpointsFromReceived(received)})
}

// dialPorts copies the ports a signal assigns, dropping a zero. udp and tcp
// take a port like the other transports (the alternative-endpoint design,
// section 2). Nil when nothing remains, which is what clears the previous
// ports.
func dialPorts(ports map[core.Transport]uint16) map[core.Transport]uint16 {
	if len(ports) == 0 {
		return nil
	}
	out := make(map[core.Transport]uint16, len(ports))
	for t, p := range ports {
		if p == 0 {
			continue
		}
		out[t] = p
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// GetTransportPort returns the non-default port the latest signal assigned to
// t, at the server's own name or at a target, or 0 when t keeps its usual
// port. Do53 and Do53TCP are separate: forced TCP never dials the port of the
// udp endpoint. Thread-safe.
func (as *AuthServer) GetTransportPort(t core.Transport) uint16 {
	return as.GetTransportEndpoint(t).Port
}

// GetTransportPorts returns the ports the latest signal assigned, by
// transport, whatever name each is at. Thread-safe.
func (as *AuthServer) GetTransportPorts() map[core.Transport]uint16 {
	var out map[core.Transport]uint16
	for t, ep := range as.GetTransportEndpoints() {
		if ep.Port == 0 {
			continue
		}
		if out == nil {
			out = map[core.Transport]uint16{}
		}
		out[t] = ep.Port
	}
	return out
}

// DialAddr is the address to pass to Exchange for transport t at the server's
// own address addr, a bare IP: addr with the port t is dialed at there joined
// on (SelfPort), or addr alone, where the client adds its default port. A
// transport redirected to a target is dialed through the endpoint instead
// (tryServer). Backoff and RTT are keyed by address, port and transport
// (AddrXport), not by this string.
func (as *AuthServer) DialAddr(addr string, t core.Transport) string {
	return JoinDialAddr(addr, as.SelfPort(t))
}

// JoinDialAddr is addr, a bare IP, with port joined onto it; addr alone for
// port 0, where the client adds the transport's default. An address in
// brackets is taken as the bare one: JoinHostPort adds the brackets an IPv6
// address needs, and joined as it is, it was wrapped twice,
// "[[2001:db8::1]]:8853", which neither SplitHostPort nor Dial accepts
// (#1203). Addrs holds bare IPs (bareAddr), but a caller may pass another.
func JoinDialAddr(addr string, port uint16) string {
	addr = unbracket(addr)
	if port == 0 {
		return addr
	}
	return net.JoinHostPort(addr, strconv.Itoa(int(port)))
}

// GetReceivedSignal returns a copy of the signal as received, or nil.
// Thread-safe.
func (as *AuthServer) GetReceivedSignal() *ReceivedSignal {
	return as.Signal().Received.clone()
}

// SnapshotCounters returns a copy of the per-transport counters.
func (as *AuthServer) SnapshotCounters() map[core.Transport]uint64 {
	if as == nil {
		return nil
	}
	as.mu.Lock()
	defer as.mu.Unlock()
	out := make(map[core.Transport]uint64, len(as.TransportCounters))
	for t, c := range as.TransportCounters {
		out[t] = c
	}
	return out
}

// SnapshotAddressBackoffs returns a copy of the (address, transport) backoff
// map. Only includes entries that are currently in backoff (NextTry > now).
func (as *AuthServer) SnapshotAddressBackoffs(now time.Time) map[AddrXport]*AddressBackoff {
	if as == nil {
		return nil
	}
	as.mu.Lock()
	defer as.mu.Unlock()
	if len(as.AddressBackoffs) == 0 {
		return nil
	}
	snap := make(map[AddrXport]*AddressBackoff)
	for key, backoff := range as.AddressBackoffs {
		if backoff.NextTry.After(now) {
			snap[key] = &AddressBackoff{
				NextTry:      backoff.NextTry,
				FailureCount: backoff.FailureCount,
				LastError:    backoff.LastError,
			}
		}
	}
	if len(snap) == 0 {
		return nil
	}
	return snap
}

func (as *AuthServer) IncrementTransportCounter(t core.Transport) {
	if as == nil {
		return
	}
	as.mu.Lock()
	defer as.mu.Unlock()
	if as.foldedInto != nil {
		as.foldedInto.IncrementTransportCounter(t)
		return
	}
	if as.TransportCounters == nil {
		as.TransportCounters = make(map[core.Transport]uint64)
	}
	as.TransportCounters[t]++
}

// IncrementUsedCounter records that a query's answer was carried over transport
// t — the ACTUAL wire transport, which for Do53 may be Do53TCP after a fallback.
//
// class says whose query it was: a client's, by the PRIVACY level it carried,
// or the resolver's own.
func (as *AuthServer) IncrementUsedCounter(t core.Transport, class TrafficClass) {
	as.incrementUsed(t, class, false)
}

// IncrementUsedOverH3 records one DoH answer carried over HTTP/3, for a
// query of class: a DoH answer, as IncrementUsedCounter counts it, and one
// over HTTP/3 beside it, both under one lock. A reset (TakeTransportStats)
// then never falls between the two, which would leave a period with the
// HTTP/3 answer and not the DoH answer it is part of. Thread-safe.
func (as *AuthServer) IncrementUsedOverH3(class TrafficClass) {
	as.incrementUsed(core.TransportDoH, class, true)
}

// incrementUsed is IncrementUsedCounter, and with h3 IncrementUsedOverH3.
func (as *AuthServer) incrementUsed(t core.Transport, class TrafficClass, h3 bool) {
	if as == nil {
		return
	}
	if class >= NumTrafficClasses {
		class = ClassInternal
	}
	now := time.Now()
	as.mu.Lock()
	defer as.mu.Unlock()
	if as.foldedInto != nil {
		as.foldedInto.incrementUsed(t, class, h3)
		return
	}
	if as.UsedCounters == nil {
		as.UsedCounters = make(map[core.Transport]uint64)
		as.LastUsed = make(map[core.Transport]time.Time)
	}
	as.UsedCounters[t]++
	as.LastUsed[t] = now
	if as.UsedByClass[class] == nil {
		as.UsedByClass[class] = make(map[core.Transport]uint64)
	}
	as.UsedByClass[class][t]++
	if h3 {
		as.H3UsedByClass[class]++
	}
}

// IncrementFailedCounter records a failed attempt over transport t (e.g. an
// unreachable DoQ the server advertised). tryServer passes the actual wire
// transport, so a TC=1-then-TCP failure counts against Do53TCP.
func (as *AuthServer) IncrementFailedCounter(t core.Transport) {
	if as == nil {
		return
	}
	as.mu.Lock()
	defer as.mu.Unlock()
	if as.foldedInto != nil {
		as.foldedInto.IncrementFailedCounter(t)
		return
	}
	as.countFailedLocked(t)
}

// countFailedLocked is IncrementFailedCounter for a caller holding mu.
func (as *AuthServer) countFailedLocked(t core.Transport) {
	if as.FailedCounters == nil {
		as.FailedCounters = make(map[core.Transport]uint64)
	}
	as.FailedCounters[t]++
}

// IncrementH3Failed records one DoH attempt over HTTP/3 that failed,
// whether HTTP/2 then answered or not. Thread-safe.
func (as *AuthServer) IncrementH3Failed() {
	if as == nil {
		return
	}
	as.mu.Lock()
	defer as.mu.Unlock()
	if as.foldedInto != nil {
		as.foldedInto.IncrementH3Failed()
		return
	}
	as.H3FailedCount++
}

// H3Used is the DoH answers carried over HTTP/3, whoever's queries they were.
func (ts TransportStats) H3Used() uint64 {
	var n uint64
	for _, c := range ts.H3UsedByClass {
		n += c
	}
	return n
}

// IncrementTruncated records one Do53/UDP response that was TC=1 truncated and
// retried over TCP (a size-driven upgrade, not a failure).
func (as *AuthServer) IncrementTruncated() {
	if as == nil {
		return
	}
	as.mu.Lock()
	defer as.mu.Unlock()
	if as.foldedInto != nil {
		as.foldedInto.IncrementTruncated()
		return
	}
	as.TruncatedCount++
}

// TransportStats is a consistent point-in-time snapshot of a server's
// per-transport usage counters plus its truncation count. Attempted = queries
// initiated (by the transport chosen); Used = queries whose answer was carried
// (by the actual wire transport), and LastUsed when each was last; Failed =
// attempts that errored (by the actual wire transport); Truncated = Do53/UDP
// responses TC=1 truncated and retried over TCP; H3UsedByClass = DoH answers
// carried over HTTP/3 (counted in Used as doh too), by TrafficClass;
// H3Failed = DoH attempts over HTTP/3 that failed.
type TransportStats struct {
	Attempted     map[core.Transport]uint64
	Used          map[core.Transport]uint64
	UsedByClass   [NumTrafficClasses]map[core.Transport]uint64 // Used, split by TrafficClass
	LastUsed      map[core.Transport]time.Time
	Failed        map[core.Transport]uint64
	Fails         []FailDetail  // the latest distinct fails, latest first (RecordFail); their counts may add up to less than Failed
	EvictedFails  []EvictedFail // in the evicted instances' total only: their fails, latest first
	Truncated     uint64
	H3UsedByClass [NumTrafficClasses]uint64
	H3Failed      uint64
	// Redirected counts the answers a redirect target, a name other than the
	// server's own, carried for this server. They are counted as used on the
	// target's own instance, not in this Used.
	Redirected map[core.Transport]uint64
	// IgnoredRedirects counts signal records with a target that were ignored
	// because their path was not Secure (R1, R5).
	IgnoredRedirects uint64
}

// SnapshotTransportStats returns a consistent copy of all per-transport usage
// counters and the truncation count under a single lock.
func (as *AuthServer) SnapshotTransportStats() TransportStats {
	var ts TransportStats
	if as == nil {
		return ts
	}
	as.mu.Lock()
	defer as.mu.Unlock()
	ts.Attempted = copyMap(as.TransportCounters)
	ts.Used = copyMap(as.UsedCounters)
	for c := range as.UsedByClass {
		ts.UsedByClass[c] = copyMap(as.UsedByClass[c])
	}
	ts.LastUsed = copyMap(as.LastUsed)
	ts.Failed = copyMap(as.FailedCounters)
	ts.Fails, ts.EvictedFails = cloneSlice(as.fails), cloneSlice(as.evictedFails)
	ts.Truncated = as.TruncatedCount
	ts.H3UsedByClass, ts.H3Failed = as.H3UsedByClass, as.H3FailedCount
	ts.Redirected = copyMap(as.RedirectedCounters)
	ts.IgnoredRedirects = as.IgnoredRedirects
	return ts
}

// TakeTransportStats returns the same snapshot as SnapshotTransportStats and
// clears the counters in the same step, so that no query counted between the
// two is lost: it lands either in this snapshot or in the next period.
func (as *AuthServer) TakeTransportStats() TransportStats {
	if as == nil {
		return TransportStats{}
	}
	as.mu.Lock()
	defer as.mu.Unlock()
	return as.takeTransportStatsLocked()
}

// takeTransportStatsLocked is TakeTransportStats for a caller holding mu.
func (as *AuthServer) takeTransportStatsLocked() TransportStats {
	// The maps are handed over, not copied: the counters start again from nil.
	ts := TransportStats{
		Attempted:     as.TransportCounters,
		Used:          as.UsedCounters,
		UsedByClass:   as.UsedByClass,
		LastUsed:      as.LastUsed,
		Failed:        as.FailedCounters,
		Fails:         as.fails,
		EvictedFails:  as.evictedFails,
		Truncated:     as.TruncatedCount,
		H3UsedByClass: as.H3UsedByClass,
		H3Failed:      as.H3FailedCount,
		Redirected:    as.RedirectedCounters,

		IgnoredRedirects: as.IgnoredRedirects,
	}
	as.TransportCounters, as.UsedCounters, as.LastUsed, as.FailedCounters = nil, nil, nil, nil
	as.fails, as.evictedFails = nil, nil
	as.UsedByClass = [NumTrafficClasses]map[core.Transport]uint64{}
	as.TruncatedCount = 0
	as.H3UsedByClass, as.H3FailedCount = [NumTrafficClasses]uint64{}, 0
	as.RedirectedCounters, as.IgnoredRedirects = nil, 0
	return ts
}

// cloneSlice is a copy of s; nil when s is empty.
func cloneSlice[T any](s []T) []T {
	if len(s) == 0 {
		return nil
	}
	return slices.Clone(s)
}

func copyMap[V any](m map[core.Transport]V) map[core.Transport]V {
	if len(m) == 0 {
		return nil
	}
	out := make(map[core.Transport]V, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

// SnapshotTransportCounters returns a thread-safe copy of the transport counters.
func (as *AuthServer) SnapshotTransportCounters() map[core.Transport]uint64 {
	if as == nil {
		return nil
	}
	as.mu.Lock()
	defer as.mu.Unlock()
	if as.TransportCounters == nil {
		return nil
	}
	snap := make(map[core.Transport]uint64, len(as.TransportCounters))
	for k, v := range as.TransportCounters {
		snap[k] = v
	}
	return snap
}

func (as *AuthServer) PromoteConnMode(target ConnMode) {
	if as == nil {
		return
	}
	as.mu.Lock()
	defer as.mu.Unlock()
	if as.ConnMode < target {
		as.ConnMode = target
	}
}

// IsAddrXportAvailable returns true if the (address, transport) tuple is not
// in backoff (or its backoff has expired). Thread-safe.
func (as *AuthServer) IsAddrXportAvailable(addr string, t core.Transport) bool {
	return as.IsEndpointAddrAvailable(addr, 0, t)
}

// IsEndpointAddrAvailable is IsAddrXportAvailable for an address at a port:
// an address of a redirected endpoint (AddrXport). Thread-safe.
func (as *AuthServer) IsEndpointAddrAvailable(addr string, port uint16, t core.Transport) bool {
	if as == nil {
		return false
	}
	as.mu.Lock()
	defer as.mu.Unlock()
	if as.AddressBackoffs == nil {
		return true
	}
	backoff, exists := as.AddressBackoffs[AddrXport{Addr: addr, Port: port, Transport: t}]
	if !exists {
		return true
	}
	return time.Now().After(backoff.NextTry)
}

// isRoutingError reports whether the error string indicates a
// host- or network-level routing failure ("no route to host" etc.).
// These are unlikely to recover on a short timescale, so the policy
// applies its RoutingFailure backoff (typically 1h) immediately.
func isRoutingError(err error) bool {
	if err == nil {
		return false
	}
	errStr := err.Error()
	return strings.Contains(errStr, "no route to host") ||
		strings.Contains(errStr, "network is unreachable") ||
		strings.Contains(errStr, "host unreachable")
}

// categorizeError selects a backoff duration based on (a) whether
// the error indicates a routing failure and (b) the previous backoff
// state for this address-key. nil prev means "first failure ever".
// Otherwise the duration grows geometrically per the current
// BackoffPolicy, capped at MaxFailure and randomised by JitterFraction.
func categorizeError(err error, prev *AddressBackoff) time.Duration {
	if isRoutingError(err) {
		return applyJitter(GetBackoffPolicy().RoutingFailure)
	}
	var count uint8
	if prev != nil {
		count = prev.FailureCount
	}
	return applyJitter(exponentialBackoff(count))
}

// RecordAddressFailure records a failure for the given (address, transport)
// tuple and applies a backoff per the active BackoffPolicy. Routing-class
// errors get an immediate long backoff; everything else uses an exponential
// schedule based on the previous failure count for this tuple. If as.Debug is
// true, the error message is stored in LastError. Thread-safe.
func (as *AuthServer) RecordAddressFailure(addr string, t core.Transport, err error) {
	as.RecordEndpointAddrFailure(addr, 0, t, err)
}

// RecordEndpointAddrFailure is RecordAddressFailure for an address at a port
// (AddrXport). Thread-safe.
func (as *AuthServer) RecordEndpointAddrFailure(addr string, port uint16, t core.Transport, err error) {
	if as == nil {
		return
	}
	as.mu.Lock()
	defer as.mu.Unlock()
	if as.AddressBackoffs == nil {
		as.AddressBackoffs = make(map[AddrXport]*AddressBackoff)
	}
	key := AddrXport{Addr: addr, Port: port, Transport: t}
	backoff, exists := as.AddressBackoffs[key]
	errMsg := ""
	if as.Debug && err != nil {
		errMsg = err.Error()
	}
	if !exists {
		as.AddressBackoffs[key] = &AddressBackoff{
			NextTry:      time.Now().Add(categorizeError(err, nil)),
			FailureCount: 1,
			LastError:    errMsg,
		}
		return
	}
	backoff.NextTry = time.Now().Add(categorizeError(err, backoff))
	backoff.LastError = errMsg
	backoff.lame = false
	if backoff.FailureCount < 255 {
		backoff.FailureCount++
	}
}

// RecordAddressFailureForRcode records a failure for the given
// (address, transport) tuple based on a DNS response code. NOTIMP is treated
// as a "broken implementation" signal and gets the full LameDelegation
// backoff immediately. Other rcodes follow the standard exponential
// schedule. Thread-safe.
func (as *AuthServer) RecordAddressFailureForRcode(addr string, t core.Transport, rcode uint8) {
	as.RecordEndpointAddrFailureForRcode(addr, 0, t, rcode)
}

// RecordEndpointAddrFailureForRcode is RecordAddressFailureForRcode for addr
// at port (0 for the transport's default). Thread-safe.
func (as *AuthServer) RecordEndpointAddrFailureForRcode(addr string, port uint16, t core.Transport, rcode uint8) {
	if as == nil {
		return
	}
	as.mu.Lock()
	defer as.mu.Unlock()
	as.recordEndpointRcode(AddrXport{Addr: addr, Port: port, Transport: t}, rcode)
}

// ReplaceEndpointAddrBackoffForRcode replaces the backoff of addr at port over
// t with rcode's, as RecordEndpointAddrSuccess and then
// RecordEndpointAddrFailureForRcode would, but in one critical section: no
// query comes in between to find the endpoint held back by neither. The
// failures booked before it are forgotten, as the server has answered.
// Thread-safe.
func (as *AuthServer) ReplaceEndpointAddrBackoffForRcode(addr string, port uint16, t core.Transport, rcode uint8) {
	if as == nil {
		return
	}
	as.mu.Lock()
	defer as.mu.Unlock()
	key := AddrXport{Addr: addr, Port: port, Transport: t}
	delete(as.AddressBackoffs, key)
	as.recordEndpointRcode(key, rcode)
}

// recordEndpointRcode is RecordEndpointAddrFailureForRcode for key, with
// as.mu held.
func (as *AuthServer) recordEndpointRcode(key AddrXport, rcode uint8) {
	if as.AddressBackoffs == nil {
		as.AddressBackoffs = make(map[AddrXport]*AddressBackoff)
	}
	backoff, exists := as.AddressBackoffs[key]

	lame := RcodeIsLame(rcode, false)
	var backoffDuration time.Duration
	if lame {
		backoffDuration = applyJitter(GetBackoffPolicy().LameDelegation)
	} else {
		var count uint8
		if exists {
			count = backoff.FailureCount
		}
		backoffDuration = applyJitter(exponentialBackoff(count))
	}
	errMsg := ""
	if as.Debug {
		errMsg = fmt.Sprintf("rcode=%d", rcode)
	}

	if !exists {
		as.AddressBackoffs[key] = &AddressBackoff{
			NextTry:      time.Now().Add(backoffDuration),
			FailureCount: 1,
			LastError:    errMsg,
			lame:         lame,
		}
		return
	}
	backoff.NextTry = time.Now().Add(backoffDuration)
	backoff.lame = lame
	if as.Debug {
		backoff.LastError = errMsg
	}
	if backoff.FailureCount < 255 {
		backoff.FailureCount++
	}
}

// RecordAddressSuccess clears any backoff for the given (address, transport)
// tuple. Thread-safe.
func (as *AuthServer) RecordAddressSuccess(addr string, t core.Transport) {
	as.RecordEndpointAddrSuccess(addr, 0, t)
}

// RecordEndpointAddrSuccess is RecordAddressSuccess for an address at a port
// (AddrXport). Thread-safe.
func (as *AuthServer) RecordEndpointAddrSuccess(addr string, port uint16, t core.Transport) {
	if as == nil {
		return
	}
	as.mu.Lock()
	defer as.mu.Unlock()
	if as.AddressBackoffs != nil {
		delete(as.AddressBackoffs, AddrXport{Addr: addr, Port: port, Transport: t})
	}
}

// ForgetAddressFailures clears the backoff of every address and transport of
// the server, as if none had failed. Thread-safe.
func (as *AuthServer) ForgetAddressFailures() {
	if as == nil {
		return
	}
	as.mu.Lock()
	defer as.mu.Unlock()
	as.AddressBackoffs = nil
}

// rttEMAAlpha is the smoothing factor for RTT EMA updates. Lower values
// react more slowly to changes; higher values are noisier. 0.25 gives
// each new sample 25% weight and 75% to the running average.
const rttEMAAlpha = 0.25

// rttDecayFactor is the per-pick decay applied to every OTHER tuple's
// EMA whenever RecordRTT is called for one tuple. Drives exploration:
// see the comment in RecordRTT. 0.98 (~2% per pick) gives a slow loser
// (200ms vs 20ms winner) ~114 picks of grace before it gets re-probed
// — fast enough to notice topology changes within a few minutes of
// steady traffic, slow enough to avoid thrashing.
const rttDecayFactor = 0.98

// RecordRTT folds a new observation into the running RTT estimate for the
// given (address, transport). Non-positive rtts are ignored. Thread-safe.
func (as *AuthServer) RecordRTT(addr string, t core.Transport, rtt time.Duration) {
	as.RecordEndpointAddrRTT(addr, 0, t, rtt)
}

// RecordEndpointAddrRTT is RecordRTT for an address at a port (AddrXport).
// Thread-safe.
func (as *AuthServer) RecordEndpointAddrRTT(addr string, port uint16, t core.Transport, rtt time.Duration) {
	if as == nil || rtt <= 0 {
		return
	}
	as.mu.Lock()
	defer as.mu.Unlock()
	if as.RTTEstimates == nil {
		as.RTTEstimates = make(map[AddrXport]*RTTEstimate)
	}
	key := AddrXport{Addr: addr, Port: port, Transport: t}
	r, ok := as.RTTEstimates[key]
	if !ok {
		r = &RTTEstimate{EMA: rtt, Samples: 1}
	} else {
		r.EMA = time.Duration(rttEMAAlpha*float64(rtt) + (1-rttEMAAlpha)*float64(r.EMA))
		if r.Samples < ^uint32(0) {
			r.Samples++
		}
	}
	r.LastSample = rtt
	r.LastSampleAt = time.Now()
	as.RTTEstimates[key] = r

	// Decay every OTHER tuple's EMA by rttDecayFactor. This is the
	// exploration mechanism: pure-greedy RTT sort would make a winning
	// tuple win forever, never re-probing its alternates even if they
	// have gotten faster (or the winner has gotten slower). Decaying
	// losers ~2% per pick of someone else means each loser's EMA drifts
	// toward zero at a rate proportional to traffic volume; once a
	// loser's decayed EMA dips below the winner's actual EMA, the sort
	// picks it, it gets a fresh sample, and the system either re-ranks
	// (it really did get faster) or partially restores its EMA via the
	// usual alpha=0.25 averaging (still slow — but now we know that
	// recently). Frequency of re-exploration auto-scales with query
	// rate: busy servers re-probe quickly, quiet ones slowly.
	//
	// A tuple whose last sample is older than the policy's MaxFailure is
	// dropped instead: GetEndpointAddrRTT no longer uses it, and keeping it
	// let the map grow by one key for every endpoint ever dialed, as a
	// target whose addresses rotate does over a long uptime.
	stale := GetBackoffPolicy().MaxFailure
	for okey, or := range as.RTTEstimates {
		if okey == key {
			continue
		}
		if r.LastSampleAt.Sub(or.LastSampleAt) > stale {
			delete(as.RTTEstimates, okey)
			continue
		}
		or.EMA = time.Duration(float64(or.EMA) * rttDecayFactor)
	}
}

// GetRTT returns the smoothed RTT estimate for the given (address, transport)
// tuple, and ok=true if a usable sample exists. Samples older than the
// active BackoffPolicy.MaxFailure are treated as expired (ok=false) so the
// sort path re-probes them. Thread-safe.
func (as *AuthServer) GetRTT(addr string, t core.Transport) (time.Duration, bool) {
	return as.GetEndpointAddrRTT(addr, 0, t)
}

// GetEndpointAddrRTT is GetRTT for an address at a port (AddrXport).
// Thread-safe.
func (as *AuthServer) GetEndpointAddrRTT(addr string, port uint16, t core.Transport) (time.Duration, bool) {
	if as == nil {
		return 0, false
	}
	as.mu.Lock()
	defer as.mu.Unlock()
	r, ok := as.RTTEstimates[AddrXport{Addr: addr, Port: port, Transport: t}]
	if !ok {
		return 0, false
	}
	if time.Since(r.LastSampleAt) > GetBackoffPolicy().MaxFailure {
		return 0, false
	}
	return r.EMA, true
}

// SnapshotRTTEstimates returns a copy of the RTT-estimate map. Useful for
// observability dumps. Thread-safe.
func (as *AuthServer) SnapshotRTTEstimates() map[AddrXport]*RTTEstimate {
	if as == nil {
		return nil
	}
	as.mu.Lock()
	defer as.mu.Unlock()
	if len(as.RTTEstimates) == 0 {
		return nil
	}
	snap := make(map[AddrXport]*RTTEstimate, len(as.RTTEstimates))
	for k, v := range as.RTTEstimates {
		snap[k] = &RTTEstimate{
			EMA:          v.EMA,
			Samples:      v.Samples,
			LastSample:   v.LastSample,
			LastSampleAt: v.LastSampleAt,
		}
	}
	return snap
}
