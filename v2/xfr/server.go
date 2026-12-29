package xfr

import (
	"context"
	"errors"
	"fmt"
	"log"
	"maps"
	"math/rand/v2"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	core "github.com/johanix/tdns/v2/core"
	edns0 "github.com/johanix/tdns/v2/edns0"
	"github.com/miekg/dns"
)

// This file is for a program that has no nameserver of its own: it serves
// zones it publishes and keeps copies of zones it pulls. Whatever else comes in
// goes to the program's default handler, if it has one (SetDefaultHandler).
// tdns/v2 does not use it; it has its own responders and refresh engine.

// ServerConfig is what a Server gets from the program around it.
type ServerConfig struct {
	// Security gives TLS and TSIG for the connections the Server opens, and
	// holds the key names zones may use; *Keys will do. nil: no keys.
	Security Security
	// Tsig verifies signed requests and signs the replies. nil: with the keys of
	// Security when that is a *Keys; otherwise every signed request is rejected.
	Tsig    dns.TsigProvider
	Serials SerialStore // where outbound serials are saved; nil: they are not
	Certs   CertCheck   // for the tls-* downstream-auth mechanisms; nil fails closed
	Timing  Timing      // when secondaries are refreshed
	Logger  *log.Logger // nil: log.Default()
}

// ZoneConfig describes one zone. A zone with Upstreams is pulled from them
// (secondary); one without is published by the program (primary).
type ZoneConfig struct {
	Name      string
	Upstreams []PeerConf // secondary: where to pull from
	// AllowNotify: who may NOTIFY a secondary. Empty: its upstreams, unsigned.
	AllowNotify    []AclEntry
	Notify         []PeerConf // whom to NOTIFY of a new version
	Downstreams    []AclEntry // who may transfer the zone from us; empty: nobody
	DownstreamAuth []string
	Sources        []string // addresses to send from, one per family

	// IxfrLimits bounds the history kept for outbound IXFR, until
	// Served.SetIxfrLimits changes it. A zone with no Downstreams keeps none
	// whatever this says: building it costs seconds on a large zone.
	IxfrLimits IxfrLimits
	// MaxRecords caps the records a transfer may leave a secondary with: data,
	// RRSIG, NSEC, the SOA once (count.go). 0, or less, is no cap. A transfer
	// that passes it is stopped as soon as it does, and one whose result would
	// pass it -- an IXFR that grows the zone -- is not installed. Either way
	// the zone keeps the copy it has, and the serial refused is not transferred
	// again until the upstream has a newer one, or the cap is raised above it
	// or turned off (Served.SetMaxRecords). Status reports the refusal
	// (ZoneStatus.Refused) and the round's error is a *CapError, then a
	// *CapHeldError while the zone waits (server_cap.go).
	MaxRecords int
	// OnUpdate is called with each new version of a secondary zone. When the
	// version was built from an IXFR delta, changed lists the owners where it
	// may differ from the one before: the apex and each owner the delta added or
	// removed a record at, in canonical form and sorted. An owner whose last
	// record was removed is in changed and not in snap. changed is nil when the
	// whole zone was transferred: then any owner may differ.
	OnUpdate func(snap *Snapshot, changed []string)
	// OnStatus is called for a secondary when its state changes (loaded,
	// expired, back) and when it starts or stops failing; Served.Status has the
	// same at any time. It is called from the zone's refresh loop, between
	// rounds, after OnUpdate.
	OnStatus func(ZoneStatus)
}

// Server holds a set of zones. The program owns the sockets: it calls Install on
// each of its own dns.Servers, and Run.
type Server struct {
	cfg     ServerConfig
	tracker *NotifyTracker

	mu    sync.RWMutex
	zones map[string]*Served
	// run is Run's context, nil when Run is not running: a zone added while it
	// runs gets its refresh loop from AddZone.
	run   context.Context
	ran   bool           // Run has been called
	loops sync.WaitGroup // the refresh loops
	// deflt gets the requests the Server does not answer; nil: they are refused.
	deflt atomic.Pointer[dns.Handler]
}

// Served is one zone of a Server.
type Served struct {
	Zone // configuration only; fixed once added

	server *Server
	conf   ZoneConfig
	cur    atomic.Pointer[held]
	limits atomic.Pointer[IxfrLimits]
	mu     sync.Mutex // serializes publishing
	wake   chan struct{}
	// stop ends the refresh loop, and stopped is closed when it has ended; both
	// nil without one. Guarded by server.mu.
	stop    context.CancelFunc
	stopped chan struct{}
	removed bool // guarded by mu
	// removing: RemoveZone is under way. Guarded by server.mu.
	removing bool
	last     atomic.Pointer[round]
	failed   bool // never loaded, and a round has failed; refresh loop only
	// maxRecords is the record cap, 0 for none: ZoneConfig.MaxRecords until
	// SetMaxRecords. refusal is the last transfer it refused, nil if none;
	// written by the refresh loop only (server_cap.go).
	maxRecords atomic.Int64
	refusal    atomic.Pointer[CapRefusal]

	// gate is the upstreams as the NOTIFY gate takes them, set when one is given
	// by name; named holds what each such name last resolved to, refresh loop
	// only.
	gate  atomic.Pointer[[]PeerConf]
	named map[string][]netip.Addr
}

// held is the version a zone has and when that was last shown current, as one
// value: a reader never takes one version with another's time.
type held struct {
	snap *Snapshot
	// confirmed: when an upstream last showed the secondary's copy current, in
	// Unix nanoseconds.
	confirmed int64
}

// current is the version the zone has, served or not; zero with none.
func (z *Served) current() held {
	if h := z.cur.Load(); h != nil {
		return *h
	}
	return held{}
}

// confirm records that an upstream has just shown the copy current. For a
// secondary, whose versions its refresh loop alone installs.
func (z *Served) confirm() {
	if snap := z.current().snap; snap != nil {
		z.cur.Store(&held{snap: snap, confirmed: time.Now().UnixNano()})
	}
}

// The shortest wait between two rounds, whatever Timing says.
const minimumRefresh = time.Second

func NewServer(cfg ServerConfig) *Server {
	if cfg.Logger == nil {
		cfg.Logger = log.Default()
	}
	if cfg.Security == nil {
		cfg.Security = &Keys{}
	}
	cfg.Timing = cfg.Timing.withDefaults()
	if cfg.Tsig == nil {
		keys, ok := cfg.Security.(*Keys)
		if !ok {
			keys = &Keys{} // none: every signed request is rejected
		}
		cfg.Tsig = keys.Provider()
	}
	return &Server{cfg: cfg, tracker: NewNotifyTracker(), zones: map[string]*Served{}}
}

// AddZone adds a zone, before Run or while it runs. A secondary added while Run
// runs is pulled at once. A zone's configuration cannot be changed: remove it and
// add it again, which transfers a secondary anew and loses a primary's history
// for IXFR. The TSIG keys it names must be ones Security has already.
func (s *Server) AddZone(conf ZoneConfig) (*Served, error) {
	name := core.CanonicalizeName(dns.Fqdn(conf.Name))
	if _, ok := dns.IsDomainName(name); !ok || conf.Name == "" {
		return nil, fmt.Errorf("xfr: bad zone name %q", conf.Name)
	}
	// The Server's own: the caller may do as it likes with its slices afterwards.
	conf.AllowNotify, conf.Downstreams = cloneACL(conf.AllowNotify), cloneACL(conf.Downstreams)
	conf.DownstreamAuth = slices.Clone(conf.DownstreamAuth)
	conf.Upstreams, conf.Notify = clonePeers(conf.Upstreams), clonePeers(conf.Notify)
	conf.Sources = slices.Clone(conf.Sources)
	var keyNames []string
	for _, acl := range [][]AclEntry{conf.AllowNotify, conf.Downstreams} {
		for _, e := range acl {
			if err := ValidateIPSpec(e.Prefix); err != nil {
				return nil, fmt.Errorf("xfr: zone %s: %w", name, err)
			}
			// The ACL reads "" as NOKEY; make accepting unsigned a choice.
			if e.Key == "" {
				return nil, fmt.Errorf("xfr: zone %s: ACL entry %s has no key; write NOKEY to accept unsigned", name, e.Prefix)
			}
			if e.Key != BLOCKED {
				keyNames = append(keyNames, e.Key)
			}
		}
	}
	for _, p := range slices.Concat(conf.Upstreams, conf.Notify) {
		keyNames = append(keyNames, p.Key)
	}
	for _, key := range keyNames {
		if _, _, err := s.cfg.Security.TsigForPeer(key); err != nil {
			return nil, fmt.Errorf("xfr: zone %s: %w", name, err)
		}
	}
	withPort := func(peers []PeerConf, port func(PeerConf) string) []PeerConf {
		out := append([]PeerConf(nil), peers...)
		for i, p := range out {
			out[i].Addr = withDefaultPort(p.Addr, port(p))
		}
		return out
	}
	upstreams := withPort(conf.Upstreams, DefaultPortForPeer)
	// TLS settings on an upstream that is not reached over TLS would be
	// passed over, and the zone pulled in the clear.
	for i := range upstreams {
		if err := ValidatePeerXoT(&upstreams[i]); err != nil {
			return nil, fmt.Errorf("xfr: zone %s: upstream %s: %w", name, upstreams[i].Addr, err)
		}
	}
	notify := withPort(conf.Notify, func(PeerConf) string { return "53" })
	z := &Served{
		Zone: Zone{
			ZoneName: name, ZoneStore: MapZone, Logger: s.cfg.Logger,
			Upstreams: upstreams, Notify: notify, AllowNotify: conf.AllowNotify,
			Downstreams: conf.Downstreams, DownstreamAuth: conf.DownstreamAuth,
		},
		server: s,
		conf:   conf,
		wake:   make(chan struct{}, 1),
	}
	z.maxRecords.Store(int64(max(conf.MaxRecords, 0)))
	z.SetIxfrLimits(conf.IxfrLimits)
	s.mu.Lock()
	defer s.mu.Unlock()
	if old := s.zones[name]; old != nil {
		if old.removing {
			return nil, fmt.Errorf("xfr: zone %s is still being removed", name)
		}
		return nil, fmt.Errorf("xfr: zone %s added twice", name)
	}
	s.zones[name] = z
	if s.run != nil {
		s.startRefresh(z)
	}
	return z, nil
}

// cloneACL copies an ACL, what its entries point at included.
func cloneACL(acl []AclEntry) []AclEntry {
	out := slices.Clone(acl)
	for i := range out {
		out[i].PeersRef = slices.Clone(out[i].PeersRef)
		if id := out[i].TLSIdentity; id != nil {
			own := *id
			own.Pins = slices.Clone(id.Pins)
			out[i].TLSIdentity = &own
		}
	}
	return out
}

// clonePeers copies a peer list, what its entries point at included.
func clonePeers(peers []PeerConf) []PeerConf {
	out := slices.Clone(peers)
	for i := range out {
		out[i].PeersRef = slices.Clone(out[i].PeersRef)
		out[i].Pins = slices.Clone(out[i].Pins)
	}
	return out
}

// RemoveZone takes a zone out of the Server: it is no longer answered for, its
// refresh loop ends and what was still to be NOTIFYed is dropped. A saved serial
// stays (ServerConfig.Serials), so the zone added again continues from it.
// Transfers out already under way finish. Until it has returned the name is
// taken: AddZone refuses it.
//
// Once it has returned, OnUpdate and OnStatus are not running for the zone and
// are not called for it again. It waits for a call under way, so do not call it
// from either callback of the zone being removed: that never returns.
func (s *Server) RemoveZone(name string) error {
	name = core.CanonicalizeName(dns.Fqdn(name))
	s.mu.Lock()
	z := s.zones[name]
	if z == nil || z.removing {
		s.mu.Unlock()
		return fmt.Errorf("xfr: no zone %s", name)
	}
	z.removing = true // no longer answered for
	stop, stopped := z.stop, z.stopped
	s.mu.Unlock()

	if stop != nil {
		stop()
		<-stopped
	}
	z.mu.Lock() // a Publish under way finishes first
	z.removed = true
	z.mu.Unlock()
	s.tracker.forget(z)
	// Only now: a zone added under this name would share the saved serial with a
	// Publish still under way here.
	s.mu.Lock()
	delete(s.zones, name)
	s.mu.Unlock()
	return nil
}

// startRefresh gives a secondary its refresh loop. The caller holds s.mu, and Run
// is running.
func (s *Server) startRefresh(z *Served) {
	if len(z.Upstreams) == 0 {
		return
	}
	ctx, stop := context.WithCancel(s.run)
	stopped := make(chan struct{})
	z.stop, z.stopped = stop, stopped
	s.loops.Add(1)
	go func() {
		defer s.loops.Done()
		defer close(stopped)
		defer stop()
		z.refreshLoop(ctx)
	}()
}

func (s *Server) zone(name string) *Served {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if z := s.zones[core.CanonicalizeName(dns.Fqdn(name))]; z != nil && !z.removing {
		return z
	}
	return nil
}

// Run sends NOTIFYs and keeps the secondary zones refreshed until ctx ends. A
// Server runs once: a second call is an error.
func (s *Server) Run(ctx context.Context) error {
	s.mu.Lock()
	if s.ran {
		s.mu.Unlock()
		return errors.New("xfr: Run may be called only once")
	}
	s.ran, s.run = true, ctx
	for _, z := range s.zones {
		if !z.removing {
			s.startRefresh(z)
		}
	}
	s.mu.Unlock()
	err := RunNotifier(ctx, NotifierConfig{
		Tracker:  s.tracker,
		Security: s.cfg.Security,
		Current: func(name string) (NotifyZone, bool) {
			z := s.zone(name)
			if z == nil {
				return nil, false
			}
			return z, true
		},
	}, nil)
	s.mu.Lock()
	s.run = nil // no more loops from AddZone, so Wait sees them all
	s.mu.Unlock()
	s.loops.Wait()
	return err
}

// NotifyStatus is the delivery state of the zone's NOTIFYs.
func (z *Served) NotifyStatus() []NotifyTargetStatus {
	return z.server.tracker.Status(z.ZoneName)
}

// --- versions ---

// Snapshot returns the version being served, or nil: nothing loaded yet, or a
// secondary past SOA EXPIRE (EffectiveExpire).
func (z *Served) Snapshot() *Snapshot {
	cur := z.current()
	if cur.snap == nil {
		return nil
	}
	if at, ok := z.expiresAt(cur); ok && time.Now().After(at) {
		return nil
	}
	return cur.snap
}

// expiresAt is when the version stops being served unless an upstream confirms
// it before. false: it does not expire.
func (z *Served) expiresAt(cur held) (time.Time, bool) {
	timing := z.server.cfg.Timing
	expire := EffectiveExpire(cur.snap.SOA, timing.MinRefresh, timing.MaxRefresh)
	if len(z.Upstreams) == 0 || expire <= 0 {
		return time.Time{}, false
	}
	return time.Unix(0, cur.confirmed).Add(expire), true
}

// SetIxfrLimits changes how much IXFR history the zone keeps, from its next
// version on. It may be called at any time.
func (z *Served) SetIxfrLimits(limits IxfrLimits) { z.limits.Store(&limits) }

// ixfrLimits is what bounds the history of this zone.
func (z *Served) ixfrLimits() IxfrLimits {
	if len(z.Downstreams) == 0 {
		return IxfrLimits{Records: -1} // nobody may transfer the zone
	}
	return *z.limits.Load()
}

// install makes data the served version, of records records (Snapshot.Records).
// The caller holds z.mu.
func (z *Served) install(ctx context.Context, data *core.NameMap[OwnerData], serial uint32, records int64) (*Snapshot, error) {
	old := z.current().snap
	byName := SnapshotData(data)
	apex := byName[z.ZoneName]
	next := &Snapshot{Serial: serial, SOA: SOAFromApex(serial, apex), Apex: apex, Data: byName, Records: records}
	var chain []Ixfr
	if old != nil {
		chain = old.IxfrChain
	}
	next.IxfrChain = NextChain(z.ZoneName, chain, old, serial, byName, nil, z.ixfrLimits())
	// Checked at the last moment: a stream that ends as the deadline passes is
	// read as whole, and building the version takes time of its own.
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	z.cur.Store(&held{snap: next, confirmed: time.Now().UnixNano()})
	return next, nil
}

func (z *Served) notify() {
	if len(z.Notify) == 0 {
		return
	}
	z.server.tracker.Mark(NotifyRequest{ZoneName: z.ZoneName, ZoneData: z, RRtype: dns.TypeSOA,
		Targets: z.NotifyDownstreams(), Downstream: true})
}

// Publish makes records, one of them the apex SOA, the zone's new version: the
// serial moves past every serial published before, the difference is kept for
// IXFR, and the downstreams are notified. It returns the serial used. A signed
// SOA keeps its serial: one that is not newer is an error. So is a name with a
// CNAME beside other records, and an RRset too large for one message.
// PublishDelta changes part of a zone at far less cost.
func (z *Served) Publish(records []dns.RR) (uint32, error) {
	if len(z.Upstreams) > 0 {
		return 0, fmt.Errorf("xfr: zone %s is a secondary; it has nothing to publish", z.ZoneName)
	}
	build := &Zone{ZoneName: z.ZoneName, ZoneStore: MapZone, Logger: z.Logger, Data: core.NewNameMap[OwnerData]()}
	var soa *dns.SOA
	seen := false
	for _, rr := range records {
		rr = dns.Copy(rr)
		rr.Header().Name = oneSpelling(rr.Header().Name)
		if !dns.IsSubDomain(z.ZoneName, rr.Header().Name) {
			return 0, fmt.Errorf("xfr: zone %s: %s is not in the zone", z.ZoneName, rr.Header().Name)
		}
		if s, ok := rr.(*dns.SOA); ok {
			if soa != nil || core.CanonicalizeName(s.Hdr.Name) != z.ZoneName {
				return 0, fmt.Errorf("xfr: zone %s: want exactly one SOA, at the apex", z.ZoneName)
			}
			soa = s
		}
		seen = build.SortFunc(rr, seen)
	}
	if soa == nil {
		return 0, fmt.Errorf("xfr: zone %s: no apex SOA", z.ZoneName)
	}
	conflict := ""
	build.Data.IterCb(func(name string, od OwnerData) {
		if cnameConflict(&od) {
			conflict = name
		}
	})
	if conflict != "" {
		return 0, fmt.Errorf("xfr: zone %s: %s holds a CNAME beside other records", z.ZoneName, conflict)
	}
	if big := OversizeRRsets(build.Data, z.ZoneName); len(big) > 0 {
		return 0, fmt.Errorf("xfr: zone %s: %s", z.ZoneName, strings.Join(big, "; "))
	}

	z.mu.Lock()
	defer z.mu.Unlock()
	if z.removed {
		return 0, fmt.Errorf("xfr: zone %s has been removed", z.ZoneName)
	}

	serial, err := z.pastSaved(soa.Serial)
	if err != nil {
		return 0, err
	}
	if old := z.current().snap; old != nil && !SerialNewer(serial, old.Serial) {
		serial = old.Serial + 1
	}
	// A signature over the SOA covers the serial, and nothing here can sign.
	if serial != soa.Serial {
		if apex, ok := build.Data.Get(z.ZoneName); ok && len(apex.RRtypes.GetOnlyRRSet(dns.TypeSOA).RRSIGs) > 0 {
			return 0, fmt.Errorf("xfr: zone %s: serial %d is not newer than what has been published, and the SOA is signed: it cannot be given %d; sign a newer one",
				z.ZoneName, soa.Serial, serial)
		}
	}
	if err := z.saveSerial(serial); err != nil {
		return 0, err
	}
	soa.Serial = serial // the record SortFunc put at the apex
	// What it was given, as tdns/v2 counts a zone file: not capped, since
	// MaxRecords bounds what a transfer brings in.
	if _, err := z.install(context.Background(), build.Data, serial, int64(len(records))); err != nil {
		return 0, err
	}
	z.notify()
	return serial, nil
}

// pastSaved is serial, or the one after the saved serial when serial is not
// newer than that.
func (z *Served) pastSaved(serial uint32) (uint32, error) {
	store := z.server.cfg.Serials
	if store == nil {
		return serial, nil
	}
	last, ok, err := store.Load(z.ZoneName)
	if err != nil {
		return 0, fmt.Errorf("xfr: zone %s: reading the saved serial: %w", z.ZoneName, err)
	}
	if ok && !SerialNewer(serial, last) {
		serial = last + 1
	}
	return serial, nil
}

// saveSerial is called before a version is served: a serial that went out must
// never be reused.
func (z *Served) saveSerial(serial uint32) error {
	if store := z.server.cfg.Serials; store != nil {
		if err := store.Save(z.ZoneName, serial); err != nil {
			return fmt.Errorf("xfr: zone %s: saving serial %d: %w", z.ZoneName, serial, err)
		}
	}
	return nil
}

// --- refresh ---

func (z *Served) refreshLoop(ctx context.Context) {
	var told reported
	for {
		wait, err := z.refresh(ctx, &told)
		if ctx.Err() != nil {
			return // a round cut short says nothing about the zone
		}
		now := time.Now()
		next := now.Add(max(wait, minimumRefresh))
		z.last.Store(&round{checked: now, next: next, err: err})
		z.report(&told)
		if !z.sleep(ctx, next, &told) {
			return
		}
	}
}

// refresh asks the upstreams for the serial, transfers if they are ahead, and
// returns how long to wait before asking again, and why the round failed.
func (z *Served) refresh(ctx context.Context, told *reported) (time.Duration, error) {
	timing := z.server.cfg.Timing
	before := z.Status()
	z.resolveUpstreams(ctx)
	have := z.current().snap
	// How long to wait if this round fails.
	retry := timing.FirstRetry
	if z.failed {
		retry = timing.UnloadedRetry
	}
	var serial uint32
	if have != nil {
		retry = timing.interval(have.SOA.Retry)
		serial = have.Serial
	}
	z.failed = have == nil // a round that loads the zone clears it below
	// Past EXPIRE the copy stands for nothing: what an upstream has then is
	// taken, older or not.
	expired := have != nil && z.Snapshot() == nil

	res, err := ProbeSOA(ctx, Probe{
		Zone: z.ZoneName, Upstreams: z.Upstreams, Security: z.server.cfg.Security,
		Sources: z.conf.Sources, SourceTier: "zone", Timeout: DefaultProbeTimeout,
		Retries: 1, Delay: func() time.Duration { return time.Second + rand.N(time.Second) },
		IncomingSerial: serial, CurrentSerial: serial,
		// An upstream behind the copy held does not show it current.
		Refuse: func(soa *dns.SOA) error {
			if expired {
				return nil
			}
			_, err := goesPast(have, soa.Serial)
			return err
		},
	})
	if err != nil {
		return retry, err // ctx ended
	}
	if res.SOA == nil {
		return retry, probeError(res)
	}
	if have != nil && res.SOA.Serial == have.Serial {
		z.confirm()
		z.lapsed(before, told)
		return timing.interval(have.SOA.Refresh), nil
	}
	// The cap refused this serial already: nothing to do until the upstream
	// has a newer one. The copy held is not confirmed, since the upstream has
	// moved past it, and expires as any copy left behind does.
	if err := z.capHold(res.SOA.Serial); err != nil {
		return retry, err
	}
	if expired && !SerialNewer(res.SOA.Serial, have.Serial) {
		have = nil // gone back: the whole zone is taken, as if never loaded
	}

	next, changed, err := z.pull(ctx, res.Peer, have)
	if err != nil {
		var capErr *CapError
		switch {
		case ctx.Err() != nil:
		case errors.As(err, &capErr):
			z.noteRefusal(capErr)
		default:
			lg.Error("xfr: transfer failed", "zone", z.ZoneName, "upstream", res.Peer.Addr, "err", err)
		}
		return retry, fmt.Errorf("transfer from %s: %w", res.Peer.Addr, err)
	}
	z.confirm()
	z.lapsed(before, told) // before OnUpdate: the new copy comes after the gap
	first := have == nil
	if next != nil {
		z.endCapHold()
		z.failed = false
		if z.conf.OnUpdate != nil {
			z.conf.OnUpdate(next, changed)
		}
		z.notify()
		have = next
	}
	if have == nil {
		return retry, nil // nothing held and nothing transferred
	}
	wait := timing.interval(have.SOA.Refresh)
	if first {
		wait = time.Duration(FirstRefresh(uint32(wait/time.Second), rand.Int64N)) * time.Second
	}
	return wait, nil
}

// gatePeers is the upstreams as the NOTIFY gate takes them.
func (z *Served) gatePeers() []PeerConf {
	if peers := z.gate.Load(); peers != nil {
		return *peers
	}
	return z.Upstreams
}

// resolveUpstreams looks up the upstreams given by name, whose addresses may
// NOTIFY when AllowNotify is empty. A name that does not resolve keeps the
// addresses it had. Called from the refresh loop only.
func (z *Served) resolveUpstreams(ctx context.Context) {
	if len(z.AllowNotify) > 0 {
		return
	}
	var peers []PeerConf
	byName := false
	for _, up := range z.Upstreams {
		if _, ok := PeerIP(up.Addr); ok {
			peers = append(peers, up)
			continue
		}
		byName = true
		host, port, err := net.SplitHostPort(up.Addr)
		if err != nil {
			continue
		}
		lookup, cancel := context.WithTimeout(ctx, DefaultProbeTimeout)
		addrs, err := net.DefaultResolver.LookupNetIP(lookup, "ip", host)
		cancel()
		switch {
		case err == nil:
			if z.named == nil {
				z.named = map[string][]netip.Addr{}
			}
			z.named[host] = addrs
		case len(z.named[host]) == 0 && ctx.Err() == nil:
			lg.Warn("xfr: an upstream does not resolve; its NOTIFY will be refused", "zone", z.ZoneName, "upstream", up.Addr, "err", err)
		}
		for _, a := range z.named[host] {
			peer := up
			peer.Addr = net.JoinHostPort(a.Unmap().String(), port)
			peers = append(peers, peer)
		}
	}
	if byName {
		z.gate.Store(&peers)
	}
}

// pull transfers from up: by IXFR when there is a copy to apply a delta to, by
// AXFR otherwise or when the delta cannot be used. A nil snapshot with no error
// means there was nothing newer. changed is as OnUpdate gets it.
//
// The zone's record cap stops either, with a *CapError. An IXFR answer over
// the cap that is a difference sequence measures a change, not the zone -- one
// that shrinks the zone by most of its records is bigger than the zone -- so
// the whole zone is asked for, under the same cap. One that is the whole zone,
// or whose result is over the cap, measures the zone: an AXFR would bring the
// same zone, and is not asked for.
func (z *Served) pull(ctx context.Context, up PeerConf, have *Snapshot) (*Snapshot, []string, error) {
	ctx, cancel := context.WithTimeout(ctx, z.server.cfg.Timing.TransferTimeout)
	defer cancel()
	in := Inbound{Security: z.server.cfg.Security, Sources: z.conf.Sources, SourceTier: "zone",
		MaxRecords: z.MaxRecords()}
	// A fresh Zone to receive into: the one being served is never written to.
	scratch := &Zone{ZoneName: z.ZoneName, ZoneStore: MapZone, Logger: z.Logger}

	z.mu.Lock()
	defer z.mu.Unlock()

	if have != nil {
		next, changed, err := z.pullIxfr(ctx, scratch, up, have, in)
		var capErr *CapError
		if err == nil || ctx.Err() != nil || errors.Is(err, errStepsBack) ||
			(errors.As(err, &capErr) && (!capErr.Delta || capErr.Result)) {
			return next, changed, err
		}
		lg.Warn("xfr: IXFR failed; asking for the whole zone", "zone", z.ZoneName, "upstream", up.Addr, "err", err)
	}
	serial, records, err := scratch.AxfrIn(ctx, up, in)
	if err != nil {
		return nil, nil, err
	}
	if past, err := goesPast(have, serial); !past {
		return nil, nil, err
	}
	next, err := z.install(ctx, scratch.Data, serial, records)
	return next, nil, err
}

func (z *Served) pullIxfr(ctx context.Context, scratch *Zone, up PeerConf, have *Snapshot, in Inbound) (*Snapshot, []string, error) {
	outcome, rrs, err := scratch.IxfrIn(ctx, up, have.Serial, in)
	if err != nil {
		return nil, nil, err
	}
	switch outcome {
	case IxfrDelta:
		delta, err := ApplyIxfr(z.ZoneName, have, rrs, have.Serial)
		if err != nil {
			return nil, nil, err
		}
		if past, err := goesPast(have, delta.Serial); !past {
			return nil, nil, err
		}
		// Kept, not recounted: the copy's count moved by what the delta
		// changed.
		records := have.Records - int64(delta.Removed) + int64(delta.Added)
		if err := resultOverCap(z.ZoneName, up.Addr, delta.Serial, records, in.MaxRecords); err != nil {
			return nil, nil, err
		}
		next, err := z.install(ctx, delta.Data, delta.Serial, records)
		if err != nil {
			return nil, nil, err
		}
		return next, slices.Sorted(maps.Keys(delta.Touched)), nil
	case IxfrFullZone:
		scratch.Data = core.NewNameMap[OwnerData]()
		seen := false
		for _, rr := range rrs {
			seen = scratch.SortFunc(rr, seen)
		}
		soa, err := scratch.TransferredApexSOA(up.Addr)
		if err != nil {
			return nil, nil, err
		}
		if past, err := goesPast(have, soa.Serial); !past {
			return nil, nil, err
		}
		// Everything received less the closing SOA, as for an AXFR; the
		// stream was held to the cap as it came in.
		next, err := z.install(ctx, scratch.Data, soa.Serial, int64(len(rrs)-1))
		return next, nil, err
	default: // up to date: its answer is one SOA
		if len(rrs) > 0 {
			if soa, ok := rrs[0].(*dns.SOA); ok {
				_, err := goesPast(have, soa.Serial)
				return nil, nil, err
			}
		}
		return nil, nil, nil
	}
}

var errStepsBack = errors.New("older than the copy held")

// goesPast reports whether a version at serial is to replace the copy held. One
// at the same serial is not, whatever its records: a downstream at that serial
// would never fetch them. An older one is an error as well: what answered is not
// what the probe saw.
func goesPast(have *Snapshot, serial uint32) (bool, error) {
	switch {
	case have == nil || SerialNewer(serial, have.Serial):
		return true, nil
	case serial == have.Serial:
		return false, nil
	}
	return false, fmt.Errorf("serial %d is %w, %d", serial, errStepsBack, have.Serial)
}

// --- NotifyZone ---

func (z *Served) NotifyName() string { return z.ZoneName }

func (z *Served) NotifySOA() dns.RR {
	snap := z.Snapshot()
	if snap == nil {
		return nil
	}
	return dns.Copy(snap.SOA)
}

func (z *Served) NotifySources() ([]string, string)  { return z.conf.Sources, "zone" }
func (z *Served) NotifyRetry() (*int, time.Duration) { return nil, 0 }

func (z *Served) NotifyPrecheck(_ uint16, targets []string) (int, error) {
	if len(targets) == 0 {
		return dns.RcodeServerFailure, fmt.Errorf("zone %q: no downstreams", z.ZoneName)
	}
	return dns.RcodeSuccess, nil
}

func (z *Served) NotifyDownstreams() []string {
	out := make([]string, 0, len(z.Notify))
	for _, p := range z.Notify {
		out = append(out, p.Addr)
	}
	return out
}

// --- incoming ---

// Install sets srv's Handler and TsigProvider: NOTIFY(SOA) and SOA, AXFR and
// IXFR queries for the Server's zones are answered, and everything else goes to
// the default handler, or is refused without one. The two go together: miekg
// reports a signed request on a dns.Server without a TsigProvider as verified.
func (s *Server) Install(srv *dns.Server) {
	srv.Handler = dns.HandlerFunc(TsigSigningHandler(s.serveDNS))
	srv.TsigProvider = s.cfg.Tsig
}

// SetDefaultHandler gives h the requests the Server does not answer itself,
// which it refuses without one:
//   - a request without exactly one question, or with a class other than IN;
//   - a name that is not one of the Server's zones, names inside a zone included;
//   - an opcode other than QUERY, except a NOTIFY(SOA) for a secondary;
//   - a query at a zone's apex for a type other than SOA, AXFR and IXFR.
//
// The refusals that are the Server's own decisions stay its own: a NOTIFY or a
// transfer that the zone's ACLs deny, a transfer of a zone it has no version
// of, an AXFR over UDP. A request whose TSIG fails verification is answered
// NOTAUTH and never reaches h, and h's reply to a signed request is signed.
// miekg's default MsgAcceptFunc rejects other opcodes than QUERY and NOTIFY,
// and a count of questions other than one, before any handler; a program that
// wants those sets its own on the dns.Server.
//
// It may be called at any time. nil removes the handler.
func (s *Server) SetDefaultHandler(h dns.Handler) {
	if h == nil {
		s.deflt.Store(nil)
		return
	}
	s.deflt.Store(&h)
}

// notOurs hands r to the default handler, or refuses it without one.
func (s *Server) notOurs(w dns.ResponseWriter, r *dns.Msg) {
	if h := s.deflt.Load(); h != nil {
		(*h).ServeDNS(w, r)
		return
	}
	reply(w, r, dns.RcodeRefused)
}

func reply(w dns.ResponseWriter, r *dns.Msg, rcode int, answer ...dns.RR) {
	m := new(dns.Msg)
	m.SetRcode(r, rcode)
	m.Authoritative = rcode == dns.RcodeSuccess
	m.Answer = answer
	if err := w.WriteMsg(m); err != nil {
		lgDns.Warn("xfr: writing the reply failed", "to", w.RemoteAddr(), "err", err)
	}
}

func (s *Server) serveDNS(w dns.ResponseWriter, r *dns.Msg) {
	if len(r.Question) != 1 || r.Question[0].Qclass != dns.ClassINET {
		s.notOurs(w, r)
		return
	}
	q := r.Question[0]
	z := s.zone(q.Name)
	if z == nil {
		s.notOurs(w, r)
		return
	}
	switch {
	case r.Opcode == dns.OpcodeNotify && q.Qtype == dns.TypeSOA && len(z.Upstreams) > 0:
		ok, rcode, ede, reason := AuthorizeNotify(w, r, z.AllowNotify, z.gatePeers())
		if !ok {
			lgDns.Warn("xfr: refusing NOTIFY", "zone", z.ZoneName, "from", w.RemoteAddr(), "reason", reason, "ede", ede)
			refusal := new(dns.Msg)
			refusal.SetRcode(r, rcode)
			// An OPT, and so the EDE, only if the request had one (RFC 6891
			// section 7); the EDE helpers no longer add one.
			edns0.EnsureResponseOPT(refusal, r, dns.DefaultMsgSize)
			edns0.AttachEDEToResponseWithText(refusal, ede, reason, false)
			if err := w.WriteMsg(refusal); err != nil {
				lgDns.Warn("xfr: writing the reply failed", "to", w.RemoteAddr(), "err", err)
			}
			return
		}
		reply(w, r, dns.RcodeSuccess)
		select {
		case z.wake <- struct{}{}:
		default:
		}

	case r.Opcode != dns.OpcodeQuery:
		s.notOurs(w, r)

	case q.Qtype == dns.TypeSOA:
		snap := z.Snapshot()
		if snap == nil {
			reply(w, r, dns.RcodeServerFailure)
			return
		}
		reply(w, r, dns.RcodeSuccess, dns.Copy(snap.SOA))

	case q.Qtype == dns.TypeAXFR || q.Qtype == dns.TypeIXFR:
		if err := AuthorizeTransfer(context.Background(), w, r, z.Downstreams, z.DownstreamAuth, s.cfg.Certs); err != nil {
			z.Logger.Printf("ZoneTransferOut: %s: refusing transfer to %s: %v", z.ZoneName, w.RemoteAddr(), err)
			Refuse(w, r, z.ZoneName, z.Logger)
			return
		}
		snap := z.Snapshot()
		switch {
		case snap == nil:
			Refuse(w, r, z.ZoneName, z.Logger)
		case isUDPTransport(w) && q.Qtype == dns.TypeAXFR:
			Refuse(w, r, z.ZoneName, z.Logger)
		case isUDPTransport(w):
			// A single SOA tells the client to come back over TCP.
			reply(w, r, dns.RcodeSuccess, dns.Copy(snap.SOA))
		default:
			if _, err := SendZone(w, r, Outbound{ZoneName: z.ZoneName, Snapshot: snap, Logger: z.Logger}); err != nil {
				z.Logger.Printf("ZoneTransferOut: %s: %v", z.ZoneName, err)
			}
		}

	default:
		s.notOurs(w, r)
	}
}
