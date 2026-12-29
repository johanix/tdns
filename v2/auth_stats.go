/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package tdns

import (
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
)

// Query statistics in tdns-auth (docs/2026-12-27-auth-query-stats.md). The
// server is there to answer queries, not to count them: what is collected can
// be changed while it runs, collecting nothing costs a query one pointer load,
// and no query ever waits for a count.

// The levels of authengine.stats.level.
const (
	AuthStatsOff   = "off"   // nothing
	AuthStatsBasic = "basic" // one set of counters for the whole server
)

var authStatsLevels = []string{AuthStatsOff, AuthStatsBasic}

// AuthStatsConf is authengine.stats.
type AuthStatsConf struct {
	// Level is what the query counters count: "off" or "basic" (the default).
	Level string `yaml:"level,omitempty" mapstructure:"level"`
}

// parseAuthStatsLevel is level in the form the counters use; "" is basic.
func parseAuthStatsLevel(level string) (string, error) {
	l := strings.ToLower(strings.TrimSpace(level))
	if l == "" {
		return AuthStatsBasic, nil
	}
	if !slices.Contains(authStatsLevels, l) {
		return "", fmt.Errorf("unknown level %q (one of: %s)", level, strings.Join(authStatsLevels, ", "))
	}
	return l, nil
}

// Validate refuses a level that does not exist.
func (c AuthStatsConf) Validate() error {
	if _, err := parseAuthStatsLevel(c.Level); err != nil {
		return fmt.Errorf("authengine.stats.level: %w", err)
	}
	return nil
}

// AuthCounterTransports names the transports a query is counted under. They
// are clientTransport's, with DoH over HTTP/3 one of its own: doh/2 is every
// other DoH query.
var AuthCounterTransports = [numClientTransports + 1]string{"do53/udp", "do53/tcp", "dot", "doq", "doh/2", "doh/3"}

const authCounterH3 = int(ctDoH) + 1

// AuthCounterRcodes names the response codes a reply is counted under.
var AuthCounterRcodes = [...]string{"NOERROR", "FORMERR", "SERVFAIL", "NXDOMAIN", "NOTIMP", "REFUSED", "BADVERS", "other"}

const authCounterOtherRcode = len(AuthCounterRcodes) - 1

func authRcodeIndex(rcode int) int {
	switch {
	case rcode >= dns.RcodeSuccess && rcode <= dns.RcodeRefused:
		return rcode // 0-5, in the order of AuthCounterRcodes
	case rcode == dns.RcodeBadVers:
		return authCounterOtherRcode - 1
	}
	return authCounterOtherRcode
}

// authCounterCopy is one copy of the counters. It is 128 bytes, so that two
// copies never share a cache line: a core that counts in one does not slow
// down a core that counts in another.
type authCounterCopy struct {
	transports [len(AuthCounterTransports)]atomic.Uint64
	rcodes     [len(AuthCounterRcodes)]atomic.Uint64
	noReply    atomic.Uint64
	truncated  atomic.Uint64
}

// authCounterSet is a set of counters. A query adds to one copy, picked at
// random; their sum is the count. It is allocated on its own, which aligns
// the copies.
type authCounterSet [16]authCounterCopy

func (s *authCounterSet) count(transport int, w *authStatsWriter) {
	c := &s[rand.Uint32()%uint32(len(s))]
	c.transports[transport].Add(1)
	if !w.replied {
		c.noReply.Add(1)
		return
	}
	c.rcodes[authRcodeIndex(w.rcode)].Add(1)
	if w.truncated {
		c.truncated.Add(1)
	}
}

// authStatsWriter notes the response code and the TC bit of the first message
// written: a zone transfer writes many, and is one query.
type authStatsWriter struct {
	dns.ResponseWriter
	rcode     int
	replied   bool
	truncated bool
}

// Unwrap exposes the wrapped writer, for connectionState and requestWire.
func (w *authStatsWriter) Unwrap() dns.ResponseWriter { return w.ResponseWriter }

func (w *authStatsWriter) WriteMsg(m *dns.Msg) error {
	err := w.ResponseWriter.WriteMsg(m)
	if err == nil && !w.replied {
		w.replied, w.rcode, w.truncated = true, m.Rcode, m.Truncated
	}
	return err
}

// Write is for a reply that is already packed: a TSIG error that must not be
// signed. Its header has the TC bit and the low four bits of the rcode.
func (w *authStatsWriter) Write(b []byte) (int, error) {
	n, err := w.ResponseWriter.Write(b)
	if err == nil && !w.replied && len(b) > 3 {
		w.replied, w.rcode, w.truncated = true, int(b[3]&0xf), b[2]&0x02 != 0
	}
	return n, err
}

// authCollect is what is being collected. It never changes: a new level or a
// reset puts a new one in its place.
type authCollect struct {
	since   time.Time // when counters started
	basic   *authCounterSet
	clients *AuthQueryStats // the per-client rows; nil: off
}

// AuthStats holds tdns-auth's query statistics.
type AuthStats struct {
	// cur is nil when nothing is collected. Queries only load it, so that
	// every core can keep its own cached copy until the level changes.
	cur atomic.Pointer[authCollect]

	mu          sync.Mutex // guards the rest, and changes of cur
	level       string
	rows        int // per-client rows; 0: off
	confLevel   string
	confClients bool
	confRows    int // the rows there are when the per-client rows are on
}

// AuthStatsState is what tdns-auth collects now, and what its config says it
// collects from a restart. They differ when a level was set at run time.
type AuthStatsState struct {
	Level             string `json:"level"`
	ConfigLevel       string `json:"config_level"`
	ClientStats       bool   `json:"client_stats"`
	ConfigClientStats bool   `json:"config_client_stats"`
}

// newAuthStats is the statistics as ae says.
func newAuthStats(ae AuthEngineConf) *AuthStats {
	s := &AuthStats{level: AuthStatsOff}
	s.confLevel, s.confClients, s.confRows = authStatsConfig(ae)
	rows := 0
	if s.confClients {
		rows = s.confRows
	}
	s.setLocked(s.confLevel, rows)
	return s
}

func authStatsConfig(ae AuthEngineConf) (level string, clients bool, rows int) {
	level, err := parseAuthStatsLevel(ae.Stats.Level)
	if err != nil {
		level = AuthStatsOff // refused when the config was read
	}
	return level, ae.ClientStats.Enabled, authClientSlots(ae.Tuning)
}

// setLocked makes level and rows what is collected. Counters that go on being
// collected are kept.
func (s *AuthStats) setLocked(level string, rows int) {
	if level == s.level && rows == s.rows {
		return
	}
	var next authCollect
	if cur := s.cur.Load(); cur != nil {
		next = *cur
	}
	if level != s.level {
		next.since, next.basic = time.Time{}, nil
		if level == AuthStatsBasic {
			next.since, next.basic = time.Now(), new(authCounterSet)
		}
	}
	if rows != s.rows {
		next.clients = nil
		if rows > 0 {
			next.clients = newAuthQueryStats(rows)
		}
	}
	s.level, s.rows = level, rows
	if next.basic == nil && next.clients == nil {
		s.cur.Store(nil)
		return
	}
	s.cur.Store(&next)
}

// Set changes what is collected, until a restart or a reload with another
// value in the config. Nil leaves that part as it is.
func (s *AuthStats) Set(level *string, clients *bool) error {
	if level == nil && clients == nil {
		return errors.New("nothing to set: give a level, client-stats, or both")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	newLevel, rows := s.level, s.rows
	if level != nil {
		if strings.TrimSpace(*level) == "" {
			return fmt.Errorf("no level given (one of: %s)", strings.Join(authStatsLevels, ", "))
		}
		l, err := parseAuthStatsLevel(*level)
		if err != nil {
			return err
		}
		newLevel = l
	}
	if clients != nil {
		switch {
		case !*clients:
			rows = 0
		case rows == 0:
			rows = s.confRows
		}
	}
	s.setLocked(newLevel, rows)
	return nil
}

// Reload takes over the parts of ae that have changed since the config was
// last read. What was set at run time is otherwise left alone.
func (s *AuthStats) Reload(ae AuthEngineConf) {
	s.mu.Lock()
	defer s.mu.Unlock()
	confLevel, confClients, confRows := authStatsConfig(ae)
	level, rows := s.level, s.rows
	if confLevel != s.confLevel {
		level = confLevel
	}
	clients := rows > 0
	if confClients != s.confClients {
		clients = confClients
	}
	switch {
	case !clients:
		rows = 0
	case rows == 0 || confRows != s.confRows:
		rows = confRows
	}
	s.confLevel, s.confClients, s.confRows = confLevel, confClients, confRows
	if level != s.level || rows != s.rows {
		lgConfig.Info("query statistics changed by the reload", "level", level, "client-stats", rows > 0)
	}
	s.setLocked(level, rows)
}

// State is what is collected now.
func (s *AuthStats) State() AuthStatsState {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.stateLocked()
}

func (s *AuthStats) stateLocked() AuthStatsState {
	return AuthStatsState{Level: s.level, ConfigLevel: s.confLevel, ClientStats: s.rows > 0, ConfigClientStats: s.confClients}
}

// AuthCountersReport is a snapshot of the server's query counters. The
// transports add up to the queries, and so do the rcodes and NoReply, but for
// queries answered while the snapshot was taken.
type AuthCountersReport struct {
	Since      time.Time         `json:"since"` // when the counters started, or were last reset
	Queries    uint64            `json:"queries"`
	Transports map[string]uint64 `json:"transports"` // every name in AuthCounterTransports
	Rcodes     map[string]uint64 `json:"rcodes"`     // every name in AuthCounterRcodes
	NoReply    uint64            `json:"no_reply"`   // queries that got no reply
	Truncated  uint64            `json:"truncated"`  // replies with the TC bit
	Reset      bool              `json:"reset,omitempty"`
}

// Counters is a snapshot of the counters, or nil when the level is off. With
// reset they start again from zero. A query that is being answered during a
// reset may be counted in neither period: waiting for it would cost every
// query.
func (s *AuthStats) Counters(reset bool) *AuthCountersReport {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.countersLocked(reset)
}

// StateAndCounters is State and Counters as of the same moment.
func (s *AuthStats) StateAndCounters(reset bool) (AuthStatsState, *AuthCountersReport) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.stateLocked(), s.countersLocked(reset)
}

func (s *AuthStats) countersLocked(reset bool) *AuthCountersReport {
	cur := s.cur.Load()
	if cur == nil || cur.basic == nil {
		return nil
	}
	if reset {
		next := *cur
		next.since, next.basic = time.Now(), new(authCounterSet)
		s.cur.Store(&next)
	}
	rep := &AuthCountersReport{Since: cur.since, Transports: map[string]uint64{}, Rcodes: map[string]uint64{}, Reset: reset}
	for i := range cur.basic {
		c := &cur.basic[i]
		for t, name := range AuthCounterTransports {
			n := c.transports[t].Load()
			rep.Transports[name] += n
			rep.Queries += n
		}
		for r, name := range AuthCounterRcodes {
			rep.Rcodes[name] += c.rcodes[r].Load()
		}
		rep.NoReply += c.noReply.Load()
		rep.Truncated += c.truncated.Load()
	}
	return rep
}

// stateAndClientRows is State and the per-client rows as of the same moment.
func (s *AuthStats) stateAndClientRows() (AuthStatsState, *AuthQueryStats) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.stateLocked(), s.clientRows()
}

// clientRows is the per-client rows, or nil when they are off.
func (s *AuthStats) clientRows() *AuthQueryStats {
	if cur := s.cur.Load(); cur != nil {
		return cur.clients
	}
	return nil
}

// authStatsFor is the statistics DnsEngine counts into: in tdns-auth only.
// tdns-agent runs the same listeners but has no command to read them with.
func authStatsFor(conf *Config) *AuthStats {
	if Globals.App.Type == AppTypeAuth {
		return newAuthStats(conf.AuthEngine)
	}
	if conf.AuthEngine.ClientStats.Enabled || conf.AuthEngine.Stats.Level != "" {
		lgDns.Warn("authengine.stats and client-stats: only tdns-auth counts queries; ignored",
			"app", AppTypeToString[Globals.App.Type])
	}
	return nil
}

// countAuthQueries returns handler, counting each query (opcode QUERY, with a
// question) that arrives over t. With s nil it returns handler itself.
//
// On Do53 it goes outside udpTruncate, to count the reply as it is sent.
func countAuthQueries(s *AuthStats, t clientTransport, handler func(dns.ResponseWriter, *dns.Msg)) func(dns.ResponseWriter, *dns.Msg) {
	if s == nil {
		return handler
	}
	return func(w dns.ResponseWriter, r *dns.Msg) {
		cur := s.cur.Load()
		if cur == nil || r == nil || r.Opcode != dns.OpcodeQuery || len(r.Question) == 0 {
			handler(w, r)
			return
		}
		// Before w is wrapped: the wrapper has no HTTP3 method.
		h3 := t == ctDoH && overHTTP3(w)
		if cur.clients != nil {
			cur.clients.record(w.RemoteAddr(), t, h3, queryPrivacy(r), time.Now())
		}
		if cur.basic == nil {
			handler(w, r)
			return
		}
		transport := int(t)
		if h3 {
			transport = authCounterH3
		}
		sw := &authStatsWriter{ResponseWriter: w}
		handler(sw, r)
		cur.basic.count(transport, sw)
	}
}
