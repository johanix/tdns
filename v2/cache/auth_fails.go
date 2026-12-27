/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package cache

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"slices"
	"strings"
	"syscall"
	"time"
	"unicode"

	core "github.com/johanix/tdns/v2/core"
)

// What a server's failed attempts were (imrengine.tuning.auth-fail-details):
// next to the count per transport (FailedCounters), each server keeps its
// latest distinct fails, the latest first. A fail seen before counts up and
// moves to the front; a new one, when the list is full, drops the last.
// Design: docs/2026-12-25-imr-auth-fail-details.md.

const (
	// DefaultAuthFailDetails is imrengine.tuning.auth-fail-details when
	// unset, and MaxAuthFailDetails the most it may be: the list is searched
	// from the front on each fail.
	DefaultAuthFailDetails = 10
	MaxAuthFailDetails     = 100

	// MaxEvictedFails bounds the one list that the fails of all evicted
	// servers share.
	MaxEvictedFails = 100

	maxFailErrorLen = 200
)

// The kinds of fail (FailKind). FailWrongReply is a reply that does not
// answer the query, which only the caller can tell.
const (
	FailTimeout     = "timeout"
	FailRefused     = "refused"
	FailUnreachable = "unreachable"
	FailReset       = "reset"
	FailTLS         = "tls"
	FailWrongReply  = "wrong-reply"
	FailOther       = "other"
)

// FailKey is what makes two fails at a server the same one. The error's text
// is not in it: it may name the local port, which differs each time.
type FailKey struct {
	Zone      string         // the zone the server was asked for; "" when not known
	Transport core.Transport // the actual wire transport, as in FailedCounters
	Addr      string         // the address dialed, with its port
	Kind      string
}

// Question is a name and a type asked for.
type Question struct {
	Name string // "" when there is none
	Type uint16
}

// FailQuery is the query of a failed attempt: what the server was asked, and
// the DNS client's question that led to it.
type FailQuery struct {
	Sent Question
	// ClientQ is what the client asked, which a CNAME, or a lookup the
	// resolver makes to answer it, can make another question than Sent. It is
	// empty when no client's query is behind the attempt.
	ClientQ Question
	Client  string // the client's address
}

// FailDetail is one distinct fail of a server.
type FailDetail struct {
	FailKey
	Count  uint64
	Probes uint64    // of Count, the probes of an endpoint in backoff (backoff_probe.go)
	Last   time.Time // the latest one
	Error  string    // the latest one's error, cut to maxFailErrorLen
	Query  FailQuery // the latest one's; not in the key, or each name would be a fail of its own
}

// EvictedFail is a fail of a server that was evicted (authserver_slots.go).
type EvictedFail struct {
	Server string
	FailDetail
}

// FailKind sorts an exchange's error into a kind. Some transports' errors
// keep only the text of what they wrap, so the text is looked at too.
func FailKind(err error) string {
	if err == nil {
		return FailOther
	}
	text := strings.ToLower(err.Error())
	has := func(subs ...string) bool {
		for _, s := range subs {
			if strings.Contains(text, s) {
				return true
			}
		}
		return false
	}
	var ne net.Error
	var record tls.RecordHeaderError
	var alert tls.AlertError
	var verify *tls.CertificateVerificationError
	var unknownCA x509.UnknownAuthorityError
	var host x509.HostnameError
	var invalid x509.CertificateInvalidError
	switch {
	case errors.As(err, &ne) && ne.Timeout(), has("timeout", "deadline exceeded"):
		return FailTimeout
	case errors.Is(err, syscall.ECONNREFUSED), has("connection refused"):
		return FailRefused
	case isRoutingError(err):
		return FailUnreachable
	case errors.As(err, &record), errors.As(err, &alert), errors.As(err, &verify),
		errors.As(err, &unknownCA), errors.As(err, &host), errors.As(err, &invalid),
		has("tls: ", "x509: ", "crypto_error"):
		return FailTLS
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF),
		errors.Is(err, syscall.ECONNRESET), errors.Is(err, syscall.EPIPE),
		has("connection reset", "broken pipe", "eof"):
		return FailReset
	}
	return FailOther
}

// failErrorText is err's text as a FailDetail keeps it. A server can put text
// of its own in an error (a QUIC close reason, an HTTP status), so what does
// not print is replaced.
func failErrorText(err error) string {
	if err == nil {
		return ""
	}
	s := err.Error()
	if len(s) > maxFailErrorLen {
		s = s[:maxFailErrorLen] + "..."
	}
	return strings.Map(func(r rune) rune {
		if !unicode.IsPrint(r) {
			return '?'
		}
		return r
	}, s)
}

// RecordFail counts a failed attempt, as IncrementFailedCounter does, and
// keeps what it was among the server's limit latest distinct fails, in the
// same step, so that the two agree. probe says it was a probe of an endpoint
// in backoff, and q what was asked. With limit 0 only the count is kept. An
// evicted instance's fails go to the evicted servers' total and list.
// Thread-safe.
func (as *AuthServer) RecordFail(key FailKey, q FailQuery, probe bool, err error, limit int) {
	if as == nil {
		return
	}
	key.Zone = core.CanonicalizeName(key.Zone)
	d := FailDetail{FailKey: key, Count: 1, Error: failErrorText(err), Query: q}
	if probe {
		d.Probes = 1
	}
	as.mu.Lock()
	defer as.mu.Unlock()
	d.Last = time.Now() // under mu, so that a later fail is never replaced by an earlier one
	if into := as.foldedInto; into != nil {
		into.mu.Lock()
		defer into.mu.Unlock()
		into.countFailedLocked(key.Transport)
		if limit > 0 {
			into.addEvictedFailsLocked(as.Name, []FailDetail{d})
		}
		return
	}
	as.countFailedLocked(key.Transport)
	if limit <= 0 {
		as.fails = nil
		return
	}
	for i := range as.fails {
		if as.fails[i].FailKey == key {
			d.Count += as.fails[i].Count
			d.Probes += as.fails[i].Probes
			as.fails = append(as.fails[:i], as.fails[i+1:]...)
			break
		}
	}
	if len(as.fails) >= limit {
		as.fails = as.fails[:limit-1]
	}
	as.fails = append([]FailDetail{d}, as.fails...)
}

// addEvictedFailsLocked adds the fails of server, evicted, to the evicted
// servers' list, which as, the holder of their total, keeps. The same fail of
// the same server is one entry, also when the server came back and was
// evicted again. The list holds the MaxEvictedFails latest, the latest first.
// The caller holds mu.
func (as *AuthServer) addEvictedFailsLocked(server string, fails []FailDetail) {
	// Each goes first, the latest at the end: the sort is stable, so of fails
	// at the same time the one added last stays ahead.
	for _, f := range slices.Backward(fails) {
		i := slices.IndexFunc(as.evictedFails, func(e EvictedFail) bool { return core.EqualNames(e.Server, server) && e.FailKey == f.FailKey })
		if i >= 0 {
			e := as.evictedFails[i]
			f.Count += e.Count
			f.Probes += e.Probes
			if e.Last.After(f.Last) {
				f.Last, f.Error, f.Query = e.Last, e.Error, e.Query
			}
			as.evictedFails = slices.Delete(as.evictedFails, i, i+1)
		}
		as.evictedFails = slices.Insert(as.evictedFails, 0, EvictedFail{Server: server, FailDetail: f})
	}
	slices.SortStableFunc(as.evictedFails, func(a, b EvictedFail) int { return b.Last.Compare(a.Last) })
	if len(as.evictedFails) > MaxEvictedFails {
		// A copy, so that the dropped ones are freed.
		as.evictedFails = slices.Clone(as.evictedFails[:MaxEvictedFails])
	}
}
