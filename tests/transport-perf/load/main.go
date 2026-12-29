/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

// load sends DNS queries over UDP, TCP, DoT, DoQ and DoH (HTTP/2 and HTTP/3),
// over one of them or a mix, and reports queries per second and latency.
//
// It is a closed loop: -inflight queries are outstanding at any time, and each
// answer is followed by the next query. Each query draws its transport by
// weight, so a mix has the proportions asked for whatever each one costs.
package main

import (
	"bufio"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"math/rand/v2"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const queryTimeout = 2 * time.Second

var (
	host     = flag.String("host", "127.0.0.1", "server address")
	ports    = flag.String("ports", "udp=53,tcp=53,dot=853,doq=853,doh2=443,doh3=443", "port of each transport")
	mix      = flag.String("mix", "udp=1", "transports to use, each with its weight: udp=90,dot=10")
	conns    = flag.Int("conns", 8, "connections (for UDP: sockets) open at a time, per transport")
	inflight = flag.Int("inflight", 400, "queries outstanding at a time, over all transports")
	perConn  = flag.Int("per-conn", 0, "queries per connection before it is replaced, 0 = never")
	resume   = flag.Bool("resume", false, "resume TLS sessions on new connections")
	sources  = flag.Int("sources", 1, "source addresses to spread TCP connections over, 127.0.1.1 and up")
	warmup   = flag.Duration("warmup", 2*time.Second, "time before the measurement starts")
	duration = flag.Duration("time", 5*time.Second, "time to measure")
	datafile = flag.String("queries", "", "file with one 'name type' per line, type A or AAAA")
	path     = flag.String("doh-path", "/dns-query", "DoH path")
)

// conn is one connection. query sends q, whose first two bytes are free for
// an ID, and returns the answer. It is called from many goroutines at once.
type conn interface {
	resumed() bool // whether its TLS session was; known after a query
	query(q []byte) ([]byte, error)
	close()
}

// slot is a place for one open connection, replaced when it is used up.
type slot struct {
	mu  sync.Mutex
	cur *lease
}

type lease struct {
	dialOnce sync.Once
	c        conn
	err      error
	counted  sync.Once
	left     int // queries it may still be given; -1 = no limit
	users    int
}

type transport struct {
	name   string
	weight int
	dial   func() (conn, error)
	slots  []slot

	done, failed, opened, resumed atomic.Int64
	mu                            sync.Mutex
	latency                       []time.Duration // a sample of one in 16
}

func (t *transport) take(s *slot) *lease {
	s.mu.Lock()
	if s.cur == nil || s.cur.left == 0 {
		s.cur = &lease{left: *perConn}
		if *perConn == 0 {
			s.cur.left = -1
		}
	}
	l := s.cur
	if l.left > 0 {
		l.left--
	}
	l.users++
	s.mu.Unlock()
	l.dialOnce.Do(func() {
		t.opened.Add(1)
		l.c, l.err = t.dial()
	})
	return l
}

// give returns the lease. A connection that failed gets no more queries, and
// one that gets no more is closed by its last user.
func (s *slot) give(l *lease, failed bool) {
	s.mu.Lock()
	l.users--
	if failed {
		l.left = 0
	}
	last := l.left == 0 && l.users == 0
	s.mu.Unlock()
	if last && l.c != nil {
		l.c.close()
	}
}

func check(answer []byte) error {
	if len(answer) < 12 {
		return errors.New("short answer")
	}
	if rcode := answer[3] & 0xf; rcode != 0 || binary.BigEndian.Uint16(answer[6:]) == 0 {
		return fmt.Errorf("answer with rcode %d and %d records", rcode, binary.BigEndian.Uint16(answer[6:]))
	}
	return nil
}

func (t *transport) one(s *slot, q []byte) error {
	l := t.take(s)
	err := l.err
	if err == nil {
		var a []byte
		if a, err = l.c.query(q); err == nil {
			err = check(a)
			l.counted.Do(func() {
				if l.c.resumed() {
					t.resumed.Add(1)
				}
			})
		}
	}
	s.give(l, err != nil)
	return err
}

func readQueries(file string) ([][]byte, error) {
	f, err := os.Open(file)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var qs [][]byte
	for sc := bufio.NewScanner(f); sc.Scan(); {
		w := strings.Fields(sc.Text())
		if len(w) < 2 {
			continue
		}
		qtype := map[string]byte{"A": 1, "AAAA": 28}[w[1]]
		if qtype == 0 {
			return nil, fmt.Errorf("type %q is not A or AAAA", w[1])
		}
		q := []byte{0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0}
		for _, label := range strings.Split(strings.TrimSuffix(w[0], "."), ".") {
			q = append(q, byte(len(label)))
			q = append(q, label...)
		}
		qs = append(qs, append(q, 0, 0, qtype, 0, 1))
	}
	if len(qs) == 0 {
		return nil, errors.New("no queries")
	}
	return qs, nil
}

func parseNumbers(s string) (map[string]int, error) {
	m := map[string]int{}
	for _, kv := range strings.Split(s, ",") {
		k, v, _ := strings.Cut(kv, "=")
		n, err := strconv.Atoi(v)
		if err != nil {
			return nil, fmt.Errorf("%q: want name=number", kv)
		}
		m[k] = n
	}
	return m, nil
}

type result struct {
	Transport string  `json:"transport"`
	Queries   int64   `json:"queries"`
	Failed    int64   `json:"failed"`
	QPS       float64 `json:"qps"`
	Opened    int64   `json:"connections_opened"`
	Resumed   int64   `json:"connections_resumed"`
	P50       float64 `json:"p50_us"`
	P99       float64 `json:"p99_us"`
}

func run() error {
	flag.Parse()
	qs, err := readQueries(*datafile)
	if err != nil {
		return err
	}
	port, err := parseNumbers(*ports)
	if err != nil {
		return err
	}
	weights, err := parseNumbers(*mix)
	if err != nil {
		return err
	}
	tlsConf := &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS13}
	var ts []*transport
	total := 0
	for name, w := range weights {
		conf := tlsConf.Clone()
		if *resume {
			conf.ClientSessionCache = tls.NewLRUClientSessionCache(1024)
		}
		dial, err := dialer(name, port[name], conf)
		if err != nil {
			return err
		}
		ts = append(ts, &transport{name: name, weight: w, dial: dial, slots: make([]slot, *conns)})
		total += w
	}

	var measuring, stop atomic.Bool
	var firstErr sync.Once
	var next atomic.Int64
	var wg sync.WaitGroup
	for i := range *inflight {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for n := 0; !stop.Load(); n++ {
				r := rand.IntN(total)
				k := 0
				for r >= ts[k].weight {
					r -= ts[k].weight
					k++
				}
				t := ts[k]
				q := slices.Clone(qs[int(next.Add(1))%len(qs)])
				t0 := time.Now()
				err := t.one(&t.slots[i%len(t.slots)], q)
				if !measuring.Load() {
					continue
				}
				if err != nil {
					t.failed.Add(1)
					firstErr.Do(func() { fmt.Fprintf(os.Stderr, "first failure, %s: %v\n", t.name, err) })
					continue
				}
				t.done.Add(1)
				if n%16 == 0 {
					d := time.Since(t0)
					t.mu.Lock()
					t.latency = append(t.latency, d)
					t.mu.Unlock()
				}
			}
		}()
	}
	time.Sleep(*warmup)
	before, resumedBefore := make([]int64, len(ts)), make([]int64, len(ts))
	for i, t := range ts {
		before[i], resumedBefore[i] = t.opened.Load(), t.resumed.Load()
	}
	// The caller samples the server's CPU time at these two lines.
	fmt.Println("start")
	t0 := time.Now()
	measuring.Store(true)
	time.Sleep(*duration)
	measuring.Store(false)
	secs := time.Since(t0).Seconds()
	fmt.Println("stop")

	var out []result
	for i, t := range ts {
		t.mu.Lock()
		slices.Sort(t.latency)
		at := func(p float64) float64 {
			if len(t.latency) == 0 {
				return 0
			}
			return float64(t.latency[int(p*float64(len(t.latency)-1))]) / 1e3
		}
		out = append(out, result{t.name, t.done.Load(), t.failed.Load(), float64(t.done.Load()) / secs,
			t.opened.Load() - before[i], t.resumed.Load() - resumedBefore[i], at(0.5), at(0.99)})
		t.mu.Unlock()
	}
	stop.Store(true)
	return json.NewEncoder(os.Stdout).Encode(out)
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "load:", err)
		os.Exit(1)
	}
}
