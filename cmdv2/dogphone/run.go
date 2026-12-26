/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"sync"

	"github.com/johanix/tdns/v2/dog"
	"github.com/miekg/dns"
)

// Request is what the app asks for: a dog command line, in parts.
type Request struct {
	Args     []string `json:"args"`
	Reverse  []string `json:"reverse"`
	Port     string   `json:"port"`
	TsigKey  string   `json:"tsigKey"`
	IPv4Only bool     `json:"ipv4Only"`
	IPv6Only bool     `json:"ipv6Only"`
}

// table holds the runs that have not ended.
type table struct {
	mu   sync.Mutex
	last uint64
	live map[uint64]liveRun
}

type liveRun struct {
	ctx    context.Context
	cancel context.CancelFunc
}

var runs = table{live: map[uint64]liveRun{}}

func (t *table) new() uint64 {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.last++
	ctx, cancel := context.WithCancel(context.Background())
	t.live[t.last] = liveRun{ctx, cancel}
	return t.last
}

func (t *table) cancel(id uint64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if r, ok := t.live[id]; ok {
		r.cancel()
	}
}

func (t *table) end(id uint64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if r, ok := t.live[id]; ok {
		r.cancel()
		delete(t.live, id)
	}
}

func (t *table) run(id uint64, request []byte, resolvers []string) Response {
	t.mu.Lock()
	r, ok := t.live[id]
	t.mu.Unlock()
	if !ok {
		return Response{Error: fmt.Sprintf("no run has the id %d", id)}
	}
	defer t.end(id)
	var rq Request
	if err := json.Unmarshal(request, &rq); err != nil {
		return Response{Error: err.Error()}
	}
	return rq.run(r.ctx, resolvers)
}

// run is one run of dog. A panic in it is an error of the run: in a library it
// would end the app.
func (rq Request) run(ctx context.Context, resolvers []string) (resp Response) {
	defer func() {
		if p := recover(); p != nil {
			resp = Response{Error: fmt.Sprintf("dog failed: %v", p)}
		}
	}()
	resolver, err := pickResolver(resolvers, rq.IPv4Only, rq.IPv6Only)
	if err != nil && !namesServer(rq.Args) {
		return Response{Error: err.Error()}
	}
	var out, errOut strings.Builder
	results, err := dog.Request{
		Args: rq.Args, Reverse: rq.Reverse, Port: rq.Port, TsigKey: rq.TsigKey,
		IPv4Only: rq.IPv4Only, IPv6Only: rq.IPv6Only, Resolver: resolver,
	}.Run(ctx, &out, &errOut)
	resp = newResponse(results, out.String(), errOut.String())
	switch {
	case ctx.Err() != nil:
		resp.Cancelled = true
	case err != nil:
		resp.Error = err.Error()
	}
	return resp
}

func namesServer(args []string) bool {
	for _, a := range args {
		if strings.HasPrefix(a, "@") || strings.Contains(a, "://") {
			return true
		}
	}
	return false
}

// pickResolver is the first of the system's resolvers that dog can ask: not a
// link-local address, whose zone dog's server argument has no place for.
func pickResolver(resolvers []string, v4, v6 bool) (string, error) {
	for _, s := range resolvers {
		ip, err := netip.ParseAddr(s)
		if err != nil || ip.Zone() != "" || ip.IsLinkLocalUnicast() || v4 && !ip.Is4() || v6 && ip.Is4() {
			continue
		}
		return s, nil
	}
	if len(resolvers) == 0 {
		return "", errors.New("this network has not given the phone a resolver; choose a server")
	}
	return "", fmt.Errorf("none of this network's resolvers (%s) can be used here; choose a server",
		strings.Join(resolvers, ", "))
}

func typeNames() []string {
	names := make([]string, 0, len(dns.StringToType))
	for name, t := range dns.StringToType {
		if t != dns.TypeNone && t != dns.TypeReserved && t != dns.TypeOPT && t != dns.TypeTSIG {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	return names
}
