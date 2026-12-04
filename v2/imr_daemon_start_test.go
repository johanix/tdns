/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */
package tdns

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func primingErrorIn(errs *ServerErrorRegistry) string {
	for _, e := range errs.List() {
		if e.Category == ErrCatUpstream && e.Subtype == ErrSubImrPriming {
			return e.Message
		}
	}
	return ""
}

// While the root cannot be primed, the daemon's resolver is not announced, and
// `config status` says why, but its listeners are open: a client is told
// SERVFAIL, Not Ready, rather than nothing at all, and is answered as soon as
// the root answers (#1216). Start keeps retrying; here the root hints cannot
// be read, which no retry fixes, and shutdown ends it.
func TestImrListensBeforeItIsPrimed(t *testing.T) {
	restoreProcessWideTuning(t)
	prevGlobal := Globals.ImrEngine
	t.Cleanup(func() { Globals.ImrEngine = prevGlobal })

	conf := &Config{}
	conf.Internal.ServerErrors = NewServerErrorRegistry()
	conf.Internal.ImrReady = NewImrReadiness()
	ic := ImrEngineConf{RootHints: filepath.Join(t.TempDir(), "no-such-hints")}
	imr, err := NewImr(context.Background(), ic, ImrOptions{Errors: conf.Internal.ServerErrors})
	if err != nil {
		t.Fatalf("NewImr sends nothing, and failed: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	listened := make(chan struct{})
	ready := make(chan bool, 1)
	go func() { ready <- conf.startImr(ctx, imr, func(context.Context) { close(listened) }) }()

	select {
	case <-listened:
	case <-time.After(5 * time.Second):
		t.Fatal("the listeners did not start while the root could not be primed")
	}
	waitUntil(t, "the failed priming to show in config status", func() bool {
		return primingErrorIn(conf.Internal.ServerErrors) != ""
	})
	if msg := primingErrorIn(conf.Internal.ServerErrors); !strings.Contains(msg, "no-such-hints") {
		t.Errorf("config status says %q; want the priming error", msg)
	}
	if conf.Internal.ImrReady.Published() {
		t.Error("the resolver was announced before the root was primed")
	}

	cancel()
	if <-ready {
		t.Error("startImr reported the resolver Ready")
	}
}

// The ImrEngine goroutine stores the resolver in Globals.ImrEngine twice while
// the API is already serving: InitImrEngine when it builds it, and publishImr
// when it announces it once primed. `config status` and the /imr commands read
// it from there. Nothing orders such a request against either store but the
// lock both take; without it, -race reports the read. A request that arrives
// meanwhile finds no resolver or the stored one, and one after the store finds
// it.
func TestApiReadsTheResolverWhileItIsStored(t *testing.T) {
	restoreProcessWideTuning(t)
	prevGlobal := Globals.ImrEngine
	t.Cleanup(func() { Globals.ImrEngine = prevGlobal })
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	announced := newForwardTestImr(t, nil)

	// Each store is what the ImrEngine goroutine does to a fresh conf.
	stores := []struct {
		name  string
		store func(t *testing.T, conf *Config)
	}{
		{"built", func(t *testing.T, conf *Config) {
			conf.Imr.Testing.Priming = noPriming()
			if err := conf.InitImrEngine(ctx); err != nil {
				t.Errorf("InitImrEngine: %v", err)
			}
		}},
		{"announced", func(t *testing.T, conf *Config) { conf.publishImr(announced) }},
	}
	// Each request reports whether it found the resolver.
	requests := []struct {
		name    string
		request func(t *testing.T, conf *Config) bool
	}{
		{"imr-forward-list", func(t *testing.T, conf *Config) bool {
			body, _ := json.Marshal(ImrMgmtPost{Command: "imr-forward-list"})
			rec := httptest.NewRecorder()
			conf.APIimr()(rec, httptest.NewRequest(http.MethodPost, "/imr", bytes.NewReader(body)))
			var resp ImrMgmtResponse
			if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
				t.Fatal(err)
			}
			if resp.Error && resp.ErrorMsg != "IMR engine not available" {
				t.Errorf("imr-forward-list: %q", resp.ErrorMsg)
			}
			return !resp.Error
		}},
		{"config status", func(t *testing.T, conf *Config) bool {
			body, _ := json.Marshal(ConfigPost{Command: "status"})
			rec := httptest.NewRecorder()
			APIconfig(conf)(rec, httptest.NewRequest(http.MethodPost, "/config", bytes.NewReader(body)))
			var resp ConfigResponse
			if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
				t.Fatal(err)
			}
			return resp.Imr != nil
		}},
	}
	for _, st := range stores {
		for _, tc := range requests {
			t.Run(st.name+"/"+tc.name, func(t *testing.T) {
				Globals.ImrEngine = nil
				conf := &Config{}
				conf.Internal.ServerErrors = NewServerErrorRegistry()
				conf.Internal.ImrReady = NewImrReadiness()
				stored := make(chan struct{})
				go func() { // the ImrEngine goroutine
					defer close(stored)
					st.store(t, conf)
				}()
				tc.request(t, conf)
				<-stored
				if !tc.request(t, conf) {
					t.Errorf("%s after the store finds no resolver", tc.name)
				}
			})
		}
	}
}
