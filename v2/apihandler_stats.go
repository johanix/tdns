/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package tdns

import (
	"encoding/json"
	"net/http"
	"time"
)

// StatsPost is a request to tdns-auth's /stats (tdns#1228).
type StatsPost struct {
	Command string   // client-transports
	Clients []string `json:"clients,omitempty"` // client-transports: addresses or prefixes to show; none: all
	Reset   bool     `json:"reset,omitempty"`   // client-transports: clear ALL counters after the snapshot
}

// StatsResponse is /stats's answer.
type StatsResponse struct {
	AppName  string
	Time     time.Time
	Error    bool
	ErrorMsg string
	// ClientTransports is the client-transports report.
	ClientTransports *AuthQueryStatsReport `json:"client_transports,omitempty"`
}

// APIstats serves tdns-auth's query counters. client-transports is the
// queries per transport, with a row per client for the first clients seen when
// authengine.client-stats is on: "clients" only filters the rows returned;
// "reset" starts a new period afterwards, every row free, whatever the filter.
func APIstats(conf *Config) func(w http.ResponseWriter, r *http.Request) {
	return func(w http.ResponseWriter, r *http.Request) {
		resp := StatsResponse{AppName: Globals.App.Name, Time: time.Now()}
		defer func() {
			w.Header().Set("Content-Type", "application/json")
			if err := json.NewEncoder(w).Encode(resp); err != nil {
				lgApi.Error("json encoder failed", "err", err)
			}
		}()

		var sp StatsPost
		if err := json.NewDecoder(r.Body).Decode(&sp); err != nil {
			// A malformed request, not a refusal: 400. The header goes out
			// here, so the deferred encoder only writes the body.
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			resp.Error = true
			resp.ErrorMsg = "error decoding the request: " + err.Error()
			return
		}
		lgApi.Debug("received /stats request", "cmd", sp.Command, "from", r.RemoteAddr)

		switch sp.Command {
		case "client-transports":
			cs := conf.Internal.authQueryStats.Load()
			if cs == nil {
				resp.Error = true
				resp.ErrorMsg = "the query counters have not started (they start with the DNS listeners)"
				return
			}
			filter, err := ParseClientFilter(sp.Clients)
			if err != nil {
				resp.Error = true
				resp.ErrorMsg = err.Error()
				return
			}
			rep := cs.Snapshot(filter, sp.Reset)
			resp.ClientTransports = &rep

		default:
			resp.Error = true
			resp.ErrorMsg = "unknown stats command: " + sp.Command
		}
	}
}
