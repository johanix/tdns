/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package tdns

import (
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/miekg/dns"
)

// StatsPost is a request to tdns-auth's /stats (tdns#1228).
type StatsPost struct {
	Command string   // client-transports | notify-received
	Clients []string `json:"clients,omitempty"` // client-transports: addresses or prefixes to show; none: all
	Reset   bool     `json:"reset,omitempty"`   // client-transports: clear ALL counters after the snapshot
	Zones   []string `json:"zones,omitempty"`   // notify-received: the zones (FQDNs) to show; none: all
}

// StatsResponse is /stats's answer.
type StatsResponse struct {
	AppName  string
	Time     time.Time
	Error    bool
	ErrorMsg string
	// ClientTransports is the client-transports report.
	ClientTransports *AuthQueryStatsReport `json:"client_transports,omitempty"`
	// NotifyReceived is the notify-received report (notify_received.go).
	NotifyReceived *NotifyReceivedReport `json:"notify_received,omitempty"`
}

// APIstats serves tdns-auth's query counters. client-transports is the
// queries per transport, with a row per client for the first clients seen when
// authengine.client-stats is on: "clients" only filters the rows returned;
// "reset" starts a new period afterwards, every row free, whatever the filter.
//
// notify-received is the NOTIFY record: per zone, the last NOTIFY(SOA) it
// accepted and the ones it refused, by source. "zones" only filters the zones
// returned. An unknown command stays an error, so that a client can tell a
// daemon that does not have a command from one with nothing to report.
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

		case "notify-received":
			for _, z := range sp.Zones {
				if _, ok := dns.IsDomainName(z); !ok || z == "" {
					resp.Error = true
					resp.ErrorMsg = fmt.Sprintf("invalid zone name %q", z)
					return
				}
			}
			rep := notifyRecv().report(sp.Zones)
			resp.NotifyReceived = &rep

		default:
			resp.Error = true
			resp.ErrorMsg = "unknown stats command: " + sp.Command
		}
	}
}
