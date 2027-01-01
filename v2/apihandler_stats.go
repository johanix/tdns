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

// StatsPost is a request to /stats (tdns#1228). tdns-auth has every command
// below; tdns-imr has summary.
type StatsPost struct {
	Command string   // queries | client-transports | level | set-level | notify-received | zone-sizes | summary
	Clients []string `json:"clients,omitempty"` // client-transports: addresses or prefixes to show; none: all
	Reset   bool     `json:"reset,omitempty"`   // queries, client-transports: clear ALL of that report's counters after the snapshot
	Zones   []string `json:"zones,omitempty"`   // queries, notify-received, zone-sizes: the zones (FQDNs) to show; none: all
	ByZone  bool     `json:"by_zone,omitempty"` // queries: also show each zone's; naming zones says so too
	// Level and ClientStats are what set-level sets, until a restart or a
	// reload with another value in the config. One left out is not changed.
	Level       *string `json:"level,omitempty"`
	ClientStats *bool   `json:"client_stats,omitempty"`
}

// StatsResponse is /stats's answer.
type StatsResponse struct {
	AppName  string
	Time     time.Time
	Error    bool
	ErrorMsg string
	// State is what the server collects: with queries, client-transports,
	// level and set-level, for the last as it is afterwards.
	State *AuthStatsState `json:"state,omitempty"`
	// Queries is the queries report. Absent when the level is off.
	Queries *AuthCountersReport `json:"queries,omitempty"`
	// ClientTransports is the client-transports report. Absent when
	// client-stats is off.
	ClientTransports *AuthQueryStatsReport `json:"client_transports,omitempty"`
	// NotifyReceived is the notify-received report (notify_received.go).
	NotifyReceived *NotifyReceivedReport `json:"notify_received,omitempty"`
	// ZoneSizes is the zone-sizes report (zone_sizes.go).
	ZoneSizes *ZoneSizesReport `json:"zone_sizes,omitempty"`
	// Summary is the summary report (summary.go).
	Summary *SummaryReport `json:"summary,omitempty"`
}

// APIstats serves /stats. On tdns-auth, queries is the server's query
// counters, and with "by_zone" or "zones" also the zones' own, which exist at
// the level zones; "reset" starts them all again afterwards.
//
// client-transports is the queries per transport, with a row per client for
// the first clients seen: "clients" only filters the rows returned; "reset"
// starts a new period afterwards, every row free, whatever the filter.
//
// level is what the server collects, and set-level changes it.
//
// notify-received is the NOTIFY record: per zone, the last NOTIFY(SOA) it
// accepted and the ones it refused, by source. "zones" only filters the zones
// returned.
//
// zone-sizes is, per zone, the serial it serves, the record count of that
// version, and the last transfer service.maxtransferrecords refused. "zones"
// only filters the zones returned, as for notify-received.
//
// summary is memory, and on tdns-auth the zone counts and records, on
// tdns-imr uptime, the cache counts, trust anchors, forwarding, and
// transports. It has no query numbers.
//
// An unknown command stays an error, so that a client can tell a daemon that
// does not have a command from one with nothing to report.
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

		if Globals.App.Type == AppTypeImr && sp.Command != "summary" {
			resp.Error = true
			resp.ErrorMsg = "unknown stats command: " + sp.Command
			return
		}

		switch sp.Command {
		case "summary":
			rep, msg := summaryReport(conf)
			if msg != "" {
				resp.Error = true
				resp.ErrorMsg = msg
				return
			}
			resp.Summary = &rep

		case "queries", "level", "set-level", "client-transports":
			s := conf.Internal.authStats.Load()
			if s == nil {
				resp.Error = true
				resp.ErrorMsg = "the query counters have not started (they start with the DNS listeners)"
				return
			}
			// What the state says and the report that goes with it are read
			// together: the level may change at any time.
			st, cs := s.stateAndClientRows()
			resp.State = &st
			switch sp.Command {
			case "queries":
				if msg := invalidStatsZone(sp.Zones); msg != "" {
					resp.Error = true
					resp.ErrorMsg = msg
					return
				}
				st, resp.Queries = s.StateAndCounters(sp.Reset, sp.ByZone || len(sp.Zones) > 0, sp.Zones)
				return
			case "level":
				return
			case "set-level":
				if err := s.Set(sp.Level, sp.ClientStats); err != nil {
					resp.Error = true
					resp.ErrorMsg = err.Error()
					return
				}
				st = s.State()
				lgApi.Info("query statistics set", "level", st.Level, "client-stats", st.ClientStats, "from", r.RemoteAddr)
				return
			}
			if cs == nil {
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
			if msg := invalidStatsZone(sp.Zones); msg != "" {
				resp.Error = true
				resp.ErrorMsg = msg
				return
			}
			rep := notifyRecv().report(sp.Zones)
			resp.NotifyReceived = &rep

		case "zone-sizes":
			if msg := invalidStatsZone(sp.Zones); msg != "" {
				resp.Error = true
				resp.ErrorMsg = msg
				return
			}
			rep := zoneSizesReport(sp.Zones)
			resp.ZoneSizes = &rep

		default:
			resp.Error = true
			resp.ErrorMsg = "unknown stats command: " + sp.Command
		}
	}
}

// invalidStatsZone is the refusal of a zone filter naming something that is
// not a domain name, or "" when every name is one.
func invalidStatsZone(zones []string) string {
	for _, z := range zones {
		if _, ok := dns.IsDomainName(z); !ok || z == "" {
			return fmt.Sprintf("invalid zone name %q", z)
		}
	}
	return ""
}
