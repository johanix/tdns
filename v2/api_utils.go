/*
 * Copyright (c) 2024 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */
package tdns

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"sync/atomic"
	"time"

	"github.com/gorilla/mux"
)

type PingPost struct {
	Msg   string
	Pings int
}

type PingResponse struct {
	Time       time.Time
	Client     string
	BootTime   time.Time
	Version    string
	ServerHost string // "master.dnslab"
	Daemon     string // "tdns-auth"
	Msg        string
	Pings      int
	Pongs      int
	// Auth is who the daemon thinks the caller is: "authenticated as anna
	// (read-write) by certificate", "... by api key", or "on the local socket
	// (admin)". The diagnostic when access does not work as expected.
	Auth string `json:",omitempty"`
	// The same, in parts, for a client to put in a line of its own: the role
	// ("admin", "read-write", "read-only"), how the caller was
	// authenticated ("local socket", "certificate", "api key") and who it is
	// (the access-file client, "apikey" or "local").
	Role     string `json:",omitempty"`
	Via      string `json:",omitempty"`
	Identity string `json:",omitempty"`
	// ServiceName is the daemon's service.name, the identity the operator
	// gave this instance. Unlike ServerHost it tells apart several daemons on
	// one host. Empty when the config has none.
	ServiceName string `json:",omitempty"`
}

var pongs atomic.Int64 // the pings answered since the start

func APIping(conf *Config) func(w http.ResponseWriter, r *http.Request) {
	return func(w http.ResponseWriter, r *http.Request) {

		tls := ""
		if r.TLS != nil {
			tls = "TLS "
		}

		lgApi.Debug("received ping request", "tls", tls != "", "from", r.RemoteAddr, "app", Globals.App.Name)

		decoder := json.NewDecoder(r.Body)
		var pp PingPost
		err := decoder.Decode(&pp)
		if err != nil {
			lgApi.Warn("error decoding ping request", "err", err)
		}
		count := pongs.Add(1)
		hostname, _ := os.Hostname()
		// A connection on the local admin socket has no remote address ("",
		// or "@" on some systems): say which way it came instead.
		client := r.RemoteAddr
		if client == "" || client == "@" {
			client = "admin socket"
		}
		var serviceName string
		if conf != nil {
			serviceName = conf.Service.Name
		}
		response := PingResponse{
			ServiceName: serviceName,
			Time:        time.Now(),
			BootTime:    Globals.App.ServerBootTime,
			Version:     Globals.App.Version,
			Daemon:      Globals.App.Name,
			ServerHost:  hostname,
			Client:      client,
			Msg:         fmt.Sprintf("%spong from %s @ %s", tls, Globals.App.Name, hostname),
			Pings:       pp.Pings + 1,
			Pongs:       int(count),
		}
		if id, ok := ApiIdentityFrom(r.Context()); ok {
			response.Auth = id.Describe()
			response.Role, response.Via, response.Identity = id.Role.String(), id.Via, id.Name
		}

		// select {
		// case conf.Internal.KeyDB.UpdateQ <- UpdateRequest{Cmd: "PING", ZoneName: "whatever."}:
		//	log.Printf("APIping: sent PING to update queue")
		// case <-time.After(5 * time.Second):
		//	log.Printf("APIping: timeout sending PING to update queue")
		// }

		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(response); err != nil {
			lgApi.Error("APIping: failed to encode response", "err", err)
		}
	}
}

func walkRoutes(router *mux.Router, address string) {
	lgApi.Info("defined API endpoints", "address", address)

	walker := func(route *mux.Route, router *mux.Router, ancestors []*mux.Route) error {
		path, _ := route.GetPathTemplate()
		methods, _ := route.GetMethods()
		for m := range methods {
			lgApi.Debug("route", "method", methods[m], "path", path)
		}
		return nil
	}
	if err := router.Walk(walker); err != nil {
		lgApi.Error("failed to walk routes", "err", err)
		panic(fmt.Sprintf("failed to walk routes: %s", err.Error()))
	}
}
