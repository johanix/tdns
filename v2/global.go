/*
 * Copyright (c) 2024 Johan Stenstam, johani@johani.org
 */
package tdns

import (
	"fmt"
	"net"
	"net/url"
	"sync"

	core "github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
)

type GlobalStuff struct {
	// IMR         string  // trying to get rid of this, use Imr instead
	ImrEngine   *Imr // read through Imr() where the resolver may be starting
	Verbose     bool
	Debug       bool
	Zonename    string
	AgentId     AgentId
	ParentZone  string
	Sig0Keyfile string
	// Api is the legacy single-ApiClient convenience slot. Nothing in
	// tdns/v2 itself reads it any more; the tdns/v2/cli factories all
	// resolve clients via cli.GetApiClient(role, …) against ApiClients
	// below. The field is kept as a shim for external consumers that
	// have not yet migrated:
	//   - tdns-es/es/cli (es_cmds.go, cmd/es-cli/main.go)
	//   - tdns-nm/cmd/{kdc-cli,krs-cli}/main.go, tdns-nm/tnm/cli
	//   - tdns/music/ (music cli commands — legacy)
	// Delete once those are converted to cli.GetApiClient.
	Api         *ApiClient
	ApiClients  map[string]*ApiClient
	PingCount   int
	Slurp       bool
	Algorithm   string
	Rrtype      string
	ShowHeaders bool // -H in various CLI commands
	BaseUri     string
	Port        uint16
	Address     string
	App         AppDetails
	ServerSVCB  *dns.SVCB // ALPN for DoH/DoQ
	TsigKeys    map[string]*TsigDetails
}

var Globals = GlobalStuff{
	//	IMR:     "8.8.8.8:53",
	Verbose:    false,
	Debug:      false,
	ApiClients: map[string]*ApiClient{},
}

// globalImrMu orders the ImrEngine goroutine's stores of Globals.ImrEngine,
// made while the API and the other engines already run, against their reads.
var globalImrMu sync.RWMutex

// Imr returns gs.ImrEngine, read under the lock that the daemon's stores of it
// take: code that may run while the resolver starts reads it here, as a plain
// read of the field races with the store. It is nil until the resolver is
// built, and not primed until conf.Internal.ImrReady says so.
func (gs *GlobalStuff) Imr() *Imr {
	globalImrMu.RLock()
	defer globalImrMu.RUnlock()
	return gs.ImrEngine
}

func (gs *GlobalStuff) setImr(imr *Imr) {
	globalImrMu.Lock()
	defer globalImrMu.Unlock()
	gs.ImrEngine = imr
}

var Zones = core.NewNameMap[*ZoneData]()

func (gs *GlobalStuff) Validate() error {
	// Port is uint16, so it's always <= 65535, no need to check
	if gs.Address != "" {
		if net.ParseIP(gs.Address) == nil {
			return fmt.Errorf("invalid address format: %s", gs.Address)
		}
	}
	if gs.BaseUri != "" {
		// url.Parse alone is too lax: "not a uri" parses without error as a
		// relative reference. A usable base URI for an API endpoint needs both
		// a scheme and a host, so require them explicitly.
		u, err := url.Parse(gs.BaseUri)
		if err != nil || u.Scheme == "" || u.Host == "" {
			return fmt.Errorf("invalid base URI: %s", gs.BaseUri)
		}
	}
	return nil
}
