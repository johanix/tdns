/*
 * Copyright (c) Johan Stenstam, johani@johani.org
 *
 * API client configuration, role → clientKey registry, and the
 * shared InitApiClients helper used by each CLI binary's root.go.
 */
package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	tdns "github.com/johanix/tdns/v2"
)

// ApiDetails is one entry in the apiservers list of a CLI config file.
type ApiDetails struct {
	// Name is the entry's name, and the command word that reaches it: the
	// first daemon of a role is named after the role (auth, imr, agent),
	// any further one after its config file or --name (auth2).
	Name string `validate:"required" yaml:"name"`
	// BaseURL is the daemon's TCP API (https://host:port/api/v1), or "" for
	// an entry that reaches its daemon only through the local admin socket
	// its config-file: names.
	BaseURL string `yaml:"baseurl"`
	Command string `yaml:"command,omitempty"`
	// Role is the daemon type: auth, agent, imr. An entry named after its
	// role is that role's entry, reached through the role's command tree
	// (tdns-cli auth ...). Any other name with a role: gets a command tree
	// of its own (tdns-cli auth2 ...). An entry named after its role may
	// leave role: out.
	//
	// mapstructure as well as yaml, for the same reason ConfigFile below
	// carries one: the CLI roots decode with viper.Unmarshal, which never
	// consults yaml tags.
	Role string `yaml:"role,omitempty" mapstructure:"role"`
	// mapstructure as well as yaml: the CLI roots decode this file with
	// viper.Unmarshal, which never consults yaml tags. "config-file" does not
	// match the field name, so without this tag it decodes to "" in silence.
	ConfigFile string `yaml:"config-file,omitempty" mapstructure:"config-file"`
	// Pins are the SPKI SHA-256 pins of the daemon's API certificate: its
	// current one, and the next one during a change. Over TCP the CLI
	// verifies the daemon by them and nothing else, and presents the client
	// certificate (CliConf.Client, or a remote entry's own Client).
	Pins []string `yaml:"pins,omitempty" mapstructure:"pins"`
	// Remote marks an entry for a daemon on another host (config remote
	// add, design 2026-12-16): it has no config-file: and no command:, and
	// reaches its daemon over TCP alone, with its own client pair (Client).
	// The marker says the kind; it is never inferred from the address.
	//
	// mapstructure as well as yaml, as for the fields above: viper.Unmarshal
	// never consults yaml tags.
	Remote bool `yaml:"remote,omitempty" mapstructure:"remote"`
	// Client is a remote entry's own client pair, the remote-op pair that
	// config remote prep makes. A local entry has none: it presents the CLI
	// config's client: block (CliConf.Client).
	Client CliClientConf `yaml:"client,omitempty" mapstructure:"client"`
}

// CliConf is the parsed CLI config. Each CLI binary's root.go populates
// one of these (currently via viper + Unmarshal) and hands it to
// InitApiClients.
type CliConf struct {
	ApiServers []ApiDetails
	Keys       tdns.KeyConf
	// Client names the operator's own certificate, presented on every TCP
	// connection. Unset, the default location is used
	// (DefaultClientCertPaths).
	Client CliClientConf
	// File is the CLI config this run read, named in the commands a
	// refusal advises. Set by the root, never from the config itself.
	File string `mapstructure:"-"`
}

// CliClientConf is the CLI config's client: block.
type CliClientConf struct {
	Cert string `yaml:"cert" mapstructure:"cert"`
	Key  string `yaml:"key" mapstructure:"key"`
}

// apiClientErrors records why an entry has no client; GetApiClient reports it
// when that entry is used, so one bad entry does not stop the others.
var apiClientErrors = map[string]error{}

// apiClientWarnings are said once, when the entry is first used.
var apiClientWarnings = map[string]string{}

// socketPending holds the entries whose daemon's local admin socket is checked
// when the entry is first used (GetApiClient), not when the CLI starts. The
// check asks the daemon which config it runs, and a command uses one entry:
// asking every daemon in the CLI config first cost a round trip each, and a
// daemon that hangs would hold up commands for the others.
var socketPending = map[string]pendingClient{}

type pendingClient struct {
	e  ApiDetails
	cc CliClientConf
}

// roleToClientKey maps Cobra-tree role names (e.g. "auth", "signer") to
// the clientKey used to look up the ApiClient in tdns.Globals.ApiClients:
// the name of the role's entry, which is the role itself (auth -> auth).
//
// Each CLI package owns the roles for the daemons it interacts with
// and registers them via RegisterRole in its own init(). Downstream
// packages (e.g. tdns-mp/v2/cli) can override entries set by upstream
// packages; the per-binary effective map is the union of whichever
// cli packages the binary imports.
var roleToClientKey = map[string]string{}

// RegisterRole associates role with clientKey. Later calls for the
// same role override earlier ones — this is how a downstream package
// points a role at its own daemon's entry.
//
// The map is not concurrency-safe, so this must be called before any
// goroutine can read it. Two callers qualify: package init() (init ordering
// inside a package is deterministic, and across imported packages topological,
// which is what makes downstream overrides work), and WireInstanceTrees during
// Execute, before cobra dispatches anything. Do not call it from a running
// command.
func RegisterRole(role, clientKey string) {
	roleToClientKey[role] = clientKey
}

func init() {
	// tdns-owned roles. Downstream cli packages register their own
	// daemons' roles (signer/combiner/agent→mpagent in tdns-mp,
	// kdc/krs in tdns-nm, …).
	// An entry's name is its command word (design 2026-11-26, change 3).
	RegisterRole("auth", "auth")
	RegisterRole("imr", "imr")
	RegisterRole("agent", "agent")
	// The scanner's daemon, tdns-scanner, is built in tdns-apps; its code
	// and its command tree (scanner_cmds.go) are here, so tdns-cli drives
	// it as it drives its own daemons.
	RegisterRole("scanner", "scanner")
	RegisterOldEntryName("tdns-auth", "auth")
	RegisterOldEntryName("tdns-imr", "imr")
	RegisterOldEntryName("tdns-agent", "agent")
	RegisterOldEntryName("tdns-scanner", "scanner")
}

// oldEntryNames maps an entry name of the past (the program's name, before
// an entry's name was its command word) to the name it has now. An entry
// with an old name is not used: every command that would need it says to
// rename it (config update <old> --rename <new>), and config check fails on
// it. There is no compatibility.
var oldEntryNames = map[string]string{}

// RegisterOldEntryName records that entries once named old are now named
// new. As RegisterRole, only from init() or before Execute.
func RegisterOldEntryName(old, new string) {
	oldEntryNames[old] = new
}

// renamedTo is the name entry e must have now, when its name is an old one
// (oldEntryNames), else "".
func renamedTo(e ApiDetails) string {
	n := oldEntryNames[e.Name]
	if n == "" || e.Role == "" {
		return n
	}
	// An explicit role decides: tdns-auth with role: agent is the agent's
	// entry under an old name, so it becomes agent (which checkRename takes).
	if key := roleToClientKey[e.Role]; key != "" {
		return key
	}
	return n
}

// apiConfig is the most recent CliConf passed to InitApiClients, with the
// entries that got a client. Used by getApiDetailsByClientKey to look up
// per-server config (command path for "daemon start", config-file for
// "keys generate", etc.) without reaching back into viper. allEntries are
// all of its entries, for the refusal that names an entry with an old name.
var apiConfig *CliConf
var allEntries []ApiDetails

// runCliConfig is the CLI config file the advice of this run names: the
// one InitApiClients read, else "" (the default). A config command reads
// its CLI config itself, with no InitApiClients, and passes that file to
// the client construction it does (newApiClientFor's cfg).
func runCliConfig() string {
	if c := apiConfig; c != nil {
		return c.File
	}
	return ""
}

// InitApiClients creates a tdns.ApiClient for every entry in
// c.ApiServers and stashes them in tdns.Globals.ApiClients. Also
// parses TSIG keys from c.Keys and records c for later config
// lookups.
//
// Unlike the previous per-binary implementations, this does *not*
// require a client for any one role. Callers resolve their ApiClient
// via GetApiClient(role, …) and get a use-time failure if the role
// they need isn't configured.
func InitApiClients(c *CliConf) error {
	if c == nil {
		return fmt.Errorf("InitApiClients: nil CliConf")
	}

	// Only the instance entries the wiring gave a command tree get a client
	// (see clientEntries); the wiring has already warned about the others.
	servers := clientEntries(c.ApiServers)

	// The config lookups by client name (config-file:, the daemon command)
	// must find the entry whose client was built, not a left-out instance
	// that happens to come first. Set before the clients are built: a
	// refusal made while building one names this run's CLI config.
	cc := *c
	cc.ApiServers = servers
	apiConfig = &cc
	allEntries = append([]ApiDetails(nil), c.ApiServers...)

	if tdns.Globals.Debug {
		fmt.Printf("InitApiClients: setting up API clients for:")
	}
	for _, val := range servers {
		delete(socketPending, val.Name)
		if socketCandidate(val) {
			// Its socket is checked on first use (resolvePending). Until
			// then, the TCP client, for code that reads the client table
			// without GetApiClient (the tdns.Globals.Api shim below).
			socketPending[val.Name] = pendingClient{e: val, cc: c.Client}
			delete(apiClientErrors, val.Name)
			delete(apiClientWarnings, val.Name)
			delete(tdns.Globals.ApiClients, val.Name)
			if val.BaseURL != "" {
				if ac, _, err := buildApiClient(c.File, val, c.Client, "", ""); err == nil {
					tdns.Globals.ApiClients[val.Name] = ac
				}
			}
			continue
		}
		ac, warn, err := newApiClientFor(c.File, val, c.Client)
		if err != nil {
			apiClientErrors[val.Name] = err
			delete(tdns.Globals.ApiClients, val.Name)
			continue
		}
		delete(apiClientErrors, val.Name)
		if warn != "" {
			apiClientWarnings[val.Name] = warn
		}
		tdns.Globals.ApiClients[val.Name] = ac
		if tdns.Globals.Debug {
			fmt.Printf(" %s", val.Name)
		}
	}
	if tdns.Globals.Debug {
		fmt.Printf("\n")
	}

	// Shim: tdns.Globals.Api is still used by external packages
	// (tdns-es, tdns-nm). Point it at the auth client
	// when available so those keep working. Nothing inside tdns/v2/cli
	// reads it any more; the shim can go away once the external
	// consumers migrate to GetApiClient(role, …).
	if authClient, ok := tdns.Globals.ApiClients[roleToClientKey["auth"]]; ok {
		tdns.Globals.Api = authClient
	}

	numtsigs, _ := tdns.ParseTsigKeys(&c.Keys)
	if tdns.Globals.Debug {
		fmt.Printf("Parsed %d TSIG keys\n", numtsigs)
	}

	return nil
}

// GetApiClient returns the configured ApiClient for the given role.
// The role is resolved to a clientKey via the RegisterRole registry
// and looked up in tdns.Globals.ApiClients. dieOnError controls
// whether unknown/missing roles terminate the process.
func GetApiClient(role string, dieOnError bool) (*tdns.ApiClient, error) {
	clientKey := getClientKeyFromParent(role)
	if clientKey == "" {
		if dieOnError {
			fatalf("unknown role: %s", role)
		}
		return nil, fmt.Errorf("unknown role: %s", role)
	}

	resolvePending(clientKey)
	client := tdns.Globals.ApiClients[clientKey]
	if client == nil {
		if err := apiClientErrors[clientKey]; err != nil {
			if dieOnError {
				dieOn(err)
			}
			return nil, err
		}
		err := missingEntry(role, clientKey)
		if dieOnError {
			dieOn(err)
		}
		return nil, err
	}

	if w := apiClientWarnings[clientKey]; w != "" {
		fmt.Fprintf(os.Stderr, "Warning: %s\n", w)
		delete(apiClientWarnings, clientKey)
	}
	if tdns.Globals.Debug {
		fmt.Printf("Using API client for %q:\nBaseUrl: %s\n", clientKey, client.BaseUrl)
	}
	return client, nil
}

// resolvePending builds the client of an entry whose socket check
// InitApiClients left for first use: over the daemon's local admin socket when
// it answers and is that daemon, else over TCP. Once per entry.
func resolvePending(name string) {
	p, ok := socketPending[name]
	if !ok {
		return
	}
	delete(socketPending, name)
	delete(apiClientWarnings, name)
	ac, warn, err := newApiClientFor(runCliConfig(), p.e, p.cc)
	if err != nil {
		apiClientErrors[name] = err
		delete(tdns.Globals.ApiClients, name)
		return
	}
	delete(apiClientErrors, name)
	if warn != "" {
		apiClientWarnings[name] = warn
	}
	tdns.Globals.ApiClients[name] = ac
	if name == roleToClientKey["auth"] {
		tdns.Globals.Api = ac
	}
}

// missingEntry is the refusal for a role whose entry (clientKey) the CLI
// config does not have: an entry with the old name says to rename it, else
// config add, with the placeholder for the daemon config: no path is
// guessed (Johan, 2026-12-17). A role the tool does not drive, or one with
// no daemon record, gets that error instead: no config add of this tool
// would add it.
func missingEntry(role, clientKey string) error {
	cfg := DefaultCliConfigFile
	if f := runCliConfig(); f != "" {
		cfg = f
	}
	// Before the rename: config update refuses an entry of a role the tool
	// does not drive, the --rename too.
	daemon := effectiveRole(role)
	if notDriven(daemon) {
		return fmt.Errorf("the CLI config %s has no entry\nnamed %q, and %s does not drive %s\n(it drives %s)",
			cfg, clientKey, ToolName, daemon, toolRoleList())
	}
	// Before the rename too: a role with no daemon record is a bug in the
	// tool, which no repair of the CLI config mends.
	if _, err := defaultDaemonConfig(daemon); err != nil {
		// Printed after "Error: " (dieOn), and the role may be a long
		// instance name: wrapped, not broken at a fixed place.
		return errors.New(textAfter("Error: ", fmt.Sprintf("the CLI config %s has no entry named %q, and %v", cfg, clientKey, err)))
	}
	for _, e := range allEntries {
		if renamedTo(e) == clientKey {
			return clientRefusal{entry: clientKey,
				why: fmt.Sprintf("the CLI config %s names it %q, the old\nname; an entry's name is now its command word", cfg, e.Name),
				fix: cliFor(cfg) + " config update " + shellQuote(e.Name) + " --rename " + shellQuote(clientKey)}
		}
	}
	return clientRefusal{entry: clientKey,
		why: fmt.Sprintf("the CLI config %s has no entry\nnamed %q", cfg, clientKey),
		fix: ConfigAddHint(cfg) + " " + daemonConfigPlaceholder}
}

// roleEntry is role's apiservers entry, for a command that needs the entry
// but not its API client (daemon start, stop and restart; the client
// commands). Without one it is the refusal GetApiClient gives: an unknown
// role, an entry under its old name, or no entry and the config add that
// makes one. No entry, no communication: no default daemon config stands
// in for a missing entry, and no other role's entry for an unknown role.
func roleEntry(role string) (*ApiDetails, error) {
	key := getClientKeyFromParent(role)
	if key != "" {
		if ad := getApiDetailsByClientKey(key); ad != nil {
			return ad, nil
		}
	}
	_, err := GetApiClient(role, false)
	if err == nil {
		// A client with no entry, which InitApiClients never makes: still
		// no entry.
		err = missingEntry(role, key)
	}
	return nil, err
}

// ApiClientByName is the client of the apiservers entry called name, its
// daemon's local admin socket checked as GetApiClient does, or nil: for tools
// that pick an entry by name, not by role (tdns-debug --target).
func ApiClientByName(name string) *tdns.ApiClient {
	resolvePending(name)
	return tdns.Globals.ApiClients[name]
}

// isUnixURL says whether baseurl is a local socket URL, its scheme in any case.
func isUnixURL(baseurl string) bool {
	return len(baseurl) >= 7 && strings.EqualFold(baseurl[:7], "unix://")
}

// socketCandidate says whether e may reach its daemon over the daemon's local
// admin socket: it names the daemon's config, it is not a socket entry, and
// --tcp was not given. Never a remote entry: its daemon is on another host.
func socketCandidate(e ApiDetails) bool {
	return !ForceTCP && !e.Remote && e.ConfigFile != "" && !isUnixURL(e.BaseURL)
}

// tcpRefusal is r, unless e's TCP address is on this host but not one its
// daemon listens on (a stale address), and the socket was not used (not
// root, the daemon not running, or --tcp): then that is why, and config
// update --repin is the fix. It takes the daemon's own address and pins,
// and enrols nothing. cfg is the CLI config the fix names (updateFix).
func tcpRefusal(cfg string, e ApiDetails, r clientRefusal) clientRefusal {
	hp, addrs := addressNotListed(e)
	if hp == "" {
		return r
	}
	return updateRefusal(cfg, e, fmt.Sprintf("its address %s is not one %s listens on (%s)",
		hp, e.ConfigFile, strings.Join(addrs, ", ")), "--repin")
}

// addressNotListed is e's TCP address and the addresses its daemon config
// lists, when e's is on this host but not one that daemon listens on
// (servesAddress): a stale address of this host's daemon. "" and nil
// otherwise, an address on another host among them (that config may not be
// the daemon's there). With --tcp too: the address is as stale then.
func addressNotListed(e ApiDetails) (string, []string) {
	if e.ConfigFile == "" || e.BaseURL == "" || isUnixURL(e.BaseURL) {
		return "", nil
	}
	sock, listen := daemonSocket(e.ConfigFile)
	hp := hostPort(e.BaseURL)
	if sock == "" || len(listen) == 0 || hp == "" || servesAddress(listen, hp) || !onThisHost(hp) {
		return "", nil
	}
	return hp, listen
}

// clientRefusal is an entry tdns-cli will not connect through: why, and the
// command that fixes it. GetApiClient prints it as a refusal, the command on
// a line of its own; Error() is the one-line form, for config list. With no
// fix (updateRefusal for a role with no daemon record), why says it all.
type clientRefusal struct {
	entry, why, fix string
}

func (r clientRefusal) Error() string {
	msg := fmt.Sprintf("not connecting to %s: %s", r.entry, strings.ReplaceAll(r.why, "\n", " "))
	if r.fix == "" {
		return msg
	}
	return msg + "; fix: " + r.fix
}

// cliForThisRun is the ToolName command for the CLI config this run read:
// with --config <that file> when it is not the default (#1205).
func cliForThisRun() string {
	return cliFor(runCliConfig())
}

// updateFix is the config update command that fixes entry e, in the CLI
// config cfg ("" the default, cliFor): flag is --cert (your certificate
// enrolled, the daemon's address and pins taken) or --repin (its new pins
// taken). An entry without config-file: gets none: it is incomplete
// (noConfigFile). Nor does an entry of a role the tool does not drive:
// config update refuses it.
func updateFix(cfg string, e ApiDetails, flag string) (string, error) {
	if role := entryRole(e); notDriven(role) {
		return "", fmt.Errorf("%s does not drive %s", ToolName, role)
	}
	if e.Remote {
		// config update takes no --cert or --repin for a remote entry.
		return "", fmt.Errorf("%s is a remote entry, which config update %s does not change", e.Name, flag)
	}
	if e.ConfigFile == "" {
		return "", noConfigFile(e)
	}
	return cliFor(cfg) + " config update " + shellQuote(e.Name) + " " + flag, nil
}

// incompleteEntry is an entry that fits neither the local rule nor the
// remote one (design 2026-12-16 section 4): why says what it lacks, or
// what it has that its kind does not use. Every incompleteEntry is
// errIncomplete (errors.Is): one verdict, and one fix for each kind
// (incompleteAdvice).
type incompleteEntry struct{ why string }

func (e incompleteEntry) Error() string { return "the entry is incomplete: " + e.why }

func (incompleteEntry) Is(target error) bool {
	_, ok := target.(incompleteEntry)
	return ok
}

// errIncomplete is what a local entry with no config-file: is: config add
// always writes one, and no path is guessed for one that lacks it (Johan,
// 2026-12-16). It is removed and added again (incompleteFix). Any other
// incomplete entry (entryIncomplete) is errIncomplete too, for errors.Is.
var errIncomplete error = incompleteEntry{why: "it has no config-file:"}

// incompleteHow is what to do with an incomplete local entry, before
// incompleteFix.
const incompleteHow = "Remove it from the CLI config, then add it again on the daemon's host:"

// incompleteRemoteHow is what to do with an incomplete remote entry,
// before remotePrepCmd.
const incompleteRemoteHow = "Remove it from the CLI config, then make it again, starting on this host:"

// incompleteFix is the config add that, after the incomplete entry is
// removed from the CLI config cfg, adds it again from its daemon config.
func incompleteFix(cfg string) string {
	return ConfigAddHint(cfg) + " " + daemonConfigPlaceholder
}

// incompleteAdvice is what to do with e, an incomplete entry of the CLI
// config cfg, and the command that starts it: config add again for a
// local entry, config remote prep again for a remote one (its marker
// says which).
func incompleteAdvice(cfg string, e ApiDetails) (how, fix string) {
	if e.Remote {
		return incompleteRemoteHow, remotePrepCmd()
	}
	if e.ConfigFile != "" && e.Command == "" && e.Client == (CliClientConf{}) {
		// Only its command: is missing: added in place, the entry keeps
		// its name and pins. config add again would need --command
		// where the daemon config has no service.binary.
		program := binaryPlaceholder
		if sb, err := configServiceBinary(e.ConfigFile); err == nil && filepath.IsAbs(sb) {
			// Shell-quoted as config add writes it: command: is
			// split into words (daemonCommandLine).
			program = yamlScalar(shellQuote(sb))
		}
		return incompleteCommandHow, "command: " + program
	}
	return incompleteHow, incompleteFix(cfg)
}

// incompleteCommandHow is what to do with a local entry whose command: is
// all it lacks, before the line to add.
const incompleteCommandHow = "Add its command: to it in the CLI config, the program that runs its daemon; the entry keeps its name and pins:"

// entryIncomplete is why e fits neither kind's rule (section 4 of the
// design of 2026-12-16), or nil. A remote entry (remote: true) is
// complete with role:, an https baseurl: outside loopback, pins: and a
// client: pair whose files are there, and with no config-file: and no
// command:. A local one has a config-file:, a command: and no client:.
// The command: is explicit: no default path stands in for a missing one
// (Johan, 2026-12-17: "Stuff should be explicit"), and config add always
// writes one. What else a local entry lacks (a pin, an address) has its
// own verdict and fix.
func entryIncomplete(e ApiDetails) error {
	if !e.Remote {
		switch {
		case e.ConfigFile == "":
			return errIncomplete
		case e.Command == "":
			return incompleteEntry{why: "it has no command:"}
		case e.Client != (CliClientConf{}):
			return incompleteEntry{why: "it is a local entry, and has a client: block, which only a remote entry has"}
		}
		return nil
	}
	switch {
	case e.ConfigFile != "":
		return incompleteEntry{why: "it is remote: true, and has a config-file:, which only a local entry has"}
	case e.Command != "":
		return incompleteEntry{why: "it is remote: true, and has a command:, which only a local entry has"}
	case e.Role == "":
		return incompleteEntry{why: "it is remote: true, and has no role:"}
	}
	if why := remoteURLProblem(e.BaseURL); why != "" {
		return incompleteEntry{why: "its baseurl: " + why}
	}
	switch {
	case len(e.Pins) == 0:
		return incompleteEntry{why: "it is remote: true, and has no pins:"}
	case e.Client.Cert == "" || e.Client.Key == "":
		return incompleteEntry{why: "it is remote: true, and its client: block does not name both cert: and key:"}
	}
	for _, f := range []string{e.Client.Cert, e.Client.Key} {
		if _, err := os.Stat(f); err != nil {
			return incompleteEntry{why: "its client pair is not there: " + f}
		}
	}
	return nil
}

// remoteURLProblem is why baseurl is not one a remote entry can have, or
// "": an https URL whose host is not loopback.
func remoteURLProblem(baseurl string) string {
	if baseurl == "" {
		return "is missing"
	}
	u, err := url.Parse(baseurl)
	switch {
	case err != nil || u.Host == "":
		return baseurl + " is not a URL"
	case !strings.EqualFold(u.Scheme, "https"):
		return baseurl + " is not https"
	case u.Hostname() == "":
		// Dialled, an empty host is this one.
		return baseurl + " names no host"
	case isLoopbackHost(u.Hostname()) && !loopbackIsRemote:
		return baseurl + " is loopback, which is this host"
	case isUnspecifiedHost(u.Hostname()):
		return baseurl + " names no host (" + u.Hostname() + " is every address)"
	case u.RawQuery != "" || u.ForceQuery || u.Fragment != "":
		// The requests append their path to the baseurl: after a query
		// or a fragment it changes nothing.
		return baseurl + " has a query or a fragment"
	}
	return ""
}

// isUnspecifiedHost says whether host is 0.0.0.0 or ::, which name every
// address of a host when listened on, and no host to reach.
func isUnspecifiedHost(host string) bool {
	a, err := netip.ParseAddr(host)
	return err == nil && a.WithZone("").Unmap().IsUnspecified()
}

// loopbackIsRemote lets a test's daemon, which listens on loopback, stand
// for a remote one: remoteURLProblem takes its address. Only tests set it.
var loopbackIsRemote bool

// isLoopbackHost says whether host, an address or a name, is this host's
// loopback: localhost, or a loopback address.
func isLoopbackHost(host string) bool {
	if strings.EqualFold(strings.TrimSuffix(host, "."), "localhost") {
		return true
	}
	a, err := netip.ParseAddr(host)
	return err == nil && a.WithZone("").Unmap().IsLoopback()
}

// incompleteRefusal is the refusal to use e, an incomplete entry (err,
// from entryIncomplete), with what to do and the command that starts it,
// in the CLI config cfg. Printed after "Error: ".
func incompleteRefusal(cfg string, e ApiDetails, err error) error {
	how, fix := incompleteAdvice(cfg, e)
	why := strings.TrimPrefix(err.Error(), "the entry is incomplete: ")
	return errors.New(textAfter("Error: ", fmt.Sprintf("entry %q is incomplete: %s. %s", e.Name, why, how)) +
		"\n" + commandLines(fix, 3))
}

// remoteRefusal is the refusal of a command that runs only on its daemon's
// host (daemon start and restart, the client commands, and every one that
// reads the daemon's config file) for e, a remote entry. The one helper,
// so that every such command says it alike. Printed after "Error: ".
func remoteRefusal(e ApiDetails) error {
	return errors.New(textAfter("Error: ", e.Name+" is remote; run this on the daemon's host"))
}

// needDaemonHost is remoteRefusal for ad when it is a remote entry, else
// nil (ad nil too).
func needDaemonHost(ad *ApiDetails) error {
	if ad != nil && ad.Remote {
		return remoteRefusal(*ad)
	}
	return nil
}

// noConfigFile is why e, an entry with no config-file:, gets no fix:
// errIncomplete, or first, that its role has no daemon record (a bug in
// the tool, which no repair of the CLI config mends).
func noConfigFile(e ApiDetails) error {
	if role := entryRole(e); role != "" {
		if _, err := defaultDaemonConfig(role); err != nil {
			return err
		}
	}
	return errIncomplete
}

// updateRefusal refuses entry e for why, with the config update (flag) that
// fixes it in the CLI config cfg (updateFix). When there is no such
// command, as e's role has no daemon record or is not the tool's, the
// refusal says so instead of printing a fix.
func updateRefusal(cfg string, e ApiDetails, why, flag string) clientRefusal {
	fix, err := updateFix(cfg, e, flag)
	if err != nil {
		return clientRefusal{entry: e.Name, why: why + ",\nand " + err.Error()}
	}
	return clientRefusal{entry: e.Name, why: why, fix: fix}
}

// pinRefusal refuses entry e for want of a pin: config update --cert gives
// it the pins of the certificate its daemon serves, with the client
// certificate enrolled, in the CLI config cfg.
func pinRefusal(cfg string, e ApiDetails, why string) clientRefusal {
	return updateRefusal(cfg, e, why, "--cert")
}

// dieOn ends the process on err, which GetApiClient could not get past. A
// refusal says so plainly, with the command that fixes it on a line of its
// own; anything else is an error. Neither goes through the log: it is the
// answer to the command, not a log line.
func dieOn(err error) {
	var r clientRefusal
	if errors.As(err, &r) {
		lead := "Error: not connecting to " + r.entry + ": " + strings.ReplaceAll(r.why, "\n", " ") + "."
		if r.fix == "" {
			fmt.Fprintln(os.Stderr, strings.Join(wrapText(lead, 72), "\n"))
		} else {
			fmt.Fprintf(os.Stderr, "%s\nFix:\n%s\n", strings.Join(wrapText(lead, 72), "\n"), commandLines(r.fix, 3))
		}
		os.Exit(1)
	}
	fatalf("%v", err)
}

// ForceTCP makes every entry use its TCP address, never its daemon's local
// admin socket (tdns-cli --tcp): to see what a remote operator sees, roles
// and all, from the daemon's own host.
var ForceTCP bool

// usableDaemonSocket is the local admin socket of the daemon e's config-file:
// names, when it answers and is that daemon, or "". Not for an entry that is
// already a socket entry, nor with ForceTCP. Answering takes root (the socket
// is 0600 in a 0700 directory) and a running daemon; anything less leaves the
// TCP address.
//
// Only when the entry's TCP address is one that daemon config lists, is on
// this host (a stale address of this host's daemon: note then warns, with
// the fix), or the entry has none: the same config-file: path exists on
// every host (/etc/tdns/tdns-auth.yaml), so an entry for a daemon on another
// host would otherwise reach the daemon on this one. And only when the
// daemon that answers on the socket says it runs that config file: the path
// comes from the config, but another daemon may hold it (one whose socket:
// names it), and a command for one daemon must not run, as admin, on
// another. Otherwise note says why a socket that answered was not used.
// The fix in note is a config update in the CLI config cfg.
func usableDaemonSocket(cfg string, e ApiDetails) (sock, note string) {
	if !socketCandidate(e) {
		return "", ""
	}
	sock, listen := daemonSocket(e.ConfigFile)
	if sock == "" {
		return "", ""
	}
	stale := ""
	if hp := hostPort(e.BaseURL); e.BaseURL != "" && !listedAddress(listen, hp) {
		// An address on another host: the same config path is on every
		// host, so this host's daemon may not be the one meant. One on this
		// host (loopback, or an address of its own) is this host's daemon:
		// the socket is the way to it, with a warning when the daemon does
		// not listen there (a stale address). A wildcard listener on its
		// port does.
		if !onThisHost(hp) {
			return "", ""
		}
		if !servesAddress(listen, hp) {
			lead := fmt.Sprintf("%s: its address %s is not one %s lists (%s), so the local admin socket is used.",
				e.Name, hp, e.ConfigFile, strings.Join(listen, ", "))
			// e names its config (socketCandidate): the fix needs no
			// daemon record. An entry of a role the tool does not
			// drive has none (updateFix): the warning without it.
			if fix, err := updateFix(cfg, e, "--repin"); err == nil {
				stale = strings.Join(wrapText(lead+" This fixes the entry:", 63), "\n") + "\n" + commandLines(fix, 3)
			} else {
				stale = strings.Join(wrapText(lead, 63), "\n")
			}
		}
	}
	c, err := net.DialTimeout("unix", sock, time.Second)
	if err != nil {
		return "", ""
	}
	c.Close()
	probe := tdns.NewClientWithOptions(e.Name, "unix://"+sock, tdns.ClientOptions{})
	probe.Client.Timeout = 5 * time.Second
	resp, err := askIdentity(probe)
	switch {
	case err != nil:
		return "", fmt.Sprintf("%s: the local admin socket %s did not say which daemon it is (%v); not using it", e.Name, sock, err)
	case resp.ConfigFile == "":
		return "", fmt.Sprintf("%s: the daemon on %s does not say which config it runs; not using its socket", e.Name, sock)
	case resolvedPath(resp.ConfigFile) != resolvedPath(e.ConfigFile):
		return "", fmt.Sprintf("%s: the daemon on %s runs %s, not %s; not using its socket", e.Name, sock, resp.ConfigFile, e.ConfigFile)
	}
	return sock, stale
}

// onThisHost says whether the host of hp (host:port) is this host: localhost,
// a loopback address, or an address of one of its interfaces. A scoped
// address (fe80::1%en0) is this host's when the interface its zone names
// has it: another address on that link is a neighbour's.
func onThisHost(hp string) bool {
	host, _, err := net.SplitHostPort(hp)
	if err != nil {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	addr, err := netip.ParseAddr(host) // net.ParseIP takes no zone
	if err != nil {
		return false
	}
	zone := addr.Zone()
	addr = addr.WithZone("").Unmap()
	if addr.IsLoopback() {
		return true
	}
	var addrs []net.Addr
	if zone != "" {
		ifi := zoneInterface(zone)
		if ifi == nil {
			return false
		}
		addrs, err = ifi.Addrs()
	} else {
		addrs, err = net.InterfaceAddrs()
	}
	if err != nil {
		return false
	}
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok {
			if ia, ok := netip.AddrFromSlice(n.IP); ok && ia.Unmap() == addr {
				return true
			}
		}
	}
	return false
}

// zoneInterface is the interface an IPv6 zone names: by its name, by its
// index, or by its name in another case (hostPort lowercases) when only one
// interface has it so; nil if none.
func zoneInterface(zone string) *net.Interface {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil
	}
	idx, ierr := strconv.Atoi(zone)
	var folded *net.Interface
	nfolded := 0
	for i := range ifs {
		switch {
		case ifs[i].Name == zone, ierr == nil && ifs[i].Index == idx:
			return &ifs[i]
		case strings.EqualFold(ifs[i].Name, zone):
			folded = &ifs[i]
			nfolded++
		}
	}
	if nfolded == 1 {
		return folded
	}
	return nil
}

// askIdentity asks the daemon on probe which config it runs. Quietly: it is
// how tdns-cli picks its route, not the command the operator gave, so -v does
// not print its status (SendConfigCommand would).
func askIdentity(probe *tdns.ApiClient) (tdns.ConfigResponse, error) {
	var cr tdns.ConfigResponse
	body, err := json.Marshal(tdns.ConfigPost{Command: "identity"})
	if err != nil {
		return cr, err
	}
	status, buf, err := probe.Post("/config", body)
	if err != nil {
		return cr, err
	}
	if err := json.Unmarshal(buf, &cr); err != nil {
		return cr, fmt.Errorf("status %d, and a reply that is not JSON: %v", status, err)
	}
	if cr.Error {
		return cr, errors.New(cr.ErrorMsg)
	}
	return cr, nil
}

// newApiClientFor builds the client for one apiservers entry: over the
// daemon's local admin socket when the entry names the daemon's config and
// the socket answers (admin, no TLS), else over TCP with the daemon's pins
// and the client certificate. The warning, if any, is for the operator when
// the entry is used. cfg is the CLI config e is in, which the fixes in its
// refusals and warnings name ("" the default): passed in, so that a check
// of one CLI config, or a client still built after the check gave up on
// it, names that config and no other.
func newApiClientFor(cfg string, e ApiDetails, cc CliClientConf) (*tdns.ApiClient, string, error) {
	// The client recognises the socket scheme only as "unix://"; spelled
	// any other way it would be taken for TCP. The scheme is
	// case-insensitive, the path is not.
	if isUnixURL(e.BaseURL) {
		e.BaseURL = "unix://" + e.BaseURL[7:]
	}
	// The daemon's local admin socket path is in the daemon config
	// (tdns.ApiSocketPath), not in the CLI config, so the two cannot
	// disagree.
	sock, sockNote := usableDaemonSocket(cfg, e)
	return buildApiClient(cfg, e, cc, sock, sockNote)
}

// buildApiClient builds e's client, over sock when that is set (the daemon's
// local admin socket, checked by usableDaemonSocket), else over e's own
// baseurl: https, with the entry's pins and the client certificate. sockNote
// says why a socket that answered was not used. The fixes name the CLI
// config cfg (newApiClientFor).
func buildApiClient(cfg string, e ApiDetails, cc CliClientConf, sock, sockNote string) (*tdns.ApiClient, string, error) {
	if e.Remote {
		// Its own pair, never the CLI config's (CliConf.Client), and only
		// when it is complete: an incomplete remote entry is made again.
		if err := entryIncomplete(e); err != nil {
			return nil, "", incompleteRefusal(cfg, e, err)
		}
		cc, sock, sockNote = e.Client, "", ""
	}
	if isUnixURL(e.BaseURL) {
		e.BaseURL = "unix://" + e.BaseURL[7:]
	}
	if sock != "" {
		if tdns.Globals.Debug {
			fmt.Printf("%s: using the daemon's local admin socket %s\n", e.Name, sock)
		}
		e.BaseURL = "unix://" + sock
	}
	switch {
	case e.BaseURL == "" && sockNote != "":
		return nil, "", errors.New(sockNote)
	case e.BaseURL == "" && e.ConfigFile == "":
		// The fix config list and config update give for it (incompleteFix),
		// in the CLI config cfg.
		if err := noConfigFile(e); !errors.Is(err, errIncomplete) {
			return nil, "", fmt.Errorf("entry %q: %w", e.Name, err)
		}
		return nil, "", fmt.Errorf("entry %q is incomplete: it has neither config-file: nor baseurl.\n%s\n%s",
			e.Name, incompleteHow, commandLines(incompleteFix(cfg), 3))
	case e.BaseURL == "":
		return nil, "", fmt.Errorf("entry %q has no baseurl, and the local admin socket of its daemon\n(config-file: %s) cannot be used: only root can open it, and\nthe daemon must be running", e.Name, e.ConfigFile)
	case ForceTCP && strings.HasPrefix(e.BaseURL, "unix://"):
		// An entry written as a socket entry has no TCP address to use.
		return nil, "", fmt.Errorf("entry %q is a local socket entry (baseurl %s), so it has no TCP address for --tcp", e.Name, e.BaseURL)
	}
	var o tdns.ClientOptions
	switch lower := strings.ToLower(e.BaseURL); {
	case strings.HasPrefix(lower, "unix://"):
		// Checked above, and on every request too: the daemon refuses one
		// meant for another config, so a daemon that took the socket after
		// the check cannot run the command.
		if sock != "" {
			o.ExpectConfigFile = e.ConfigFile
		}
	case strings.HasPrefix(lower, "https://"):
		if len(e.Pins) == 0 {
			return nil, "", tcpRefusal(cfg, e, pinRefusal(cfg, e, "its entry has no pin of the daemon's certificate,\nso the daemon cannot be verified"))
		}
		o.Pins = e.Pins
		// An entry of a role the tool does not drive gets its client
		// all the same (ToolRoles), with no fix for a changed pin:
		// config update refuses it, and its record is not needed. Nor
		// does a remote entry: config update does not repin one.
		if !notDriven(entryRole(e)) && !e.Remote {
			fix, err := updateFix(cfg, e, "--repin")
			if err != nil && !errors.Is(err, errIncomplete) {
				// A role with no daemon record: a bug in the tool.
				// An incomplete entry is used, with no fix to name.
				return nil, "", clientRefusal{entry: e.Name, why: err.Error()}
			}
			o.PinFix = fix
		}
		cert, err := loadClientCert(cc)
		if err != nil {
			// A remote entry's pair is its own: client init makes the
			// CLI config's, and leaves this one as it is.
			fix := cliFor(cfg) + " client init"
			if e.Remote {
				fix = "mend the remote pair, or remove both files and make the entry again, starting with " + remotePrepCmd()
			}
			return nil, "", tcpRefusal(cfg, e, clientRefusal{entry: e.Name, why: err.Error(), fix: fix})
		}
		o.ClientCert = cert
	case strings.HasPrefix(lower, "http://"):
		return nil, "", tcpRefusal(cfg, e, updateRefusal(cfg, e,
			fmt.Sprintf("its baseurl %s is plain http, and the\nmanagement API is TLS only", e.BaseURL), "--cert"))
	default:
		return nil, "", fmt.Errorf("entry %q: baseurl %s is neither https:// nor unix://", e.Name, e.BaseURL)
	}
	return tdns.NewClientWithOptions(e.Name, e.BaseURL, o), sockNote, nil
}

func getClientKeyFromParent(role string) string {
	return roleToClientKey[role]
}

// GetClientKeyFromParent is the exported form of getClientKeyFromParent
// for cross-package CLI consumers (e.g. tdns-mp/v2/cli's JOSE keys
// commands) that need to resolve a role name to its clientKey.
func GetClientKeyFromParent(role string) string {
	return getClientKeyFromParent(role)
}

// getApiDetailsByClientKey returns the ApiDetails entry whose Name
// matches clientKey, or nil if no such entry exists. Data comes from
// the CliConf handed to InitApiClients — no viper reach-through.
func getApiDetailsByClientKey(clientKey string) *ApiDetails {
	if apiConfig == nil {
		return nil
	}
	for i := range apiConfig.ApiServers {
		if apiConfig.ApiServers[i].Name == clientKey {
			return &apiConfig.ApiServers[i]
		}
	}
	return nil
}

// GetApiDetailsByClientKey is the exported form of
// getApiDetailsByClientKey for cross-package CLI consumers.
func GetApiDetailsByClientKey(clientKey string) *ApiDetails {
	return getApiDetailsByClientKey(clientKey)
}
