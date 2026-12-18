/*
 * Copyright (c) Johan Stenstam, johani@johani.org
 *
 * `<tool> config mwe --role R --command B [--dir D]`: generate a Minimal
 * Working Example of one daemon, run by the program B, and add its complete
 * entry to the CLI config.
 *
 * The tool supplies a generator for each role that has one (MweGenerator,
 * passed to NewCliConfigCmd); this file does the part every role shares:
 * the path, the checks before anything is written, the supporting files
 * named after the config's stem, the access file with the operator's
 * client entry commented out, the entry, and the next steps.
 */
package cli

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	tdns "github.com/johanix/tdns/v2"
)

// mwePath is the daemon config `config mwe` writes for role in dir:
// tdns-<role>.yaml. Its entry is named after the role (Johan,
// 2026-12-15: config mwe has no --name).
func mwePath(dir, role string) string {
	return filepath.Join(dir, "tdns-"+role+".yaml")
}

// mweGenerator is the generator for role among gens, or nil.
func mweGenerator(gens []MweGenerator, role string) *MweGenerator {
	for i := range gens {
		if gens[i].Role == role {
			return &gens[i]
		}
	}
	return nil
}

// mweRoles are the roles gens have generators for, in their order.
func mweRoles(gens []MweGenerator) []string {
	var roles []string
	for _, g := range gens {
		roles = append(roles, g.Role)
	}
	return roles
}

// newConfigMweTopCmd builds the top-level `config mwe` for the roles gens
// generate.
func newConfigMweTopCmd(gens []MweGenerator) *cobra.Command {
	var o mweOptions
	o.Gens = gens
	var ports strings.Builder
	for _, g := range gens {
		fmt.Fprintf(&ports, "   %-8s %5d  %5d\n", g.Role, g.Ports.API, g.Ports.DNS)
	}
	c := &cobra.Command{
		Use:   "mwe --role <role> --command <path to the binary>",
		Short: "Generate a minimal working example of a daemon, and add its entry",
		Long: `Generate a Minimal Working Example of one daemon, and add its entry to
the CLI config. Roles with an MWE: ` + orList(mweRoles(gens)) + `.

The daemon config goes to <dir>/tdns-<role>.yaml. Its certificate and
key (<dir>/certs/<stem>.crt and .key), its zones (<dir>/zones/<stem>/),
its database and its log are named after the file's stem (tdns-auth),
so the MWEs of two roles in one directory share no file.

Nothing is written unless all of these hold: the role has a generator;
--command is an executable file; the CLI config has no entry named after
the role; the daemon config
does not exist yet; and no daemon config of the CLI config, or in
<dir>, uses the ports.

--command is required: the absolute path of the program that runs the
daemon. Nothing is guessed for it. The daemon config gets it as
service.binary, and the entry its command: from that.

The entry is named after the role, and is complete although the daemon
does not run yet: its config file, its role, the command that starts
it, its TCP API's address and the pin of its certificate.

The daemon's access file is written with your client entry commented
out, named operator and with the pin of your client certificate, which
is made if you have none: network access is arranged, but off until you
enrol.

When the CLI config cannot be written (as a user other than root, say),
the files stay and the config add command that adds the entry is
printed.

Default ports (--api-port and --dns-port choose others):
   role       API    DNS
` + strings.TrimRight(ports.String(), "\n"),
		Args: cobra.NoArgs,
		Run: func(cmd *cobra.Command, args []string) {
			o.Ctx = cmd.Context()
			o.CliConfig = cliConfigPath(cmd)
			o.CommandWordTaken, o.CommandExists = treeLookups(cmd.Root())
			r, err := RunConfigMwe(o)
			if err != nil {
				fatalf("%s", err)
			}
			printMweResult(os.Stdout, r)
		},
	}
	c.Flags().StringVar(&o.Role, "role", "", "the daemon's role: "+orList(mweRoles(gens)))
	c.Flags().StringVar(&o.Command, "command", "", "the absolute path of the program that runs the daemon (required; written as service.binary)")
	c.Flags().StringVar(&o.Dir, "dir", "/etc/tdns", "directory for the daemon config and its files")
	c.Flags().IntVar(&o.ApiPort, "api-port", 0, "port of the daemon's TCP management API (default: the role's)")
	c.Flags().IntVar(&o.DnsPort, "dns-port", 0, "port of the daemon's DNS listeners (default: the role's)")
	return c
}

// mweOptions is the input to RunConfigMwe.
type mweOptions struct {
	// Ctx ends the wait for the CLI config's lock. Nil means no end.
	Ctx context.Context
	// CliConfig is the CLI config the entry goes into.
	CliConfig string
	// Role and Dir are --role and --dir.
	Role, Dir string
	// Command is --command, the absolute path of the program that runs
	// the daemon: required, and checked before anything is written
	// (mweBinaryProblem). The daemon config gets it as service.binary,
	// and config add takes the entry's command: from that.
	Command string
	// ApiPort and DnsPort are --api-port and --dns-port; 0 is the
	// role's default.
	ApiPort, DnsPort int
	// CommandWordTaken and CommandExists are the command tree's answers,
	// as in AddOptions.
	CommandWordTaken func(name string) bool
	CommandExists    func(words ...string) bool
	// Gens are the tool's generators.
	Gens []MweGenerator
}

// mweResult is what RunConfigMwe did.
type mweResult struct {
	Role, Name string // the role, and the entry's name
	Path       string // the daemon config written
	Binary     string // its service.binary: --command
	Ports      MwePorts
	Files      []MweFile // what the generator wrote or kept
	// Access is the access file; AccessKept, it was there and was left.
	Access     string
	AccessKept bool
	// ClientCert is the operator's client certificate, made by this run
	// when ClientMade; its pin is in the access file, commented out, as
	// ClientName.
	ClientCert, ClientName string
	ClientMade             bool
	// Added is config add's result, nil when the entry was not added;
	// AddErr then says why.
	Added  *AddResult
	AddErr error
	// AddCmd is the config add command that adds the entry, to run as
	// root when AddErr is set.
	AddCmd string
	// CliConfig is the CLI config, as the printed commands name it.
	CliConfig string
	// Notes are things the operator should know.
	Notes []string
}

// RunConfigMwe is `config mwe`. Every check runs before anything is
// written, and an error from them means nothing was. The files are then
// written in an order in which each step leaves a state that is valid on
// its own: the daemon config and its supporting files, the operator's
// client certificate when there is none, the access file, the entry. An
// entry that cannot be added is not an error: the files stay, and the
// result carries the config add command that adds it.
func RunConfigMwe(o mweOptions) (*mweResult, error) {
	g, err := mweCheckRole(o)
	if err != nil {
		return nil, err
	}
	if p := mweBinaryProblem(o.Role, o.Command); p != "" {
		return nil, errors.New(mweBinaryRefusal(o.Command, p, mweRetry(o)))
	}
	ports, err := mwePortsOf(o, g)
	if err != nil {
		return nil, err
	}
	if o.Dir == "" {
		o.Dir = "/etc/tdns"
	}
	dir, err := filepath.Abs(o.Dir)
	if err != nil {
		return nil, err
	}
	path := mwePath(dir, o.Role)
	r := &mweResult{Role: o.Role, Path: path, Binary: o.Command, Ports: ports, CliConfig: o.CliConfig,
		Access: tdns.ApiAccessFilePath("", path), ClientName: defaultClientName}

	// The CLI config: its entries, for the name and the ports. One that
	// this user may not read is not one this run can add to either; the
	// files can still be generated, and config add checks the name when
	// root runs it.
	existing, _, err := cliEntries(o.CliConfig)
	unreadable := errors.Is(err, fs.ErrPermission)
	switch {
	case unreadable:
		existing = nil
		r.Notes = append(r.Notes, fmt.Sprintf("cannot read the CLI config %s (%v): the name is checked against it when config add runs", o.CliConfig, pathCause(err)))
	case err != nil:
		return nil, fmt.Errorf("%v; fix it first, nothing was written", err)
	}

	if _, err := os.Lstat(path); err == nil {
		return nil, mweExistsRefusal(path)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	for _, e := range existing {
		if e.ConfigFile != "" && resolvedPath(e.ConfigFile) == resolvedPath(path) {
			return nil, fmt.Errorf("entry %q already names %s, which does not exist; remove that entry, or choose another --dir", e.Name, path)
		}
	}
	if r.Name, err = mweEntryName(o, path, existing); err != nil {
		return nil, err
	}
	notes, err := mweCheckPorts(o, ports, path, existing)
	if err != nil {
		return nil, err
	}
	r.Notes = append(r.Notes, notes...)
	f := MweFilesFor(path)
	if err := checkPair(f.CertFile, f.KeyFile, "the daemon's certificate"); err != nil {
		return nil, err
	}
	// The pair the CLI will use once the entry is written. A CLI config not
	// there yet is read as config add will make it (prospectiveClientConf),
	// so a cli.localconfig from the environment with its own client: block
	// counts here too.
	var cc CliClientConf
	if !unreadable {
		var err error
		switch _, serr := os.Stat(o.CliConfig); {
		case serr == nil:
			cc, err = readCliClientConf(o.CliConfig, nil)
		case errors.Is(serr, fs.ErrNotExist):
			cc, err = prospectiveClientConf(o.CliConfig, o.CliConfig, nil)
		}
		if err != nil {
			return nil, fmt.Errorf("%v; fix it first, nothing was written", err)
		}
	}
	certPath, keyPath := clientCertPaths(cc)
	if err := checkClientPair(certPath, keyPath); err != nil {
		return nil, fmt.Errorf("%v; nothing was written", err)
	}

	// Written from here on. A failure after this says how to finish:
	// config mwe does not write over the files it wrote, so running it
	// again is refused; the config add it would run is what comes next,
	// and that says what to do about a missing access file.
	r.AddCmd = cliFor(o.CliConfig) + " config add --name " + shellQuote(r.Name) + " " + shellQuote(path)
	finish := func(err error, what string) error {
		return fmt.Errorf("%w; %s. Fix that, then add the entry with:\n%s", err, what, commandLines(r.AddCmd, 3))
	}
	if r.Files, err = g.Generate(o.Role, path, o.Command, ports); err != nil {
		return nil, fmt.Errorf("generating the %s MWE: %w", o.Role, err)
	}
	pin, made, err := ensureClientCert(certPath, keyPath, defaultClientName, defaultClientCertAlg)
	if err != nil {
		return nil, finish(err, "the files of the MWE stay, but its access file is not written")
	}
	r.ClientCert, r.ClientMade = certPath, made
	switch _, err := os.Lstat(r.Access); {
	case err == nil:
		r.AccessKept = true
	case errors.Is(err, fs.ErrNotExist):
		if err := createNewFile(r.Access, []byte(mweAccessFile(path, r.ClientName, pin, r.Name, o.CliConfig)), 0o644); err != nil {
			return nil, finish(fmt.Errorf("writing the access file: %w", err), "the other files of the MWE stay")
		}
	default:
		return nil, finish(err, "the files of the MWE stay, but its access file is not written")
	}

	add := AddOptions{Ctx: o.Ctx, CliConfig: o.CliConfig, DaemonConfig: path, Name: r.Name,
		CommandWordTaken: o.CommandWordTaken, CommandExists: o.CommandExists}
	if unreadable {
		r.AddErr = fmt.Errorf("cannot read the CLI config %s", o.CliConfig)
		return r, nil
	}
	if r.Added, r.AddErr = AddDaemonConfig(add); r.AddErr != nil {
		r.Added = nil
	}
	return r, nil
}

// mweRetry is config mwe as o ran it, without --command, for a refusal of
// its --command to complete: --dir, --api-port and --dns-port as given
// (--dir when it is not the default).
func mweRetry(o mweOptions) string {
	c := cliFor(o.CliConfig) + " config mwe --role " + shellQuote(o.Role)
	if o.Dir != "" && o.Dir != "/etc/tdns" {
		c += " --dir " + shellQuote(o.Dir)
	}
	if o.ApiPort != 0 {
		c += " --api-port " + strconv.Itoa(o.ApiPort)
	}
	if o.DnsPort != 0 {
		c += " --dns-port " + strconv.Itoa(o.DnsPort)
	}
	return c
}

// mweCheckRole is the generator for o.Role: the role is one of the tool's,
// and the tool has a generator for it.
func mweCheckRole(o mweOptions) (*MweGenerator, error) {
	have := orList(mweRoles(o.Gens))
	if o.Role == "" {
		return nil, fmt.Errorf("--role is required: %s", have)
	}
	g := mweGenerator(o.Gens, o.Role)
	switch {
	case g == nil && drives(o.Role):
		return nil, fmt.Errorf("%s has no MWE for role %s; it makes one for %s", ToolName, o.Role, have)
	case g == nil:
		return nil, fmt.Errorf("%s is not a role of %s; config mwe makes an MWE for %s", o.Role, ToolName, have)
	case !drives(o.Role):
		return nil, fmt.Errorf("%s does not drive role %s (it drives %s)", ToolName, o.Role, toolRoleList())
	case g.Generate == nil:
		return nil, fmt.Errorf("the %s generator of %s has no Generate function", o.Role, ToolName)
	}
	return g, nil
}

// mwePortsOf is the ports of the MWE: --api-port and --dns-port, else the
// role's defaults.
func mwePortsOf(o mweOptions, g *MweGenerator) (MwePorts, error) {
	p := g.Ports
	if o.ApiPort != 0 {
		p.API = o.ApiPort
	}
	if o.DnsPort != 0 {
		p.DNS = o.DnsPort
	}
	for _, c := range []struct {
		flag string
		port int
	}{{"--api-port", p.API}, {"--dns-port", p.DNS}} {
		if c.port < 1 || c.port > 65535 {
			return p, fmt.Errorf("%s %d is not a port (1 to 65535)", c.flag, c.port)
		}
	}
	if p.API == p.DNS {
		return p, fmt.Errorf("the API port and the DNS port are both %d: DNS over TCP and the API cannot share a port; choose another with --api-port or --dns-port", p.API)
	}
	return p, nil
}

// mweNameCheck is config add's name for the MWE at path, without --name,
// by the rules config add applies to existing (chooseEntryName), or its
// refusal.
func mweNameCheck(o mweOptions, path string, existing []ApiDetails) (string, error) {
	var entry ApiDetails
	add := AddOptions{CliConfig: o.CliConfig, DaemonConfig: path,
		CommandWordTaken: o.CommandWordTaken, CommandExists: o.CommandExists}
	if err := chooseEntryName(&entry, &AddResult{}, o.Role, existing, add); err != nil {
		return "", err
	}
	return entry.Name, nil
}

// mweEntryName is the entry's name: the role's (roleEntryName). When config
// add would not give the MWE that name, as when the CLI config has an
// entry named so, config mwe is refused: it makes the role's first daemon
// only, and never picks another name.
func mweEntryName(o mweOptions, path string, existing []ApiDetails) (string, error) {
	want := roleEntryName(o.Role)
	got, err := mweNameCheck(o, path, existing)
	if err != nil {
		return "", err
	}
	if got == want {
		return got, nil
	}
	why := fmt.Sprintf("the name %s is taken", want)
	for _, e := range existing {
		if e.Name == want {
			why = fmt.Sprintf("the CLI config already has an entry named %s", want)
			if e.ConfigFile != "" {
				why += fmt.Sprintf(" (its config is %s)", e.ConfigFile)
			}
		}
	}
	return "", errors.New(textAfter("Error: ", why+
		". config mwe names its entry after the role, so it makes the role's first daemon only. Nothing was written."))
}

// mweExistsRefusal is the refusal for a daemon config that exists: config
// mwe writes over none.
func mweExistsRefusal(path string) error {
	return errors.New(textAfter("Error: ", fmt.Sprintf(
		"%s exists. config mwe does not write over a daemon config. Remove it, or choose another --dir.", path)))
}

// mweCheckPorts refuses ports that another daemon uses (design
// 2026-12-11, Q6, proposed): one whose config an entry of the CLI config
// names, one that an entry's loopback address names, and one whose config
// is a tdns-*.yaml in the MWE's directory (an MWE whose entry could not be
// added). Ports are compared whatever the address: these daemons listen on
// loopback.
func mweCheckPorts(o mweOptions, p MwePorts, path string, existing []ApiDetails) (notes []string, err error) {
	type user struct{ who, key string }
	used := map[int]user{}
	note := func(port int, who, key string) {
		if _, ok := used[port]; !ok {
			used[port] = user{who, key}
		}
	}
	seen := map[string]bool{resolvedPath(path): true, resolvedPath(o.CliConfig): true}
	var unread error
	fromConfig := func(cfg string) {
		rp := resolvedPath(cfg)
		if seen[rp] {
			return
		}
		seen[rp] = true
		ports, err := daemonPorts(cfg)
		var u unreadPorts
		switch {
		case errors.As(err, &u):
			notes = append(notes, u.note(cfg))
		case err != nil && unread == nil:
			unread = errors.New(textAfter("Error: ", fmt.Sprintf(
				"%s does not read (%v), so the ports its daemon uses are not known. Fix it, then run this again; nothing was written.", cfg, err)))
		}
		for port, key := range ports {
			note(port, cfg, key)
		}
	}
	for _, e := range existing {
		if e.ConfigFile != "" {
			fromConfig(e.ConfigFile)
		}
		if port := loopbackPort(e.BaseURL); port != 0 {
			note(port, "entry "+strconv.Quote(e.Name), "baseurl")
		}
	}
	// The directory is read as it is named: a glob would take brackets in
	// its name for a pattern. ReadDir sorts by name.
	// One this user may not list keeps the configs in it from being
	// read: config mwe goes on, and says so. One not there yet has none.
	dir := filepath.Dir(path)
	ents, err := os.ReadDir(dir)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		notes = append(notes, fmt.Sprintf("cannot read the directory %s (%v): the ports of the daemon configs in it were not checked", dir, pathCause(err)))
	}
	for _, e := range ents {
		n := e.Name()
		if !e.IsDir() && strings.HasPrefix(n, "tdns-") && strings.HasSuffix(n, ".yaml") && !strings.HasSuffix(n, "-access.yaml") {
			fromConfig(filepath.Join(dir, n))
		}
	}
	for _, c := range []struct {
		flag string
		port int
	}{{"--api-port", p.API}, {"--dns-port", p.DNS}} {
		if u, ok := used[c.port]; ok {
			return nil, errors.New(textAfter("Error: ", fmt.Sprintf(
				"port %d is taken: %s uses it (%s). Choose another with %s.", c.port, u.who, u.key, c.flag)))
		}
	}
	if unread != nil {
		return nil, unread
	}
	return notes, nil
}

// daemonPorts are the ports the daemon config cfg listens on, each with
// the key that names it: apiserver.addresses, listeners.addresses and
// listeners.ports. A config that is not there has none. One this user
// may not read is an unreadPorts error, and so is an include: of it that
// this user may not read or that is not there, with the main file's
// ports: config mwe goes on, and says which were not checked (Johan,
// 2026-12-17). Nothing else reads those files for it: config add reads
// only the new config. One that reads but does not decode, the main file
// or an include: of it, is an error: its daemon may run on any port.
func daemonPorts(cfg string) (map[int]string, error) {
	abs, err := filepath.Abs(cfg)
	if err != nil {
		return nil, err
	}
	v, err := tdns.ReadDaemonConfigView(abs, false)
	if err == nil {
		return portsOf(v), nil
	}
	main, merr := tdns.ReadDaemonConfigView(abs, true)
	switch {
	case errors.Is(merr, fs.ErrNotExist):
		return nil, nil
	case errors.Is(merr, fs.ErrPermission):
		return nil, unreadPorts{err: merr}
	case merr != nil:
		return nil, merr
	case errors.Is(err, fs.ErrPermission), errors.Is(err, fs.ErrNotExist):
		return portsOf(main), unreadPorts{err: err, include: true}
	}
	return nil, err
}

// unreadPorts is daemonPorts' error for a daemon config this user may not
// read (include: an include: file of it): the ports in it are not known.
type unreadPorts struct {
	err     error
	include bool
}

func (u unreadPorts) Error() string { return u.err.Error() }
func (u unreadPorts) Unwrap() error { return u.err }

// note is config mwe's Note on u, for the daemon config cfg.
func (u unreadPorts) note(cfg string) string {
	var pe *fs.PathError
	if u.include && errors.As(u.err, &pe) {
		return fmt.Sprintf("cannot read %s, an include: of the daemon config %s (%v): only the ports in %s itself were checked, none of its includes", pe.Path, cfg, pe.Err, cfg)
	}
	return fmt.Sprintf("cannot read the daemon config %s (%v): the ports its daemon uses were not checked", cfg, pathCause(u.err))
}

// portsOf is daemonPorts of the config v.
func portsOf(v *tdns.DaemonConfigView) map[int]string {
	out := map[int]string{}
	add := func(port int, key string) {
		if port > 0 {
			if _, ok := out[port]; !ok {
				out[port] = key
			}
		}
	}
	addrs := []struct {
		key  string
		list []string
	}{
		{"apiserver.addresses", v.ApiServer.Addresses},
		{"listeners.addresses", v.Listeners.Addresses},
	}
	for _, a := range addrs {
		for _, hp := range a.list {
			if _, port, err := net.SplitHostPort(strings.TrimSpace(hp)); err == nil {
				if n, err := strconv.Atoi(port); err == nil {
					add(n, a.key)
				}
			}
		}
	}
	ports := []struct {
		key  string
		list []uint16
	}{
		{"listeners.ports.dot", v.Listeners.Ports.DoT},
		{"listeners.ports.doh", v.Listeners.Ports.DoH},
		{"listeners.ports.doq", v.Listeners.Ports.DoQ},
	}
	for _, p := range ports {
		for _, n := range p.list {
			add(int(n), p.key)
		}
	}
	return out
}

// loopbackPort is the port of baseURL when its host is this host's
// loopback (127.0.0.0/8, ::1, localhost), else 0.
func loopbackPort(baseURL string) int {
	if baseURL == "" || isUnixURL(baseURL) {
		return 0
	}
	u, err := url.Parse(baseURL)
	if err != nil {
		return 0
	}
	h := u.Hostname()
	if ip := net.ParseIP(h); !strings.EqualFold(h, "localhost") && (ip == nil || !ip.IsLoopback()) {
		return 0
	}
	n, _ := strconv.Atoi(u.Port())
	return n
}

// checkPair refuses a certificate and key of which only one is there:
// the generators write a pair only when neither is, and reuse one when
// both are.
func checkPair(cert, key, what string) error {
	_, cerr := os.Lstat(cert)
	_, kerr := os.Lstat(key)
	if (cerr == nil) != (kerr == nil) {
		there, gone := cert, key
		if kerr == nil {
			there, gone = key, cert
		}
		return fmt.Errorf("%s is half there: %s exists, %s does not. Remove it, or put its other half back; nothing was written", what, there, gone)
	}
	// Both there: the MWE keeps them, and the entry pins the certificate,
	// so they must be a pair the daemon can serve with.
	if cerr == nil {
		if _, err := tls.LoadX509KeyPair(cert, key); err != nil {
			return fmt.Errorf("%s is not a usable pair: %s and %s (%v). Remove both, or put the right pair back; nothing was written", what, cert, key, err)
		}
	}
	return nil
}

// checkClientPair refuses the operator's client pair when ensureClientCert
// would: a certificate that is not a usable pair with its key, or a key
// without its certificate. One that this user cannot read is refused too,
// not taken for a pair that is not there yet: ensureClientCert, once the
// MWE's files are written, could not make it. It writes nothing.
func checkClientPair(certPath, keyPath string) error {
	data, err := os.ReadFile(certPath)
	switch {
	case err == nil:
		if _, err := pemCertPin(data); err != nil {
			return fmt.Errorf("your client certificate %s exists but %v", certPath, err)
		}
		if _, err := tls.LoadX509KeyPair(certPath, keyPath); err != nil {
			return fmt.Errorf("your client certificate %s and its key %s are not a usable pair (%v)", certPath, keyPath, err)
		}
		return nil
	case !errors.Is(err, fs.ErrNotExist):
		return fmt.Errorf("cannot read your client certificate %s (%v)", certPath, pathCause(err))
	}
	switch _, err := os.Stat(keyPath); {
	case err == nil:
		return fmt.Errorf("your client key %s exists without its certificate %s", keyPath, certPath)
	case !errors.Is(err, fs.ErrNotExist):
		return fmt.Errorf("cannot read your client key %s (%v)", keyPath, pathCause(err))
	}
	return nil
}

// mweAccessFile is the access file of the MWE at path: network access is
// arranged, and stays off until the operator acts (design 2026-12-11,
// decision 5). The operator's client entry is there commented out, named
// operator (defaultClientName) and with the pin of the operator's client
// certificate. config update --cert later has the
// daemon write the file again with the real entry; the daemon keeps no
// comments, so there is no duplicate. Uncommented by hand instead, the
// entry is one --cert finds and reuses.
func mweAccessFile(path, client, pin, name, cliConfig string) string {
	return "# The network clients of the daemon whose config is\n" +
		"#    " + path + "\n" +
		"# Each is a client certificate, known by its SPKI pin, with a role:\n" +
		"# read-only or read-write. With no client listed, no one reaches the\n" +
		"# daemon's TCP API.\n" +
		"#\n" +
		"# Your client entry is below, commented out. Once the daemon runs,\n" +
		"#    " + cliFor(mweAbs(cliConfig)) + " config update " + shellQuote(name) + " --cert\n" +
		"# enrols it: the daemon writes this file again, with the entry. Or\n" +
		"# uncomment the three lines by hand.\n" +
		"clients:\n" +
		"#   - name:  " + client + "\n" +
		"#     pin:   " + pin + "\n" +
		"#     role:  read-write\n"
}

// mweStartCommand is how to start the MWE's daemon: binary, config mwe's
// --command (its service.binary), with --config path. No other program is
// named in its place (Johan, 2026-12-17).
func mweStartCommand(binary, path string) string {
	return shellQuote(binary) + " --config " + shellQuote(path)
}

// printMweResult says what config mwe did, verdict first, and the next
// steps.
func printMweResult(w io.Writer, r *mweResult) {
	fmt.Fprintf(w, "Generated a %s MWE for the entry %q:\n", mweDaemonName(r.Role), r.Name)
	files := append([]MweFile(nil), r.Files...)
	files = append(files, MweFile{What: "access file", Path: r.Access, Kept: r.AccessKept})
	for _, f := range files {
		kept := ""
		if f.Kept {
			kept = " (kept)"
		}
		fmt.Fprintf(w, "   %-12s %s%s\n", f.What, f.Path, kept)
	}
	fmt.Fprintf(w, "   %-12s API %d, DNS %d\n", "ports", r.Ports.API, r.Ports.DNS)
	if !r.AccessKept {
		fmt.Fprintf(w, "The access file has your client entry, %s, commented out.\n", r.ClientName)
	}
	if r.ClientMade {
		fmt.Fprintf(w, "Made your client certificate %s\n", r.ClientCert)
	}
	notes := append([]string(nil), r.Notes...)
	switch {
	case r.Added != nil && r.Added.AlreadyKnown != "":
		fmt.Fprintf(w, "The CLI config has an entry for it already, %q.\n", r.Added.AlreadyKnown)
	case r.Added != nil:
		lead := fmt.Sprintf("Added the new entry %q to %s.", r.Added.Entry.Name, r.Added.File)
		if r.Added.Created {
			lead = fmt.Sprintf("Created %s with the new entry %q.", r.Added.File, r.Added.Entry.Name)
		}
		fmt.Fprintln(w, lead)
		notes = append(notes, r.Added.Notes...)
	default:
		fmt.Fprintf(w, "\nThe entry was not added:\n%s\nThe files stay. To add the entry, run as root:\n%s\n",
			indentLines(r.AddErr.Error(), 3), commandLines(r.AddCmd, 3))
	}
	if len(notes) > 0 {
		printStepsNotes(w, nil, notes, false)
	}
	tool := cliFor(r.CliConfig)
	fmt.Fprintf(w, "\nNext steps. Start the daemon:\n%s\n", commandLines(mweStartCommand(r.Binary, r.Path), 3))
	fmt.Fprintf(w, "Once it runs, enrol your client certificate with it:\n%s\n",
		commandLines(tool+" config update "+shellQuote(r.Name)+" --cert", 3))
	fmt.Fprintf(w, "Then check the daemon's config:\n%s\n", commandLines(tool+" "+shellQuote(r.Name)+" config check", 3))
}

// mweDaemonName is role's daemon as the summary names it: tdns-auth.
func mweDaemonName(role string) string {
	if d, err := roleDaemon(role); err == nil {
		return daemonName(d.DefaultConfig)
	}
	return "tdns-" + role
}

// indentLines is s with every line indented by n spaces.
func indentLines(s string, n int) string {
	pad := strings.Repeat(" ", n)
	return pad + strings.ReplaceAll(s, "\n", "\n"+pad)
}
