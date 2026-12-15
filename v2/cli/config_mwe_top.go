/*
 * Copyright (c) Johan Stenstam, johani@johani.org
 *
 * `<tool> config mwe --role R [--name N] [--dir D]`: generate a Minimal
 * Working Example of one daemon, and add its entry to the CLI config.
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
	"slices"
	"strconv"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/viper"

	tdns "github.com/johanix/tdns/v2"
)

// mwePath is the daemon config `config mwe` writes for role in dir:
// tdns-<role>-<name>.yaml with a name, else tdns-<role>.yaml (design
// 2026-12-11, section 6.6).
func mwePath(dir, role, name string) string {
	if name == "" {
		return filepath.Join(dir, "tdns-"+role+".yaml")
	}
	return filepath.Join(dir, "tdns-"+role+"-"+name+".yaml")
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
		Use:   "mwe --role <role> [--name <name>]",
		Short: "Generate a minimal working example of a daemon, and add its entry",
		Long: `Generate a Minimal Working Example of one daemon, and add its entry to
the CLI config. Roles with an MWE: ` + orList(mweRoles(gens)) + `.

The daemon config goes to <dir>/tdns-<role>-<name>.yaml with --name,
else to <dir>/tdns-<role>.yaml. Its certificate and key
(<dir>/certs/<stem>.crt and .key), its zones (<dir>/zones/<stem>/), its
database and its log are named after the file's stem (tdns-auth-test),
so two MWEs in one directory share no file.

Nothing is written unless all of these hold: the role has a generator;
the entry's name (--name, else the role) is valid and free; the daemon
config does not exist yet; and no daemon config of the CLI config, or
in <dir>, uses the ports.

The daemon's access file is written with your client entry commented
out, under the name config add gives you (user-host) and with the pin
of your client certificate, which is made if you have none: network
access is arranged, but off until you enrol.

The entry is added as "config add --name" adds it. When the CLI config
cannot be written (as a user other than root, say), the files stay and
the config add command that completes the setup is printed.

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
	c.Flags().StringVar(&o.Name, "name", "", "the entry's name (default: the role); the file is tdns-<role>-<name>.yaml")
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
	// Role, Name and Dir are --role, --name and --dir.
	Role, Name, Dir string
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
	ports, err := mwePortsOf(o, g)
	if err != nil {
		return nil, err
	}
	if o.Name != "" && !validInstanceName(o.Name) {
		return nil, fmt.Errorf("--name %q is not usable: lower-case letters, digits and hyphens, starting with a letter, at most 32 characters", o.Name)
	}
	if o.Dir == "" {
		o.Dir = "/etc/tdns"
	}
	dir, err := filepath.Abs(o.Dir)
	if err != nil {
		return nil, err
	}
	path := mwePath(dir, o.Role, o.Name)
	r := &mweResult{Role: o.Role, Path: path, Ports: ports, CliConfig: o.CliConfig,
		Access: tdns.ApiAccessFilePath("", path), ClientName: defaultClientName()}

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
		return nil, mweExistsRefusal(o, path, existing)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	for _, e := range existing {
		if e.ConfigFile != "" && resolvedPath(e.ConfigFile) == resolvedPath(path) {
			return nil, fmt.Errorf("entry %q already names %s, which does not exist; remove that entry, or choose another --name or --dir", e.Name, path)
		}
	}
	if r.Name, err = mweEntryName(o, path, existing); err != nil {
		return nil, err
	}
	if err := mweCheckPorts(o, ports, path, existing); err != nil {
		return nil, err
	}
	f := MweFilesFor(path)
	if err := checkPair(f.CertFile, f.KeyFile, "the daemon's certificate"); err != nil {
		return nil, err
	}
	var cc CliClientConf
	if !unreadable {
		if _, err := os.Stat(o.CliConfig); err == nil {
			if cc, err = readCliClientConf(o.CliConfig, nil); err != nil {
				return nil, fmt.Errorf("%v; fix it first, nothing was written", err)
			}
		}
	}
	certPath, keyPath := clientCertPaths(cc)
	if err := checkClientPair(certPath, keyPath); err != nil {
		return nil, fmt.Errorf("%v; nothing was written", err)
	}

	// Written from here on.
	if r.Files, err = g.Generate(o.Role, o.Name, path, ports); err != nil {
		return nil, fmt.Errorf("generating the %s MWE: %w", o.Role, err)
	}
	pin, made, err := ensureClientCert(certPath, keyPath, r.ClientName, defaultClientCertAlg)
	if err != nil {
		return nil, fmt.Errorf("%v; the files of the MWE stay, but its access file is not written", err)
	}
	r.ClientCert, r.ClientMade = certPath, made
	switch _, err := os.Lstat(r.Access); {
	case err == nil:
		r.AccessKept = true
	case errors.Is(err, fs.ErrNotExist):
		if err := createNewFile(r.Access, []byte(mweAccessFile(path, r.ClientName, pin, r.Name, o.CliConfig)), 0o644); err != nil {
			return nil, fmt.Errorf("writing the access file: %w; the other files of the MWE stay", err)
		}
	default:
		return nil, err
	}

	r.AddCmd = cliFor(o.CliConfig) + " config add --name " + shellQuote(r.Name) + " " + shellQuote(path)
	add := AddOptions{Ctx: o.Ctx, CliConfig: o.CliConfig, DaemonConfig: path, Name: o.Name,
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

// mweNameCheck is config add's name for the MWE at path with --name name
// ("" for none), by the rules config add applies to existing
// (chooseEntryName), or the refusal.
func mweNameCheck(o mweOptions, name, path string, existing []ApiDetails) (string, error) {
	var entry ApiDetails
	add := AddOptions{CliConfig: o.CliConfig, DaemonConfig: path, Name: name,
		CommandWordTaken: o.CommandWordTaken, CommandExists: o.CommandExists}
	if err := chooseEntryName(&entry, &AddResult{}, o.Role, existing, add); err != nil {
		return "", err
	}
	return entry.Name, nil
}

// mweEntryName is the entry's name: --name, else the role. Without --name
// a role's name that is taken is refused, with the command that takes a
// free name (mweFreeName); the name is never chosen silently.
func mweEntryName(o mweOptions, path string, existing []ApiDetails) (string, error) {
	got, err := mweNameCheck(o, o.Name, path, existing)
	if err != nil {
		return "", err
	}
	want := o.Name
	if want == "" {
		want = roleEntryName(o.Role)
	}
	if got == want {
		return got, nil
	}
	return "", errors.New(textAfter("Error: ", fmt.Sprintf(
		"the name %s is taken (by an entry, a role or a command). Choose another with --name:", want)) +
		"\n" + commandLines(mweGeneratedBy(o.Role, mweFreeName(o, path, existing))+mweDirFlag(o), 3))
}

// mweFreeName is the name config mwe offers when the role's name is
// taken (design 2026-12-11, Q1, proposed): the part after
// "tdns-<role>-" of the file's name when the file is named so and the
// name is free, else the role with a digit (auth2). Free means that
// config add would take it (mweNameCheck) and its MWE's config does not
// exist yet.
func mweFreeName(o mweOptions, path string, existing []ApiDetails) string {
	free := func(n string) bool {
		got, err := mweNameCheck(o, n, path, existing)
		if err != nil || got != n {
			return false
		}
		_, err = os.Lstat(mwePath(filepath.Dir(path), o.Role, n))
		return errors.Is(err, fs.ErrNotExist)
	}
	stem := MweFilesFor(path).Stem
	if rest, ok := strings.CutPrefix(stem, "tdns-"+o.Role+"-"); ok && validInstanceName(rest) && free(rest) {
		return rest
	}
	return freeName(roleEntryName(o.Role), func(n string) bool { return !free(n) })
}

// mweDirFlag is --dir as the printed commands repeat it: only when given.
func mweDirFlag(o mweOptions) string {
	if o.Dir == "" || o.Dir == "/etc/tdns" {
		return ""
	}
	return " --dir " + shellQuote(o.Dir)
}

// mweExistsRefusal is the refusal for a daemon config that exists: config
// mwe writes over none, and none beside it.
func mweExistsRefusal(o mweOptions, path string, existing []ApiDetails) error {
	msg := fmt.Sprintf("%s exists. config mwe does not write over a daemon config, nor an MWE beside it.", path)
	if o.Name != "" {
		return errors.New(textAfter("Error: ", msg+" Choose another --name or --dir, or remove the file."))
	}
	return errors.New(textAfter("Error: ", msg+" For another daemon of the role, give it a name:") +
		"\n" + commandLines(mweGeneratedBy(o.Role, mweFreeName(o, path, existing))+mweDirFlag(o), 3))
}

// mweCheckPorts refuses ports that another daemon uses (design
// 2026-12-11, Q6, proposed): one whose config an entry of the CLI config
// names, one that an entry's loopback address names, and one whose config
// is a tdns-*.yaml in the MWE's directory (an MWE whose entry could not be
// added). Ports are compared whatever the address: these daemons listen on
// loopback.
func mweCheckPorts(o mweOptions, p MwePorts, path string, existing []ApiDetails) error {
	type user struct{ who, key string }
	used := map[int]user{}
	note := func(port int, who, key string) {
		if _, ok := used[port]; !ok {
			used[port] = user{who, key}
		}
	}
	seen := map[string]bool{resolvedPath(path): true, resolvedPath(o.CliConfig): true}
	fromConfig := func(cfg string) {
		rp := resolvedPath(cfg)
		if seen[rp] {
			return
		}
		seen[rp] = true
		for port, key := range daemonPorts(cfg) {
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
	others, _ := filepath.Glob(filepath.Join(filepath.Dir(path), "tdns-*.yaml"))
	slices.Sort(others)
	for _, cfg := range others {
		if !strings.HasSuffix(cfg, "-access.yaml") {
			fromConfig(cfg)
		}
	}
	for _, c := range []struct {
		flag string
		port int
	}{{"--api-port", p.API}, {"--dns-port", p.DNS}} {
		if u, ok := used[c.port]; ok {
			return errors.New(textAfter("Error: ", fmt.Sprintf(
				"port %d is taken: %s uses it (%s). Choose another with %s.", c.port, u.who, u.key, c.flag)))
		}
	}
	return nil
}

// daemonPorts are the ports the daemon config cfg listens on, each with
// the key that names it: apiserver.addresses, listeners.addresses and
// listeners.ports. A config that cannot be read has none: whoever cannot
// read it is told so by config add, which reads it too.
func daemonPorts(cfg string) map[int]string {
	abs, err := filepath.Abs(cfg)
	if err != nil {
		return nil
	}
	v, err := readDaemonConfig(abs)
	if err != nil {
		if v, err = readDaemonViper(abs); err != nil {
			return nil
		}
	}
	return portsOf(v)
}

// portsOf is daemonPorts of the config v.
func portsOf(v *viper.Viper) map[int]string {
	out := map[int]string{}
	add := func(port, key string) {
		if n, err := strconv.Atoi(strings.TrimSpace(port)); err == nil && n > 0 {
			if _, ok := out[n]; !ok {
				out[n] = key
			}
		}
	}
	for _, key := range []string{"apiserver.addresses", "listeners.addresses"} {
		for _, a := range v.GetStringSlice(key) {
			if _, port, err := net.SplitHostPort(strings.TrimSpace(a)); err == nil {
				add(port, key)
			}
		}
	}
	for _, t := range []string{"dot", "doh", "doq"} {
		key := "listeners.ports." + t
		for _, port := range v.GetStringSlice(key) {
			add(port, key)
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
	return nil
}

// checkClientPair refuses the operator's client pair when ensureClientCert
// would: a certificate that is not a usable pair with its key, or a key
// without its certificate. It writes nothing.
func checkClientPair(certPath, keyPath string) error {
	data, err := os.ReadFile(certPath)
	if err == nil {
		if _, err := pemCertPin(data); err != nil {
			return fmt.Errorf("your client certificate %s exists but %v", certPath, err)
		}
		if _, err := tls.LoadX509KeyPair(certPath, keyPath); err != nil {
			return fmt.Errorf("your client certificate %s and its key %s are not a usable pair (%v)", certPath, keyPath, err)
		}
		return nil
	}
	if _, err := os.Stat(keyPath); err == nil {
		return fmt.Errorf("your client key %s exists without its certificate %s", keyPath, certPath)
	}
	return nil
}

// mweAccessFile is the access file of the MWE at path: network access is
// arranged, and stays off until the operator acts (design 2026-12-11,
// Q6, proposed). The operator's client entry is there commented out,
// under the name config add gives it (client) and with the pin of the
// operator's client certificate. config update --cert later has the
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
		"#    " + cliFor(cliConfig) + " config update " + shellQuote(name) + " --cert\n" +
		"# enrols it: the daemon writes this file again, with the entry. Or\n" +
		"# uncomment the four lines by hand.\n" +
		"clients:\n" +
		"#   - name:  " + client + "\n" +
		"#     pin:   " + pin + "\n" +
		"#     role:  read-write\n"
}

// mweStartCommand is how to start the MWE's daemon: the role's binary
// with --config.
func mweStartCommand(role, path string) string {
	bin := roleBinary(role)
	if bin == "" {
		bin = "tdns-" + role
		if d, err := roleDaemon(role); err == nil {
			bin = daemonName(d.DefaultConfig)
		}
	}
	return shellQuote(bin) + " --config " + shellQuote(path)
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
	fmt.Fprintf(w, "\nNext steps. Start the daemon:\n%s\n", commandLines(mweStartCommand(r.Role, r.Path), 3))
	fmt.Fprintf(w, "Once it runs, give the entry its address and your certificate:\n%s\n",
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
