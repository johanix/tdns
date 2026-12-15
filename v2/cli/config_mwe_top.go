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
	"runtime"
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

// mweFileReadsAs is what the file named base is taken for when it is not
// a daemon config, "" when it is one: an access file (*-access.yaml) or a
// CLI config (*cli.yaml: tdns-cli.yaml, tdns-ncli.yaml). The scan of a
// directory for the ports in use (mweUsedPorts) skips those files, and
// the access file of the daemon config tdns-x.yaml is tdns-x-access.yaml.
func mweFileReadsAs(base string) string {
	switch {
	case strings.HasSuffix(base, "-access.yaml"):
		return "an access file"
	case strings.HasSuffix(base, "cli.yaml"):
		return "a CLI config"
	}
	return ""
}

// mweNameReadsAs is what the daemon config of --name name is taken for,
// "" for a daemon config. A name ending in -access (access, x-access)
// names the access file of another daemon config, and one ending in cli
// a CLI config, which the scan for the ports in use skips: config mwe
// refuses both, so that two MWEs in one directory share no file and
// each sees the other's ports.
func mweNameReadsAs(name string) string {
	if name == "" {
		return ""
	}
	return mweFileReadsAs(filepath.Base(mwePath("", "role", name)))
}

// mweCheckAccess checks the access file of the MWE at path before
// anything is written. None is the usual case: config mwe writes it. One
// that is there was left by another daemon of the same stem, since the
// MWE's config does not exist; it is kept when it loads as the daemon
// loads it (tdns.LoadAccessFile), and refused otherwise: a file that does
// not load would stop the daemon's config check, and one that is another
// file altogether would be shared.
func mweCheckAccess(access, path string) (kept bool, err error) {
	switch _, err := os.Lstat(access); {
	case errors.Is(err, fs.ErrNotExist):
		return false, nil
	case err != nil:
		return false, fmt.Errorf("%v; nothing was written", err)
	}
	if linkToNothing(access) {
		return false, errors.New(textAfter("Error: ", fmt.Sprintf(
			"%s, the access file of %s, is a symbolic link to nothing. Remove the link, or choose another --name or --dir; nothing was written",
			access, path)))
	}
	if _, err := tdns.LoadAccessFile(access); err != nil {
		why := strings.TrimPrefix(err.Error(), access+": ")
		return false, errors.New(textAfter("Error: ", fmt.Sprintf(
			"%s, the access file of %s, exists but does not load as an access file: %s. Remove it or fix it, or choose another --name or --dir; nothing was written",
			access, path, why)))
	}
	return true, nil
}

// mweKeptAccessNote is the note on an access file that was there and is
// kept: the clients it lists reach the daemon as soon as it runs. With
// none, it names the config update that enrols the operator in the entry
// name, run with the CLI config cliConfig.
func mweKeptAccessNote(access, cliConfig, name string) string {
	af, err := tdns.LoadAccessFile(access)
	n := 0
	if err == nil {
		n = len(af.Clients)
	}
	switch n {
	case 0:
		return fmt.Sprintf("the access file %s was there, with no client: it is kept, and your client entry is not in it. Once the daemon runs, %s enrols you.",
			access, cliFor(cliConfig)+" config update "+shellQuote(name)+" --cert")
	case 1:
		return fmt.Sprintf("the access file %s was there, and is kept. Its one client reaches the daemon as soon as it runs; remove the file before you start the daemon if that client is not to.", access)
	}
	return fmt.Sprintf("the access file %s was there, and is kept. Its %d clients reach the daemon as soon as it runs; remove the file before you start the daemon if they are not to.", access, n)
}

// mweClientName is the name of the operator's client entry, commented out,
// in the access file config mwe writes (Johan's ruling on Q6, 2026-12-11):
// one name for every operator, which config update --cert replaces with
// the real entry. config add's own default (--client-name) stays
// user-host.
const mweClientName = "operator"

// mweTopRoles are the roles of the generators the tool passed to
// NewCliConfigCmd: those its top-level config mwe takes. Nil for a tool
// that passed none, or never built the command.
var mweTopRoles []string

// mweTopHelps set the help texts that name the top-level config mwe. A
// per-entry config mwe built before NewCliConfigCmd (in an init(), say)
// has its help set again when NewCliConfigCmd records mweTopRoles.
var mweTopHelps []func()

// setMweTopRoles records the roles of the tool's top-level config mwe, and
// sets again the help texts that name it.
func setMweTopRoles(roles []string) {
	mweTopRoles = roles
	for _, set := range mweTopHelps {
		set()
	}
}

// onMweTopRoles runs set, which sets a help text that names the top-level
// config mwe, now and whenever NewCliConfigCmd records its roles.
func onMweTopRoles(set func()) {
	set()
	mweTopHelps = append(mweTopHelps, set)
}

// mweTopCommand is the top-level config mwe command that makes an MWE of
// role (a role, never an instance's name), run as tool: "" when the tool's
// config mwe has no generator for role, or the tool has no config mwe.
func mweTopCommand(tool, role string) string {
	if !slices.Contains(mweTopRoles, role) {
		return ""
	}
	return mweCommand(tool, role, "")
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
the CLI config. Roles with an MWE: ` + andList(mweRoles(gens)) + `.

The daemon config goes to <dir>/tdns-<role>-<name>.yaml with --name,
else to <dir>/tdns-<role>.yaml. Its certificate and key
(<dir>/certs/<stem>.crt and .key), its zones (<dir>/zones/<stem>/), its
database and its log are named after the file's stem (tdns-auth-test),
so two MWEs in one directory share no file.

Nothing is written unless all of these hold: the role has a generator;
the entry's name (--name, else the role) is valid and free, and does not
end in -access or cli (its file would read as an access file or a CLI
config); the daemon config does not exist yet, and neither it nor its
access file is the CLI config; an access file of its stem that is there
loads as one; <dir>, the directories of the daemon's certificate and
zones, and that of your client certificate can be made; no certificate
or key, the daemon's or yours, and no zone file is a symbolic link to
nothing; the CLI config's directory exists, the CLI config is not a
symbolic link to nothing, and the entry can be added to the file that
holds its apiservers: list (not one written inline, in flow style); and
no daemon config of the CLI config, or in <dir>, uses the ports. A CLI
config you may not read is replaced, for the ports, by the daemon
configs in its directory and in /etc/tdns. A refusal prints the command
that works: a free name, and free ports.

The daemon's access file is written with your client entry commented
out, named operator and with the pin of your client certificate, which
is made if you have none: network access is arranged, but off until you
enrol. An access file that is there already is kept, and the output
says what clients it lets in.

The entry is added as "config add --name" adds it, to the CLI config,
or to the include: file or cli.localconfig that holds its list. When
the CLI config cannot be written (as a user other than root, say, or
while another edit holds its lock), the files stay and the config add
command that completes the setup is printed.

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
	c.Flags().StringVar(&o.Name, "name", "", "the entry's name (default: the role)")
	c.Flags().StringVar(&o.Dir, "dir", "", "directory of the files (default: /etc/tdns)")
	c.Flags().IntVar(&o.ApiPort, "api-port", 0, "the daemon's API port (default: the role's)")
	c.Flags().IntVar(&o.DnsPort, "dns-port", 0, "the daemon's DNS port (default: the role's)")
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
	// AddCmd is the config add command that adds the entry, to run when
	// AddErr is set: as root (AddAsRoot), once the CLI config's lock is
	// free, or once the cause is fixed.
	AddCmd string
	// AddAsRoot: AddErr is a permission this run lacks and root has.
	AddAsRoot bool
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
	if o.Dir == "" {
		o.Dir = "/etc/tdns"
	}
	dir, err := filepath.Abs(o.Dir)
	if err != nil {
		return nil, err
	}
	path := mwePath(dir, o.Role, o.Name)
	r := &mweResult{Role: o.Role, Path: path, Ports: ports, CliConfig: o.CliConfig,
		Access: tdns.ApiAccessFilePath("", path), ClientName: mweClientName}

	// What config add would refuse for a cause that running it as root
	// does not remove is refused here, before anything is written: the
	// entry could not be added after the files are.
	if err := mweCheckAddable(o.CliConfig); err != nil {
		return nil, err
	}
	// The CLI config: its entries, for the name and the ports. One that
	// this user may not read is not one this run can add to either; the
	// files can still be generated, and config add checks the name when
	// root runs it.
	existing, _, err := cliEntries(o.CliConfig)
	unreadable := errors.Is(err, fs.ErrPermission)
	cliReadErr := err
	switch {
	case unreadable:
		existing = nil
	case err != nil:
		return nil, fmt.Errorf("%v; fix it first, nothing was written", err)
	}
	// The ports other daemons use. Without the CLI config's entries, the
	// daemon configs in its directory and in the system's stand in for
	// the configs those entries would name.
	scan := []string{dir}
	if unreadable {
		scan = append(scan, filepath.Dir(o.CliConfig), mweSystemConfigDir)
	}
	used, unread, scanned := mweUsedPorts(o, existing, scan)
	if unreadable {
		r.Notes = append(r.Notes, fmt.Sprintf("cannot read the CLI config %s (%v): the name was not checked against its entries, nor the ports against their daemons; the ports were checked against the daemon configs in %s only. config add checks the name when it runs.",
			o.CliConfig, pathCause(err), andList(scanned)))
	}
	for _, cfg := range unread {
		r.Notes = append(r.Notes, fmt.Sprintf("cannot read the daemon config %s: the ports were not checked against it.", cfg))
	}
	s := &mweState{o: o, g: g, dir: dir, ports: ports, existing: existing, unreadable: unreadable, used: used}

	// A refusal that offers a command offers one that works as printed.
	// What any --name meets is checked first, so that no such refusal
	// precedes it; the offered name passes what depends on the name
	// (mweFreeName), and the offered ports are free.
	certPath, keyPath, err := s.checkCommon(path)
	if err != nil {
		return nil, err
	}
	// A --name of the wrong shape is refused as a held one is: with the
	// command that takes a free name and free ports (design section 10).
	if err := s.checkNameShape(); err != nil {
		return nil, err
	}
	if err := s.checkCliClash(path); err != nil {
		return nil, err
	}
	if _, err := os.Lstat(path); err == nil {
		return nil, s.existsRefusal(path)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	if e := mweNamedBy(path, existing); e != nil {
		return nil, errors.New(textAfter("Error: ", fmt.Sprintf(
			"entry %q already names %s, which does not exist; remove that entry, or choose another --name or --dir.", e.Name, path)))
	}
	if r.Name, err = s.entryName(path); err != nil {
		return nil, err
	}
	// The file the entry goes into: the CLI config, or the include: file
	// or cli.localconfig that holds its list. One this user may not read
	// is root's to add to.
	target, kept, err := s.checkPath(path, o.Name)
	if err != nil {
		return nil, err
	}
	// Last, as its offer keeps --name: every other check has passed.
	if err := s.checkPorts(); err != nil {
		return nil, err
	}
	f := MweFilesFor(path)
	if r.AccessKept = kept; r.AccessKept {
		r.Notes = append(r.Notes, mweKeptAccessNote(r.Access, o.CliConfig, r.Name))
	}
	// A database of the stem, left by an earlier daemon, is the new one's:
	// it starts with the zones and keys the database holds.
	if g.DB {
		if _, err := os.Lstat(f.DBFile); err == nil {
			r.Notes = append(r.Notes, fmt.Sprintf("the database %s was there already, from an earlier daemon of the same stem, and is kept: the daemon starts with the zones and keys it holds. Remove it before you start the daemon for a clean start.", f.DBFile))
		}
	}

	// Written from here on.
	add := AddOptions{Ctx: o.Ctx, CliConfig: o.CliConfig, DaemonConfig: path, Name: o.Name, Role: o.Role,
		CommandWordTaken: o.CommandWordTaken, CommandExists: o.CommandExists}
	r.AddCmd = cliFor(o.CliConfig) + " config add --name " + shellQuote(r.Name)
	if resolvedPath(target) != resolvedPath(o.CliConfig) {
		add.TargetFile = target
		r.AddCmd += " --file " + shellQuote(target)
	}
	r.AddCmd += " " + shellQuote(path)
	// The commands written into the files name the CLI config and --dir
	// by their absolute paths (mweAbs); those printed, as typed.
	inFiles := o
	inFiles.CliConfig, inFiles.Dir = mweAbs(o.CliConfig), dir
	p := MweParams{Role: o.Role, Name: o.Name, Path: path, Ports: ports, CliConfig: o.CliConfig,
		Command: mweOfferCommand(inFiles, g, o.Name, ports, nil)}
	if r.Files, err = g.Generate(p); err != nil {
		return nil, fmt.Errorf("generating the %s MWE: %w", o.Role, err)
	}
	// Past the daemon config, a failure leaves an MWE that a run again
	// refuses (its config exists): say how to complete it instead.
	stay := func(err error, what string) error {
		return fmt.Errorf("%v; %s. Once that is fixed, add the entry:\n%s", err, what, commandLines(r.AddCmd, 3))
	}
	// The certificate's name is config add's default for you (user-host);
	// only the access file's entry is named operator.
	pin, made, err := ensureClientCert(certPath, keyPath, defaultClientName())
	if err != nil {
		return nil, stay(err, "the files of the MWE stay, but its access file is not written")
	}
	r.ClientCert, r.ClientMade = certPath, made
	if !r.AccessKept {
		if err := createNewFile(r.Access, []byte(mweAccessFile(path, r.ClientName, pin, r.Name, o.CliConfig)), 0o644); err != nil {
			return nil, stay(fmt.Errorf("writing the access file: %w", err), "the other files of the MWE stay")
		}
	}

	if unreadable {
		r.AddErr = fmt.Errorf("cannot read the CLI config %s: %w", o.CliConfig, pathCause(cliReadErr))
	} else if r.Added, r.AddErr = AddDaemonConfig(add); r.AddErr != nil {
		r.Added = nil
	}
	r.AddAsRoot = errors.Is(r.AddErr, fs.ErrPermission) && mweGeteuid() != 0
	return r, nil
}

// mweGeteuid is os.Geteuid, a variable so that tests can run as root.
var mweGeteuid = os.Geteuid

// mweCheckAddable refuses, before anything is written, a CLI config cfg
// that config add would refuse to add the MWE's entry to for a cause that
// root has too: a symbolic link to nothing, and a directory that does not
// exist (its lock file goes beside it). Whether the entry can go into the
// file that holds the apiservers: list is mweAddTarget's to say, once the
// entry's name is known.
func mweCheckAddable(cfg string) error {
	if err := danglingSymlink(cfg); err != nil {
		return fmt.Errorf("the CLI config %v; nothing was written", err)
	}
	// Named as given: resolvedPath would name a directory that does not
	// exist by its nearest existing ancestor's real name. A symbolic link
	// (to a file, as checked above) has its lock beside the file.
	d := filepath.Dir(cfg)
	if fi, err := os.Lstat(cfg); err == nil && fi.Mode()&fs.ModeSymlink != 0 {
		d = filepath.Dir(resolvedPath(cfg))
	}
	if fi, err := os.Stat(d); errors.Is(err, fs.ErrNotExist) || err == nil && !fi.IsDir() {
		return errors.New(textAfter("Error: ", fmt.Sprintf(
			"the directory of the CLI config %s, %s, does not exist, so the entry could not be added to it. Make the directory, or choose another --config; nothing was written.",
			cfg, d)))
	}
	return nil
}

// mweAddTarget is the file config add is to add the entry to, found before
// anything is written by adding entry there without writing (as renderAdd
// does: the edited file laid over the real one, and the CLI config loaded
// as the CLI loads it): the CLI config, or the file that holds the
// effective apiservers: list when that is an include: file or
// cli.localconfig (config add's --file). A CLI config that is not there
// yet is config add's to create. One the entry goes into none of is
// refused: a list written inline (flow style), which config add does not
// edit, or one that would not load as its old entries plus the new one.
func mweAddTarget(cfg string, entry ApiDetails, existing []ApiDetails) (string, error) {
	if _, err := os.Stat(cfg); err != nil {
		return cfg, nil // not there yet (config add creates it), or root's to read
	}
	want := append(append([]ApiDetails(nil), existing...), entry)
	files := mweListFiles(cfg)
	flow := "" // the file whose list is inline
	for _, target := range files {
		src, err := os.ReadFile(target)
		if err != nil {
			continue
		}
		out, _, err := spliceApiserver(src, entry)
		if errors.Is(err, errFlowApiservers) && flow == "" {
			flow = target
		}
		if err == nil && loadsAs(cfg, target, out, want) == nil {
			return target, nil
		}
	}
	if flow != "" {
		return "", errors.New(textAfter("Error: ", fmt.Sprintf(
			"%s: %v, so the entry could not be added to it. Make the list block style (one \"- name:\" item per entry), then run this again; nothing was written.",
			flow, errFlowApiservers)))
	}
	return "", errors.New(textAfter("Error: ", fmt.Sprintf(
		"the entry could not be added to the CLI config %s: with it in %s, the CLI config would not load as its entries plus the new one. Fix the CLI config, then run this again; nothing was written.",
		cfg, orList(files))))
}

// mweListFiles are the files of the CLI config cfg that may hold its
// apiservers: list, in the order mweAddTarget tries them: cfg, its
// include: files, and cli.localconfig, each when it is there.
func mweListFiles(cfg string) []string {
	files := []string{cfg}
	have := func(p string) bool {
		if p == "" || slices.ContainsFunc(files, func(f string) bool { return resolvedPath(f) == resolvedPath(p) }) {
			return false
		}
		fi, err := os.Stat(p)
		return err == nil && fi.Mode().IsRegular()
	}
	v := viper.New()
	v.SetConfigFile(cfg)
	if v.ReadInConfig() == nil {
		incs, _ := v.Get("include").([]interface{})
		for _, inc := range incs {
			var p string
			switch e := inc.(type) {
			case string:
				p = e
			case map[string]interface{}:
				p, _ = e["file"].(string)
			}
			if p != "" && !filepath.IsAbs(p) {
				p = filepath.Join(filepath.Dir(cfg), p)
			}
			if have(p) {
				files = append(files, filepath.Clean(p))
			}
		}
	}
	if lv, _, err := loadCliViper(cfg, nil); err == nil {
		if local := lv.GetString("cli.localconfig"); have(local) {
			files = append(files, local)
		}
	}
	return files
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
		msg := fmt.Sprintf("%s is not a role of %s; config mwe makes an MWE for %s.", o.Role, ToolName, have)
		var others []string
		for _, r := range toolRoles() {
			if mweGenerator(o.Gens, r) == nil {
				others = append(others, r)
			}
		}
		switch len(others) {
		case 0:
		case 1:
			msg += fmt.Sprintf(" Its other role, %s, has no MWE.", others[0])
		default:
			msg += fmt.Sprintf(" Its other roles, %s, have no MWE.", andList(others))
		}
		return nil, errors.New(textAfter("Error: ", msg))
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
	entry, err := mweEntry(o, name, path, existing)
	return entry.Name, err
}

// mweEntry is the entry config add adds for the MWE at path, whose daemon
// is stopped (config-file: only), with --name name ("" for none), or
// config add's refusal of the name.
func mweEntry(o mweOptions, name, path string, existing []ApiDetails) (ApiDetails, error) {
	entry := ApiDetails{ConfigFile: path}
	add := AddOptions{CliConfig: o.CliConfig, DaemonConfig: path, Name: name, Role: o.Role,
		CommandWordTaken: o.CommandWordTaken, CommandExists: o.CommandExists}
	if err := chooseEntryName(&entry, &AddResult{}, o.Role, existing, add); err != nil {
		return ApiDetails{}, err
	}
	return entry, nil
}

// mweState is what a run of config mwe has found before it writes: what
// its checks, and the commands its refusals offer, are made from.
type mweState struct {
	o     mweOptions
	g     *MweGenerator
	dir   string // --dir, absolute
	ports MwePorts
	// existing are the CLI config's entries; nil when unreadable, the
	// CLI config cannot be read.
	existing   []ApiDetails
	unreadable bool
	used       map[int]portUser // the ports other daemons use
	// reserved are names a command printed beside the free name offered
	// takes: the free name is none of them (mweFreeName).
	reserved []string
}

// dirToMake is a directory a file of the MWE goes to, as a refusal names
// it.
type dirToMake struct{ dir, what string }

// checkDirsCreatable refuses the first directory of dirs that cannot be
// made: a bad HOME (that of the client certificate) or --dir is refused
// before anything is written, not after the daemon config is.
func checkDirsCreatable(dirs []dirToMake) error {
	for _, d := range dirs {
		if err := checkDirCreatable(d.dir, d.what); err != nil {
			return errors.New(textAfter("Error: ", fmt.Sprintf("%v; nothing was written.", err)))
		}
	}
	return nil
}

// checkCommon runs the checks that no --name changes the outcome of: the
// operator's client pair and the directories it goes to, the MWE's
// directory, and that the CLI config's list takes an entry. They run
// before any refusal that offers a command with another name, which would
// meet them too. certPath and keyPath are the operator's client pair.
func (s *mweState) checkCommon(path string) (certPath, keyPath string, err error) {
	var cc CliClientConf
	if !s.unreadable {
		if _, err := os.Stat(s.o.CliConfig); err == nil {
			if cc, err = readCliClientConf(s.o.CliConfig, nil); err != nil {
				return "", "", fmt.Errorf("%v; fix it first, nothing was written", err)
			}
		}
	}
	certPath, keyPath = clientCertPaths(cc)
	if err := checkClientPair(certPath, keyPath); err != nil {
		return "", "", errors.New(textAfter("Error: ", fmt.Sprintf("%v; nothing was written.", err)))
	}
	dirs := []dirToMake{{s.dir, "the MWE's directory"}}
	if _, err := os.Stat(certPath); err != nil {
		dirs = append(dirs, dirToMake{filepath.Dir(certPath), "the directory of your client certificate"},
			dirToMake{filepath.Dir(keyPath), "the directory of your client key"})
	}
	if err := checkDirsCreatable(dirs); err != nil {
		return "", "", err
	}
	// The list takes an entry: one in flow style takes none, whatever its
	// name. Tried with an entry of a name no entry has; the entry's own
	// name is tried once it is known (checkPath).
	if !s.unreadable {
		probe := ApiDetails{Name: s.probeName(), Role: s.o.Role, ConfigFile: path}
		if _, err := mweAddTarget(s.o.CliConfig, probe, s.existing); err != nil {
			return "", "", err
		}
	}
	return certPath, keyPath, nil
}

// mweNamedBy is the entry of existing whose config-file: is path, nil
// when none is.
func mweNamedBy(path string, existing []ApiDetails) *ApiDetails {
	for i, e := range existing {
		if e.ConfigFile != "" && samePath(e.ConfigFile, path) {
			return &existing[i]
		}
	}
	return nil
}

// samePath says whether a and b name one file: os.SameFile when both are
// there, else their resolvedPath, compared without case on darwin and
// windows, whose file systems ignore it by default: there an entry naming
// TDNS-AUTH-AUTH2.yaml names tdns-auth-auth2.yaml.
func samePath(a, b string) bool {
	if ai, err := os.Stat(a); err == nil {
		if bi, err := os.Stat(b); err == nil {
			return os.SameFile(ai, bi)
		}
	}
	ra, rb := resolvedPath(a), resolvedPath(b)
	if runtime.GOOS == "darwin" || runtime.GOOS == "windows" {
		return strings.EqualFold(ra, rb)
	}
	return ra == rb
}

// linkToNothing says whether p is a symbolic link that Stat cannot follow:
// to nothing, or in a loop. Lstat and O_EXCL take it for a file, Stat for
// none, so a check that takes it for either passes a run that then fails
// after other files are written.
func linkToNothing(p string) bool {
	li, err := os.Lstat(p)
	if err != nil || li.Mode()&fs.ModeSymlink == 0 {
		return false
	}
	_, err = os.Stat(p)
	return err != nil
}

// linkToNothingErr is the refusal of p, a symbolic link to nothing, as
// what (the file that could not be written).
func linkToNothingErr(p, what string) error {
	return fmt.Errorf("%s is a symbolic link to nothing, so %s could not be written. Remove the link, or put the file it points at in place", p, what)
}

// checkPath runs the checks of the MWE at path, with --name name, that
// depend on the name: the entry goes into the CLI config's list
// (mweAddTarget), which it returns as target, and the files named after
// the config's stem (MweFilesFor) can be written: the daemon's
// certificate pair, its zone and certificate directories, and its access
// file, which kept says is there and is kept (mweCheckAccess). An offered
// name passes them (mweFreeName).
func (s *mweState) checkPath(path, name string) (target string, kept bool, err error) {
	f := MweFilesFor(path)
	if err := checkPair(f.CertFile, f.KeyFile, "the daemon's certificate"); err != nil {
		return "", false, errors.New(textAfter("Error: ", err.Error()+"."))
	}
	// A zone file that is a link to nothing: the generator would take it
	// for no file, and write through it, or fail to.
	for _, z := range s.g.ZoneFiles {
		if p := filepath.Join(f.ZonesDir, z); linkToNothing(p) {
			return "", false, errors.New(textAfter("Error: ", linkToNothingErr(p, "the zone file").Error()+"; nothing was written."))
		}
	}
	var dirs []dirToMake
	if s.g.Zones {
		dirs = append(dirs, dirToMake{f.ZonesDir, "the MWE's zone directory"})
	}
	if _, err := os.Stat(f.CertFile); err != nil {
		dirs = append(dirs, dirToMake{filepath.Dir(f.CertFile), "the MWE's certificate directory"})
	}
	if err := checkDirsCreatable(dirs); err != nil {
		return "", false, err
	}
	if kept, err = mweCheckAccess(tdns.ApiAccessFilePath("", path), path); err != nil {
		return "", false, err
	}
	target = s.o.CliConfig
	if !s.unreadable {
		entry, err := mweEntry(s.o, name, path, s.existing)
		if err != nil {
			return "", false, err
		}
		if target, err = mweAddTarget(s.o.CliConfig, entry, s.existing); err != nil {
			return "", false, err
		}
	}
	return target, kept, nil
}

// entryName is the entry's name: --name, else the role. A name that is
// taken, --name or the role's, is refused with the command that takes a
// free name and free ports (mweOfferCommand); the name is never chosen
// silently.
func (s *mweState) entryName(path string) (string, error) {
	o := s.o
	got, err := mweNameCheck(o, o.Name, path, s.existing)
	if err != nil {
		// A --name that is held is refused as the role's name is: with
		// the command that takes a free one (Johan's ruling on Q1).
		// Any other refusal is config add's own: an entry under the
		// role's old name, say, is renamed rather than worked around.
		if o.Name == "" || !mweNameHeld(o, s.existing) {
			return "", err
		}
		got = ""
	}
	want := o.Name
	if want == "" {
		want = roleEntryName(o.Role)
	}
	if got == want {
		return got, nil
	}
	by := "a role or a command"
	for _, e := range s.existing {
		if e.Name == want {
			by = "the entry " + strconv.Quote(e.Name)
			if e.ConfigFile != "" {
				by += " (config-file: " + e.ConfigFile + ")"
			}
			break
		}
	}
	return "", s.nameRefusal(fmt.Sprintf("the name %s is taken by %s.", want, by))
}

// checkNameShape refuses a --name of the wrong shape: not valid, or one
// whose file would read as an access file or a CLI config
// (mweNameReadsAs), with the command that takes a free name.
func (s *mweState) checkNameShape() error {
	o := s.o
	switch {
	case o.Name == "":
		return nil
	case !validInstanceName(o.Name):
		return s.nameRefusal(fmt.Sprintf(
			"--name %q is not usable: lower-case letters, digits and hyphens, starting with a letter, at most 32 characters.", o.Name))
	}
	if as := mweNameReadsAs(o.Name); as != "" {
		return s.nameRefusal(fmt.Sprintf(
			"--name %q is not usable: its file, %s, would read as %s.", o.Name, filepath.Base(mwePath("", o.Role, o.Name)), as))
	}
	return nil
}

// mweCliClash is the file of the MWE at path that is the CLI config cfg,
// with what it is (its daemon config, its access file), "" when neither
// is. config mwe would write it where the CLI config goes, when that is
// not there yet, and config add then add the entry to the file it wrote.
func mweCliClash(path, cfg string) (file, what string) {
	if samePath(path, cfg) {
		return path, "the daemon config"
	}
	if access := tdns.ApiAccessFilePath("", path); samePath(access, cfg) {
		return access, "the access file"
	}
	return "", ""
}

// checkCliClash refuses an MWE at path one of whose files is the CLI
// config (mweCliClash), with the command that takes a free name.
func (s *mweState) checkCliClash(path string) error {
	file, what := mweCliClash(path, s.o.CliConfig)
	if file == "" {
		return nil
	}
	return s.refusal(fmt.Sprintf("%s, %s of the MWE, is the CLI config (--config). config mwe does not write a daemon's file where the CLI config goes.", file, what),
		"Choose another --name or --dir, or another --config", ":")
}

// nameRefusal is the refusal of the entry's name for why, followed by the
// same command with a free --name (mweFreeName) and free ports
// (mweOfferCommand), as design section 10 has it for a name that is not
// valid, reserved or held.
func (s *mweState) nameRefusal(why string) error {
	return s.refusal(why, "Choose another with --name", ":")
}

// refusal is the error msg, wrapped at 72, followed by choose and lead
// and, on the lines after it, the config mwe command with a free --name
// and free ports. With no name free, the command is left out: msg is
// followed by why none is when no name would change that (mweFreeName),
// else by choose.
func (s *mweState) refusal(msg, choose, lead string) error {
	name, why := s.mweFreeName()
	switch {
	case name != "":
		return errors.New(textAfter("Error: ", msg+" "+choose+lead) + "\n" +
			commandLines(mweOfferCommand(s.o, s.g, name, s.ports, s.used), 3))
	case why != nil:
		return errors.New(textAfter("Error: ", msg+" No other --name would do: "+why.Error()+"."))
	}
	return errors.New(textAfter("Error: ", msg+" "+choose+"."))
}

// mweNameHeld says whether --name is held: by an entry, or as a word
// the CLI uses otherwise (another role's, a command's). The role's own
// name is held only by an entry of that name: as a word it is this
// role's, and config add says what keeps it from being used (an entry
// under the role's old name, which is to be renamed to it).
func mweNameHeld(o mweOptions, existing []ApiDetails) bool {
	if o.Name == roleEntryName(o.Role) {
		return slices.ContainsFunc(existing, func(e ApiDetails) bool { return e.Name == o.Name })
	}
	return entryNameTaken(o.Name, existing, o.CommandWordTaken)
}

// mweFreeNameTries bounds the names mweFreeName tries: past it, what keeps
// them from being free is not their name, and no name is offered.
const mweFreeNameTries = 1000

// mweFreeName is the name config mwe offers for an MWE in s.dir when the
// name cannot be used, or the file exists (design 2026-12-11, Q1 and
// section 10; Johan's ruling): the role with a digit (auth2). Free means
// that the command with it works as printed: config add would take the
// name (mweNameCheck), its MWE's config does not exist yet, no entry names
// that config (through a symbolic link too, to nothing yet or not, or in
// other letter case where the file system ignores case: samePath),
// neither that config nor its access file is the CLI config
// (mweCliClash), the checks of its files pass (checkPath), and no command
// printed beside the offer takes it (s.reserved).
//
// Of the free names, the first with no leftover of its stem is offered:
// no access file, certificate or key, zone directory, database or log of
// an earlier daemon. With none such, the first whose leftovers let no
// client in: one whose access file is kept and lists clients is never
// offered, since the CLI, not the operator, would have chosen to let them
// reach the new daemon.
//
// "" when none of mweFreeNameTries names is free. why is then the reason
// when it is one no name changes: the directory that every new name's
// certificate, or zone directory, goes into cannot be made.
//
// Q1 also offers the part after "tdns-<role>-" of the file's name. The
// file config mwe writes is named after --name (mwePath), so that part
// is --name itself: the name refused, never a free one. It is not tried.
func (s *mweState) mweFreeName() (name string, why error) {
	if why := s.sharedDirsErr(); why != nil {
		return "", why
	}
	free := func(n string) bool {
		// A defence against a future change to the free-name rule: the
		// role with a digit, the only name offered today, never reads as
		// an access file or a CLI config.
		if mweNameReadsAs(n) != "" {
			return false
		}
		// The name a command printed beside the offer takes.
		if slices.Contains(s.reserved, n) {
			return false
		}
		path := mwePath(s.dir, s.o.Role, n)
		got, err := mweNameCheck(s.o, n, path, s.existing)
		if err != nil || got != n {
			return false
		}
		if _, err = os.Lstat(path); !errors.Is(err, fs.ErrNotExist) {
			return false
		}
		if mweNamedBy(path, s.existing) != nil {
			return false
		}
		// Its daemon config or access file is not the CLI config.
		if file, _ := mweCliClash(path, s.o.CliConfig); file != "" {
			return false
		}
		_, _, err = s.checkPath(path, n)
		return err == nil
	}
	// The role itself is never offered: its file is tdns-<role>.yaml, and
	// --name <role> would make it tdns-<role>-<role>.yaml. A role's name
	// that ends in digits is stripped of them, as freeName does.
	base := roleEntryName(s.o.Role)
	stem := strings.TrimRight(base, "0123456789")
	if stem == "" {
		stem = base
	}
	fallback := ""
	for i := 2; i < 2+mweFreeNameTries; i++ {
		n := stem + strconv.Itoa(i)
		if n == base {
			continue
		}
		clean, lets := s.leftovers(mwePath(s.dir, s.o.Role, n))
		switch {
		case clean && free(n):
			return n, nil
		case !clean && !lets && fallback == "" && free(n):
			fallback = n
		}
	}
	return fallback, nil
}

// leftovers says what an earlier daemon of the stem of the MWE at path
// left: clean, nothing (no access file, certificate or key, zone
// directory, database or log); lets, an access file that loads and lists
// clients, who would reach the new daemon.
func (s *mweState) leftovers(path string) (clean, lets bool) {
	f := MweFilesFor(path)
	clean = true
	for _, p := range []string{tdns.ApiAccessFilePath("", path), f.CertFile, f.KeyFile, f.ZonesDir, f.DBFile, f.LogFile} {
		if _, err := os.Lstat(p); err == nil {
			clean = false
		}
	}
	if af, err := tdns.LoadAccessFile(tdns.ApiAccessFilePath("", path)); err == nil && len(af.Clients) > 0 {
		lets = true
	}
	return clean, lets
}

// sharedDirsErr is why no new name is free whatever it is, nil when that
// is not known: the directory every new name's certificate goes into, or
// that of every new name's zone directory, cannot be made. checkPath
// refuses each name for it.
func (s *mweState) sharedDirsErr() error {
	f := MweFilesFor(mwePath(s.dir, s.o.Role, "x"))
	dirs := []dirToMake{{filepath.Dir(f.CertFile), "the MWEs' certificate directory"}}
	if s.g.Zones {
		dirs = append(dirs, dirToMake{filepath.Dir(f.ZonesDir), "the directory of the MWEs' zone directories"})
	}
	for _, d := range dirs {
		if err := checkDirCreatable(d.dir, d.what); err != nil {
			return err
		}
	}
	return nil
}

// mweOfferCommand is the config mwe command a refusal offers: run with the
// CLI config of this run (cliFor), name ("" for none), --dir as given, and
// the ports p, each moved to the next free one when used takes it
// (mweOfferPorts). A port is in the command when it is not the role's
// default. Every check that depends on these is then one the offered
// command passes.
func mweOfferCommand(o mweOptions, g *MweGenerator, name string, p MwePorts, used map[int]portUser) string {
	q := mweOfferPorts(p, used)
	c := mweCommand(cliFor(o.CliConfig), o.Role, name) + mweDirFlag(o)
	if q.API != g.Ports.API {
		c += " --api-port " + strconv.Itoa(q.API)
	}
	if q.DNS != g.Ports.DNS {
		c += " --dns-port " + strconv.Itoa(q.DNS)
	}
	return c
}

// mweOfferPorts is p with each port that used takes moved up to the next
// port that neither used takes nor the other port is, or, with none free
// above it, down to the next such port below it. A port with none free
// at all stays.
func mweOfferPorts(p MwePorts, used map[int]portUser) MwePorts {
	free := func(n, other int) bool {
		_, taken := used[n]
		return !taken && n != other
	}
	next := func(port, other int) int {
		for n := port; n <= 65535; n++ {
			if free(n, other) {
				return n
			}
		}
		for n := port - 1; n >= 1; n-- {
			if free(n, other) {
				return n
			}
		}
		return port
	}
	p.API = next(p.API, p.DNS)
	p.DNS = next(p.DNS, p.API)
	return p
}

// mweDirFlag is --dir as the printed commands repeat it: only when given.
func mweDirFlag(o mweOptions) string {
	if o.Dir == "" || o.Dir == "/etc/tdns" {
		return ""
	}
	return " --dir " + shellQuote(o.Dir)
}

// existsRefusal is the refusal for a daemon config that exists: config
// mwe writes over none, and none beside it. Without --name it offers the
// command for another daemon of the role and, when no entry names the
// file, the config add that adds its entry if config add takes it
// (addExisting), else config add's refusal. The two commands work as
// printed in either order: the name config add would give the entry is
// not the free name offered. A symbolic link to nothing at path is said
// to be one, and no config add is offered for it.
func (s *mweState) existsRefusal(path string) error {
	msg := fmt.Sprintf("%s exists. config mwe does not write over a daemon config, nor an MWE beside it.", path)
	remove := "remove the file"
	// A link to nothing is no daemon config to add, and none to write
	// through: what it names may be made later, by whoever made the link.
	dangling := linkToNothing(path)
	if dangling {
		msg = fmt.Sprintf("%s is a symbolic link to nothing. config mwe does not write a daemon config through a link, nor over one.", path)
		remove = "remove the link"
	}
	if s.o.Name != "" {
		// A --name whose file exists is held as a name an entry holds is
		// (Johan's ruling on Q1): refused with the command that takes a
		// free one.
		return s.refusal(msg, "Choose another --name or --dir, or "+remove, ". For another daemon of the role:")
	}
	var b strings.Builder
	b.WriteString(textAfter("Error: ", msg))
	if mweNamedBy(path, s.existing) == nil && !s.unreadable && !dangling {
		add, err := s.addExisting(path)
		switch {
		case err != nil:
			b.WriteString("\nNo entry names it, and config add would not add it:\n")
			b.WriteString(indentLines(wrapLong(err.Error(), 69), 3))
		case add.known != "":
			b.WriteString("\n" + textAfter("", fmt.Sprintf(
				"No entry names it by config-file:, but the entry %q reaches its daemon already, by its address.", add.known)))
		case add.asRoot:
			b.WriteString("\nNo entry names it. If it is a daemon to keep, add its entry, as root:\n")
			b.WriteString(commandLines(add.cmd, 3))
		default:
			b.WriteString("\nNo entry names it. If it is a daemon to keep, add its entry:\n")
			b.WriteString(commandLines(add.cmd, 3))
		}
		if add.name != "" {
			s.reserved = append(s.reserved, add.name)
		}
	}
	switch name, why := s.mweFreeName(); {
	case name != "":
		b.WriteString("\nFor another daemon of the role, give it a name:\n")
		b.WriteString(commandLines(mweOfferCommand(s.o, s.g, name, s.ports, s.used), 3))
	case why != nil:
		b.WriteString("\n" + textAfter("", "For another daemon of the role, no --name would do: "+why.Error()+"."))
	}
	return errors.New(b.String())
}

// existingAdd is the config add of a daemon config that exists, as the
// exists refusal offers it (addExisting).
type existingAdd struct {
	cmd string // the command, "" when known
	// known is the entry that reaches the daemon already, by its address.
	known string
	// name is the name config add gives the entry: a free name offered
	// beside the command is another.
	name string
	// asRoot: this user may not edit the CLI config, and root may.
	asRoot bool
}

// addExisting is the config add that adds the entry of the daemon config
// at path, which exists and which no entry names, as existsRefusal prints
// it: with --file when the CLI config's list is in another file, as
// RunConfigMwe's AddCmd has it. It is tried first as config add's dry
// run, which writes nothing, so that the command printed is one config
// add takes: the error is its refusal (a file that is no daemon config,
// an address an entry uses). The dry run neither locks nor writes the CLI
// config, so whether this user may is checked apart (mweEditDenied): one
// who may not is told to run it as root.
func (s *mweState) addExisting(path string) (existingAdd, error) {
	add := AddOptions{Ctx: s.o.Ctx, CliConfig: s.o.CliConfig, DaemonConfig: path, DryRun: true,
		CommandWordTaken: s.o.CommandWordTaken, CommandExists: s.o.CommandExists}
	cmd := cliFor(s.o.CliConfig) + " config add"
	target := s.o.CliConfig
	probe := ApiDetails{Name: s.probeName(), Role: s.o.Role, ConfigFile: path}
	if t, err := mweAddTarget(s.o.CliConfig, probe, s.existing); err == nil && resolvedPath(t) != resolvedPath(s.o.CliConfig) {
		add.TargetFile, target = t, t
		cmd += " --file " + shellQuote(t)
	}
	res, err := AddDaemonConfig(add)
	switch {
	case err != nil:
		return existingAdd{}, err
	case res.AlreadyKnown != "":
		return existingAdd{known: res.AlreadyKnown}, nil
	}
	out := existingAdd{cmd: cmd + " " + shellQuote(path), name: res.Entry.Name}
	if err := mweEditDenied(s.o.CliConfig, target); err != nil {
		if !errors.Is(err, fs.ErrPermission) || mweGeteuid() == 0 {
			return existingAdd{}, err
		}
		out.asRoot = true
	}
	return out, nil
}

// mweEditDenied is why this user may not make the edit config add makes
// to target, the file of the CLI config cfg that takes the entry, nil when
// they may. config add takes the lock of each (a file beside it, opened
// for writing and made when it is not there) and replaces target (a new
// file made in its directory and renamed over it). It writes nothing.
func mweEditDenied(cfg, target string) error {
	for _, p := range []string{cfg, target} {
		lp := cliConfigLockPath(p)
		if _, err := os.Lstat(lp); err == nil {
			if err := fileWritable(lp); err != nil {
				return err
			}
		} else if err := dirWritable(filepath.Dir(lp)); err != nil {
			return err
		}
	}
	return dirWritable(filepath.Dir(resolvedPath(target)))
}

// probeName is a name no entry has, for an entry added without writing
// to find the file that takes it (mweAddTarget).
func (s *mweState) probeName() string {
	return freeName("mwe-probe", func(n string) bool {
		return slices.ContainsFunc(s.existing, func(e ApiDetails) bool { return e.Name == n })
	})
}

// mweSystemConfigDir is the system's directory of daemon configs, which
// config mwe also looks in for the ports in use when it cannot read the
// CLI config. A variable, so that tests can point it elsewhere.
var mweSystemConfigDir = "/etc/tdns"

// portUser is who uses a port, as a refusal names it: a daemon config or
// an entry, and the key that names the port.
type portUser struct{ who, key string }

// mweUsedPorts are the ports other daemons use (design 2026-12-11, Q6,
// proposed): one whose config an entry of existing names, one that an
// entry's loopback address names, and one whose config is a tdns-*.yaml in
// one of the directories dirs (in the MWE's directory, an MWE whose entry
// could not be added). Ports are compared whatever the address: these
// daemons listen on loopback. unread are the daemon configs this user may
// not read, whose ports are not in used; scanned are the directories of
// dirs that exist, as looked in.
func mweUsedPorts(o mweOptions, existing []ApiDetails, dirs []string) (used map[int]portUser, unread, scanned []string) {
	used = map[int]portUser{}
	note := func(port int, who, key string) {
		if _, ok := used[port]; !ok {
			used[port] = portUser{who, key}
		}
	}
	seen := map[string]bool{resolvedPath(o.CliConfig): true}
	fromConfig := func(cfg string) {
		rp := resolvedPath(cfg)
		if seen[rp] {
			return
		}
		seen[rp] = true
		ports, err := daemonPorts(cfg)
		if errors.Is(err, fs.ErrPermission) {
			unread = append(unread, cfg)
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
	dirSeen := map[string]bool{}
	for _, d := range dirs {
		if dirSeen[resolvedPath(d)] {
			continue
		}
		dirSeen[resolvedPath(d)] = true
		// Looked in only when it can be listed: /etc/tdns of mode 0700,
		// say, can be stat'ed and not read.
		if _, err := os.ReadDir(d); err != nil {
			continue
		}
		scanned = append(scanned, d)
		others, _ := filepath.Glob(filepath.Join(d, "tdns-*.yaml"))
		slices.Sort(others)
		for _, cfg := range others {
			// Access files and CLI configs (tdns-cli.yaml, tdns-ncli.yaml)
			// are no daemon's config.
			if mweFileReadsAs(filepath.Base(cfg)) == "" {
				fromConfig(cfg)
			}
		}
	}
	return used, unread, scanned
}

// checkPorts refuses ports that s.used takes, both in one refusal, with
// the command that takes free ones and keeps --name.
func (s *mweState) checkPorts() error {
	p, used := s.ports, s.used
	var taken, flags []string
	for _, c := range []struct {
		flag string
		port int
	}{{"--api-port", p.API}, {"--dns-port", p.DNS}} {
		if u, ok := used[c.port]; ok {
			taken = append(taken, fmt.Sprintf("port %d is taken: %s uses it (%s)", c.port, u.who, u.key))
			flags = append(flags, c.flag)
		}
	}
	if len(taken) == 0 {
		return nil
	}
	choose := "Choose another with " + flags[0]
	if len(flags) == 2 {
		choose = "Choose others with " + flags[0] + " and " + flags[1]
	}
	return errors.New(textAfter("Error: ", strings.Join(taken, "; ")+". "+choose+", for instance:") +
		"\n" + commandLines(mweOfferCommand(s.o, s.g, s.o.Name, p, used), 3))
}

// andList joins words as prose: "a", "a and b", "a, b and c".
func andList(words []string) string {
	switch len(words) {
	case 0:
		return ""
	case 1:
		return words[0]
	}
	return strings.Join(words[:len(words)-1], ", ") + " and " + words[len(words)-1]
}

// daemonPorts are the ports the daemon config cfg listens on, each with
// the key that names it: apiserver.addresses, listeners.addresses and
// listeners.ports. A config that cannot be read has none, and the error
// says why (fs.ErrPermission for one this user may not read).
func daemonPorts(cfg string) (map[int]string, error) {
	abs, err := filepath.Abs(cfg)
	if err != nil {
		return nil, err
	}
	if _, err := os.ReadFile(abs); err != nil {
		return nil, err
	}
	v, err := readDaemonConfig(abs)
	if err != nil {
		if v, err = readDaemonViper(abs); err != nil {
			return nil, err
		}
	}
	return portsOf(v), nil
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
// both are. One that is a symbolic link to nothing is refused too: the
// generator would take it for no file, and its exclusive create fail.
func checkPair(cert, key, what string) error {
	for _, p := range []string{cert, key} {
		if linkToNothing(p) {
			return fmt.Errorf("%v; nothing was written", linkToNothingErr(p, what))
		}
	}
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

// checkDirCreatable checks, writing nothing, that files can be made in the
// directory d (what it is, for the refusal): it is a directory this user
// may write in, or the nearest one above it that exists is, so that
// MkdirAll can make it. A component that is a symbolic link to nothing is
// refused: Stat says it does not exist, and MkdirAll then fails on it
// with "file exists", after other files are written.
func checkDirCreatable(d, what string) error {
	d = filepath.Clean(d)
	for p := d; ; p = filepath.Dir(p) {
		fi, err := os.Stat(p)
		switch {
		case err == nil && !fi.IsDir():
			return fmt.Errorf("%s, %s, cannot be made: %s is not a directory", what, d, p)
		case err == nil:
			if err := dirWritable(p); err != nil {
				if p == d {
					return fmt.Errorf("cannot write in %s, %s: %v", what, d, err)
				}
				return fmt.Errorf("%s, %s, cannot be made in %s: %v", what, d, p, err)
			}
			return nil
		case !errors.Is(err, fs.ErrNotExist):
			return fmt.Errorf("%s, %s: %v", what, d, err)
		}
		if li, err := os.Lstat(p); err == nil && li.Mode()&fs.ModeSymlink != 0 {
			return fmt.Errorf("%s, %s, cannot be made: %s is a symbolic link to nothing", what, d, p)
		}
		if filepath.Dir(p) == p {
			return nil
		}
	}
}

// checkClientPair refuses the operator's client pair when ensureClientCert
// would: a certificate that is not a usable pair with its key, or a key
// without its certificate, or either a symbolic link to nothing, which it
// would take for no file and then fail to create. It writes nothing.
func checkClientPair(certPath, keyPath string) error {
	for _, p := range []string{certPath, keyPath} {
		if linkToNothing(p) {
			return linkToNothingErr(p, "your client certificate")
		}
	}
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
// Q6; Johan's ruling). The operator's client entry is there commented
// out, named operator (mweClientName) and with the pin of the operator's
// client certificate. config update --cert later has the daemon write the
// file again with the real entry; the daemon keeps no comments, so there
// is no duplicate. Uncommented by hand instead, the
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
	if r.Added == nil {
		fmt.Fprintf(w, "Generated a %s MWE, but did not add its entry %q:\n", mweDaemonName(r.Role), r.Name)
	} else {
		fmt.Fprintf(w, "Generated a %s MWE for the entry %q:\n", mweDaemonName(r.Role), r.Name)
	}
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
	case errors.Is(r.AddErr, errLockHeld):
		fmt.Fprintf(w, "\nThe entry was not added: the CLI config is locked by another edit.\n%s\nThe files stay. Once that edit is done, retry the add:\n%s\n",
			indentLines(r.AddErr.Error(), 3), commandLines(r.AddCmd, 3))
	case errors.Is(r.AddErr, context.Canceled) || errors.Is(r.AddErr, context.DeadlineExceeded):
		fmt.Fprintf(w, "\nThe entry was not added: the run was interrupted.\nThe files stay. To add the entry, run:\n%s\n",
			commandLines(r.AddCmd, 3))
	case r.AddAsRoot:
		fmt.Fprintf(w, "\nThe entry was not added:\n%s\nThe files stay. To add the entry, run as root:\n%s\n",
			indentLines(r.AddErr.Error(), 3), commandLines(r.AddCmd, 3))
	default:
		fmt.Fprintf(w, "\nThe entry was not added; config add said:\n%s\nThe files stay. Once that is fixed, add the entry:\n%s\n",
			indentLines(r.AddErr.Error(), 3), commandLines(r.AddCmd, 3))
	}
	if len(notes) > 0 {
		printStepsNotes(w, nil, notes, false)
	}
	tool := cliFor(r.CliConfig)
	name := r.Name
	if r.Added != nil {
		name = r.Added.Entry.Name
		if r.Added.AlreadyKnown != "" {
			name = r.Added.AlreadyKnown
		}
	}
	fmt.Fprintf(w, "\nNext steps. Start the daemon:\n%s\n", commandLines(mweStartCommand(r.Role, r.Path), 3))
	fmt.Fprintf(w, "Once it runs, give the entry its address and your certificate:\n%s\n",
		commandLines(tool+" config update "+shellQuote(name)+" --cert", 3))
	fmt.Fprintf(w, "Then check the daemon's config:\n%s\n", commandLines(tool+" "+shellQuote(name)+" config check", 3))
}

// mweDaemonName is role's daemon as the summary names it: tdns-auth.
func mweDaemonName(role string) string {
	if d, err := roleDaemon(role); err == nil {
		return daemonName(d.DefaultConfig)
	}
	return "tdns-" + role
}

// wrapLong is s with each line longer than n wrapped at n, but for one
// that starts with a space: a command, which commandLines laid out.
func wrapLong(s string, n int) string {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		if len(l) <= n || strings.HasPrefix(l, " ") {
			out = append(out, l)
			continue
		}
		out = append(out, wrapText(l, n)...)
	}
	return strings.Join(out, "\n")
}

// indentLines is s with every line indented by n spaces.
func indentLines(s string, n int) string {
	pad := strings.Repeat(" ", n)
	return pad + strings.ReplaceAll(s, "\n", "\n"+pad)
}
