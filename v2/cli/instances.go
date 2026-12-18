/*
 * Copyright (c) Johan Stenstam, johani@johani.org
 *
 * Discovering extra daemon instances from the CLI config, early enough for
 * cobra to route to them.
 */
package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"

	"github.com/spf13/afero"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"

	tdns "github.com/johanix/tdns/v2"
)

// DefaultCliConfigFile is the CLI config read when --config is not given:
// tdns-cli's (and tdns-oldcli's and tdns-debug's), /etc/tdns/tdns-cli.yaml.
// A variable so that another CLI built on this package can name its own,
// set in its root's init() before anything here reads it.
var DefaultCliConfigFile = tdns.DefaultCliCfgFile

// ToolName is the CLI binary's name as the advice the shared commands print
// spells it: every command line printed for the operator to run starts with
// it. It is $0, the command as it was run (Johan, 2026-12-16): a binary
// renamed foobar, or run as /usr/local/bin/foobar, says so in its advice,
// and the printed commands run as they stand. Not the client certificate's
// path (DefaultClientCertPaths): root's pair belongs to the host, whatever
// the tool is called.
var ToolName = toolName(os.Args)

// toolName is ToolName for the command line args: $0, or for gen-docs its
// base name, so that the reference pages do not depend on the path the
// binary was run from (the help texts are built, and wrapped, before any
// command runs). With no $0, tdns-cli.
func toolName(args []string) string {
	if len(args) == 0 || args[0] == "" {
		return "tdns-cli"
	}
	if runsGenDocs(args[1:]) {
		return filepath.Base(args[0])
	}
	return args[0]
}

// runsGenDocs says whether args, the command line without $0, run the
// root's gen-docs: it is the first word that is neither a flag nor a
// flag's value (the word after a flag with no "=", as in --config x,
// unless the flag is one of rootBoolFlags). A flag's value that happens
// to be gen-docs (--config gen-docs, config check --name gen-docs) is not
// it.
func runsGenDocs(args []string) bool {
	value := false
	for _, a := range args {
		switch {
		case value:
			value = false // the flag's value, whatever it says
		case a == "--":
			return false
		case strings.HasPrefix(a, "-"):
			value = !strings.Contains(a, "=") && !rootBoolFlags[a]
		case a == "gen-docs":
			return true
		default:
			return false // another command
		}
	}
	return false
}

// rootBoolFlags are the root flags that take no value, as the CLIs built
// on this package define them. runsGenDocs runs before any flag is
// parsed, so it cannot ask the root; it takes the word after any other
// flag with no "=" for that flag's value. A flag missing here that takes
// no value, given before gen-docs, makes runsGenDocs miss gen-docs: the
// reference pages then name the binary by its path, which their diff
// shows.
var rootBoolFlags = map[string]bool{
	"-d": true, "--debug": true,
	"-v": true, "--verbose": true,
	"-H": true, "--headers": true,
	"--tcp": true, "--version": true,
}

// toolCmd is ToolName as the first word of a command line printed for the
// operator to run: quoted when a shell would not take it as it stands ($0
// with a space in its path).
func toolCmd() string {
	return shellQuote(ToolName)
}

// knownInstanceRoles are the roles an apiservers entry may ask to be wired as:
// the ones with a NewXxxTree factory (auth and agent here; imr registers itself
// from imr_tree.go, and a downstream CLI adds its own with
// RegisterInstanceRole). Filled in init(): the trees' code reads the
// registrations (toolRoles), which read this map.
var knownInstanceRoles = map[string]func(use, role string) *cobra.Command{}

func init() {
	RegisterInstanceRole("auth", NewAuthTree)
	RegisterInstanceRole("agent", NewAgentTree)
}

// RegisterInstanceRole lets an apiservers entry with role: role and a name of
// its own be wired as an instance (WireInstanceTrees), with a command tree
// that newTree builds. It is the hook a downstream CLI uses to wire the
// instances of its own daemons with this package's code rather than a copy of
// it: tdns-mpcli registers signer, combiner, agent and auditor with its own
// tree factories, and its root then calls InitDefaultHelpCmd and
// InitDefaultCompletionCmd, WireInstanceTrees before Execute, and
// InitApiClients after the config load, as tdns-ncli's root does.
//
// newTree builds the tree for one instance. use is the command word and role
// the key GetApiClient resolves to the instance's client; WireInstanceTrees
// passes the entry's name for both. Each call must return a new tree, tagged
// with role at its root (TagRole), that shares no command with any other
// tree.
//
// This decides only which roles may have instances, and how their trees are
// built. The role's own entry, the one named after the role and reached
// through the role's own tree, is registered with RegisterRole, not here.
//
// A later call for the same role replaces the earlier factory, as with
// RegisterRole, so a downstream package can put its own tree in place of an
// upstream one (tdns-mp's agent for tdns's). As RegisterRole, call it only
// from init() or before Execute. An empty role or a nil newTree is a
// programming error, and panics.
func RegisterInstanceRole(role string, newTree func(use, role string) *cobra.Command) {
	if role == "" || newTree == nil {
		panic(fmt.Sprintf("RegisterInstanceRole(%q): needs a role and a tree factory", role))
	}
	knownInstanceRoles[role] = newTree
}

// ConfigPathFromArgs finds the config file the user asked for, WITHOUT running
// cobra's flag parsing.
//
// It has to work this early because instance names are command words: cobra
// resolves the command path in Find(), which runs before PersistentPreRun --
// where the config is normally read. A tree that does not exist by then cannot
// be routed to, so the apiservers list has to be read ahead of Execute().
//
// Deliberately forgiving: an argument shape it does not understand just falls
// back to the default path. The authoritative parse still happens later in the
// normal config load, which reports errors properly; getting this wrong costs
// the instance subcommands, not correctness of anything else.
//
// It does agree with pflag on which file is meant: a repeated --config means
// the LAST one, "--config x" consumes x whatever it looks like, and nothing
// after a bare "--" is a flag. Otherwise the early scan would wire the
// instances of one file while the command loads another.
//
// And it agrees with the root's cliConfigPath on what an empty value means:
// a last --config that is empty ("--config=" or --config "") is the
// default file, not no file.
func ConfigPathFromArgs(args []string) string {
	path := ""
scan:
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--":
			break scan
		case strings.HasPrefix(a, "--config="):
			path = strings.TrimPrefix(a, "--config=")
		case a == "--config" && i+1 < len(args):
			i++
			path = args[i]
		}
	}
	if path == "" {
		return DefaultCliConfigFile
	}
	return path
}

// EarlyApiServers reads just the apiservers: block from the CLI config.
//
// Best-effort by design: every failure returns nil rather than terminating.
// Commands that need no config at all (util keys generate, gen-docs, the cert
// subtree) must keep working with no config file present, and this runs before
// we know which command was typed. Real config errors are still reported, by
// the full load in PersistentPreRun.
//
// Goes through viper + MergeViperIncludes rather than a plain yaml read so
// that an apiservers: block living in an include: file is found here exactly
// as it is by the real loader.
func EarlyApiServers(cfgFile string) []ApiDetails {
	entries, _ := ReadApiServers(cfgFile)
	return entries
}

// ReadApiServers is EarlyApiServers with the errors kept, for the commands
// (config list, config add) whose whole job is to report on the config and so
// must not paper over a broken one.
//
// It reads the effective list, the way the real loader does: the main file,
// then its include: files, then cli.localconfig merged on top. Viper merges
// maps and REPLACES lists, so an apiservers: block in cli.localconfig hides
// the one in the main file entirely, and this returns the one that wins.
//
// A failure merging cli.localconfig returns the entries already read together
// with the error, which is what EarlyApiServers has always done: a broken
// local overlay costs the overlay, not the entries beneath it.
func ReadApiServers(cfgFile string) ([]ApiDetails, error) {
	return readApiServers(cfgFile, nil)
}

// ReadCliClientConf reads the CLI config's client: block from the same merged
// view the CLI itself loads (the main file, its include: files,
// cli.localconfig), or returns the zero value when there is none or it cannot
// be read (the defaults then apply). A client.cert set only in an include or
// the local config is the one the CLI uses, so it is the one checked.
func ReadCliClientConf(cfgFile string) CliClientConf {
	cc, _ := readCliClientConf(cfgFile, nil)
	return cc
}

// readCliClientConf is ReadCliClientConf reading through fs; nil is the real
// file system. It decodes the whole config, as the CLI's own load does
// (viper.Unmarshal in initConfig), not the client: key alone: only that
// applies the environment's leaf overrides (CLIENT.CERT, CLIENT.KEY). A
// config that does not load, a cli.localconfig that does not merge, or a
// client: block that does not decode is an error, with the zero value; a
// config with no client: block is the zero value (the defaults).
func readCliClientConf(cfgFile string, fs afero.Fs) (CliClientConf, error) {
	v, localErr, err := loadCliViper(cfgFile, fs)
	switch {
	case err != nil:
		return CliClientConf{}, err
	case localErr != nil:
		return CliClientConf{}, localErr
	}
	var c struct {
		Client CliClientConf `mapstructure:"client"`
	}
	if err := v.Unmarshal(&c); err != nil {
		return CliClientConf{}, fmt.Errorf("%s: client: %w", cfgFile, err)
	}
	return c.Client, nil
}

// readApiServers is ReadApiServers reading through fs; nil is the real file
// system. `config add --dry-run` passes the real file system with the edited
// file laid over it, so the preview loads exactly what the add would write.
func readApiServers(cfgFile string, fs afero.Fs) ([]ApiDetails, error) {
	v, localErr, err := loadCliViper(cfgFile, fs)
	if err != nil {
		return nil, err
	}
	var entries []ApiDetails
	if err := v.UnmarshalKey("apiservers", &entries); err != nil {
		return nil, fmt.Errorf("%s: apiservers: %w", cfgFile, err)
	}
	return entries, localErr
}

// loadCliViper loads the CLI config the way the full load does (initConfig in
// each binary's root.go): the environment, the main file, its include: files,
// then cli.localconfig merged on top. localErr is a cli.localconfig that is
// there but could not be merged; the view without it is still returned.
func loadCliViper(cfgFile string, fs afero.Fs) (v *viper.Viper, localErr error, err error) {
	v = viper.New()
	if fs != nil {
		v.SetFs(fs)
	}
	// As initConfig does, so a setting the CLI takes from the environment
	// (cli.localconfig among them) is taken from it here too.
	v.AutomaticEnv()
	v.SetConfigFile(cfgFile)
	if err := v.ReadInConfig(); err != nil {
		return nil, nil, err
	}
	if err := tdns.MergeViperIncludes(v, cfgFile); err != nil {
		return nil, nil, err
	}
	// cli.localconfig, merged the same way the full load does (initConfig in
	// each binary's root.go). Skipping it here would mean an apiservers entry
	// that lives ONLY in the local config never becomes a command word: the
	// full load would find it, but far too late -- cobra has already failed to
	// resolve the command path by then, so the operator gets
	// `unknown command "sectdns"` from a config that plainly defines it.
	//
	// A local config that is named but absent is normal (that is what makes it
	// local). One that is there but cannot be read or checked -- a directory
	// on the way that the operator may not enter, say -- stops the full load,
	// so it is an error here too. Either error leaves the entries we already
	// have rather than discarding them.
	if local := v.GetString("cli.localconfig"); local != "" {
		if _, err := os.Stat(local); err == nil {
			v.SetConfigFile(local)
			if err := v.MergeInConfig(); err != nil {
				localErr = fmt.Errorf("cli.localconfig %s: %w", local, err)
			}
		} else if !os.IsNotExist(err) {
			localErr = fmt.Errorf("cli.localconfig %s: %w", local, err)
		}
	}
	return v, localErr, nil
}

// instanceVerdict is the outcome of checking one apiservers entry for wiring.
type instanceVerdict struct {
	Entry ApiDetails
	// Canonical: the entry is not an instance. Either it is a role's entry
	// (RoleEntry), reached through the role's built-in tree, or it has no
	// role: and no tree reaches it.
	Canonical bool
	// RoleEntry is the role whose entry this is (its name is the role's
	// entry name), or "". Only a role the tool drives (ToolRoles).
	RoleEntry string
	// NotDriven is the role whose entry this is, would be once renamed, or
	// whose instance this is, when that is a registered role the tool does
	// not drive (notDriven): the entry is not this tool's, and nothing warns
	// about it. A role's entry is Canonical too, with no RoleEntry, and its
	// API client is built all the same; an instance is not wired, and its
	// client is built when Client says so.
	NotDriven string
	// Client: an instance of a role the tool does not drive (NotDriven)
	// whose API client is built, as building clients is not filtered by
	// ToolRoles: its name is no other client's (instanceNameRefusal). It
	// gets no command tree.
	Client bool
	// Rename is the name an entry with an old name must have now; such an
	// entry is not used.
	Rename string
	// Wire: an instance tree would be wired for this entry.
	Wire bool
	// Why is the warning text for an entry that will not be used.
	Why string
}

// roleEntryOf is the role whose entry e is, judged against registry (role ->
// clientKey): e's name is that role's clientKey, and e's role: is that role
// or left out. "" when e is no role's entry.
func roleEntryOf(e ApiDetails, registry map[string]string) string {
	for role, key := range registry {
		if key == e.Name && (e.Role == "" || e.Role == role) {
			return role
		}
	}
	return ""
}

// checkInstanceEntries decides, without changing anything, which entries
// become instance trees and why the others do not. WireInstanceTrees acts on
// the answer; `config list` shows it. One function for both, so what the list
// reports is what the wiring does.
//
// registry is the role -> clientKey map to judge names against: the built-in
// roles (builtinRoles), without the instances the wiring registers. Names
// are judged against all of it, as the API clients are keyed by name; an
// entry, or an instance, of a role the tool does not drive (ToolRoles) is
// not the tool's.
func checkInstanceEntries(root *cobra.Command, entries []ApiDetails, registry map[string]string) []instanceVerdict {
	// The API-client names that are already spoken for: the built-in roles'
	// entries (auth, imr, ...) and every role-less entry. An instance
	// sharing one of these would be the SAME client as that entry:
	// InitApiClients keys tdns.Globals.ApiClients by entry name, so the later
	// of the two silently replaces the earlier and a command meant for one
	// daemon reaches the other.
	clientNames := map[string]bool{}
	for _, ck := range registry {
		clientNames[ck] = true
	}
	canonical := map[string]bool{}
	for _, e := range entries {
		if e.Role == "" && renamedTo(e) == "" {
			canonical[e.Name] = true
		}
	}

	// Instance names accepted by THIS call, so a duplicate can be reported as
	// the duplicate it is rather than as a built-in-role collision.
	claimed := map[string]bool{}
	// Names of the entries that are not instances, as met: a later entry
	// with one of them would be the same client, so the first one wins.
	seen := map[string]bool{}

	out := make([]instanceVerdict, 0, len(entries))
	for _, e := range entries {
		v := instanceVerdict{Entry: e}
		notInstance := e.Role == "" || roleEntryOf(e, registry) != ""
		renamedRole := ""
		if n := renamedTo(e); n != "" {
			renamedRole = roleEntryOf(ApiDetails{Name: n}, registry)
		}
		switch {
		case notDriven(renamedRole):
			v.Canonical, v.NotDriven = true, renamedRole
		case renamedTo(e) != "":
			v.Rename = renamedTo(e)
			v.Why = fmt.Sprintf("apiservers entry %q: the old name of the %s entry -- entry ignored (rename it to %s)",
				e.Name, v.Rename, v.Rename)
		case notDriven(roleEntryOf(e, registry)):
			// Not this tool's entry, a second one of the name too:
			// nothing warns about it (clientEntries keeps the first).
			v.Canonical, v.NotDriven = true, roleEntryOf(e, registry)
			seen[e.Name] = true
		case notInstance && seen[e.Name]:
			v.Why = fmt.Sprintf("apiservers entry %q: an earlier apiservers entry has the same name -- entry ignored (choose another name)", e.Name)
		case roleEntryOf(e, registry) != "":
			v.Canonical, v.RoleEntry = true, roleEntryOf(e, registry)
			seen[e.Name] = true
		case e.Role == "":
			v.Canonical = true // no role: and no tree's entry
			seen[e.Name] = true
		case notDriven(e.Role):
			// An instance of another tool's role: no tree, and no
			// warning, but its client when its name is free, as a
			// wired instance's must be.
			v.NotDriven = e.Role
			if instanceNameRefusal(e, registry, clientNames, canonical, claimed) == "" {
				v.Client = true
				claimed[e.Name] = true
			}
		default:
			v.Why = instanceRefusal(root, e, registry, clientNames, canonical, claimed)
			if v.Why == "" {
				v.Wire = true
				claimed[e.Name] = true
			}
		}
		out = append(out, v)
	}
	return out
}

// instanceRefusal returns why an instance entry cannot be wired, or "" if it
// can.
func instanceRefusal(root *cobra.Command, e ApiDetails, registry map[string]string, clientNames, canonical, claimed map[string]bool) string {
	if _, known := knownInstanceRoles[e.Role]; !known {
		return fmt.Sprintf(
			"apiservers entry %q: role %q has no command tree (known: %s) -- entry ignored",
			e.Name, e.Role, knownRoleList())
	}
	if why := instanceNameRefusal(e, registry, clientNames, canonical, claimed); why != "" {
		return why
	}
	if existing := findChild(root, e.Name); existing != nil {
		return fmt.Sprintf(
			"apiservers entry %q: name collides with the existing %q command -- entry ignored (choose another name)",
			e.Name, existing.Name())
	}
	// show-cmds is attached AFTER instance wiring -- it walks the tree and
	// gives every node with children its own copy, so it has to see the
	// instance trees. That means findChild above cannot see it, and an
	// instance called "show-cmds" would collide with a command that does
	// not exist yet. Reserve the name explicitly.
	//
	// The caller is responsible for the same problem with cobra's lazily
	// added "help" and "completion": it must call InitDefaultHelpCmd and
	// InitDefaultCompletionCmd before this, so findChild can see them.
	if e.Name == ShowCmdsName {
		return fmt.Sprintf(
			"apiservers entry %q: name is reserved -- entry ignored (choose another name)",
			e.Name)
	}
	return ""
}

// instanceNameRefusal returns why an instance entry's name cannot be its
// API client's, or "" if it can: no name, or the name of a built-in role,
// of an instance accepted earlier, or of another entry's client.
func instanceNameRefusal(e ApiDetails, registry map[string]string, clientNames, canonical, claimed map[string]bool) string {
	if e.Name == "" {
		return "apiservers entry with role but no name -- entry ignored"
	}
	// A name that shadows a built-in role would silently retarget that
	// role's tree, which is the exact failure this feature exists to
	// prevent. Refuse it.
	if _, taken := registry[e.Name]; taken || claimed[e.Name] {
		// Two different collisions land here and the operator needs to be
		// told which: a built-in role (auth/agent/imr), or an earlier
		// apiservers entry that already claimed this name. Reporting the
		// second as "a built-in role" sends them looking for a conflict
		// that is not there.
		what := "a built-in role"
		if claimed[e.Name] {
			what = "an earlier apiservers entry with the same name"
		}
		return fmt.Sprintf(
			"apiservers entry %q: name collides with %s -- entry ignored (choose another name)",
			e.Name, what)
	}
	if clientNames[e.Name] || canonical[e.Name] {
		what := "another apiservers entry"
		if clientNames[e.Name] {
			what = "the API client of a built-in role"
		}
		return fmt.Sprintf(
			"apiservers entry %q: name is the API-client name of %s, so the two would share one client -- entry ignored (choose another name)",
			e.Name, what)
	}
	return ""
}

// WireInstanceTrees adds one command tree per apiservers entry carrying a
// role: and a name of its own, and registers each entry's name as its own
// clientKey.
//
// Returns the problems it declined to act on, for the caller to print. They
// are warnings rather than fatal errors on purpose: a typo in one apiservers
// entry should cost that entry's subcommand, not the whole CLI. An old
// name's warning is wrapped for printing after ToolName and ": ", as
// tdns-cli's root prints each one.
func WireInstanceTrees(root *cobra.Command, entries []ApiDetails) []string {
	var warnings []string
	for _, v := range checkInstanceEntries(root, entries, builtinRoles()) {
		if v.Client {
			clientInstances[v.Entry.Name] = v.Entry // no tree, a client
			continue
		}
		if v.Canonical || v.NotDriven != "" {
			continue // reached through its built-in tree, no tree, or not this tool's
		}
		if v.Rename != "" {
			// The command, for the CLI config this run reads (its root
			// read --config the same way, to wire the trees at all).
			lead := fmt.Sprintf("apiservers entry %q is the old name of the %s entry, and is ignored. Rename it:",
				v.Entry.Name, v.Rename)
			warnings = append(warnings, textAfter(ToolName+": ", lead)+"\n"+
				commandLines(cliFor(ConfigPathFromArgs(os.Args[1:]))+" config update "+shellQuote(v.Entry.Name)+" --rename "+shellQuote(v.Rename), 3))
			continue
		}
		if !v.Wire {
			warnings = append(warnings, v.Why)
			continue
		}
		// The instance is addressed by its own name at both levels: the command
		// word IS the role IS the clientKey. One name for the operator to know.
		e := v.Entry
		RegisterRole(e.Name, e.Name)
		root.AddCommand(knownInstanceRoles[e.Role](e.Name, e.Name))
		wiredInstances[e.Name] = e
	}
	return warnings
}

// wiredInstances holds the instance entries WireInstanceTrees gave a command
// tree, by name. They and the entries that are not instances are the only
// entries InitApiClients builds clients for.
var wiredInstances = map[string]ApiDetails{}

// clientInstances holds the instance entries of roles the tool does not
// drive that WireInstanceTrees accepted for a client only (Client), by
// name: no command tree reaches them, but building clients is not filtered
// by ToolRoles (ApiClientByName reaches them).
var clientInstances = map[string]ApiDetails{}

// clientEntries returns the entries to build API clients for: every entry
// that is not an instance (a role's entry, or one with no role:), and each
// instance entry the wiring gave a command tree or accepted for a client
// only (clientInstances), once. An entry with an old name gets none:
// commands that need it say to rename it.
//
// tdns.Globals.ApiClients is keyed by entry name, so a client built for an
// instance the wiring refused can replace the one the name already stands
// for (`tdns-cli auth ...` then reaching the instance's daemon), or stand in
// for the entry the wiring did accept under that name (two auth2 entries,
// the first refused and the second wired). Only the wiring knows all of its
// decisions (a command collision needs the command tree), so this takes them
// from it rather than deciding again. A binary that wires no instance trees
// (tdns-cli) gets clients for the other entries only: nothing in it reaches
// an instance.
func clientEntries(entries []ApiDetails) []ApiDetails {
	out := make([]ApiDetails, 0, len(entries))
	taken := map[string]bool{}
	builtin := builtinRoles()
	for _, e := range entries {
		switch {
		case renamedTo(e) != "":
			continue
		case e.Role == "" || roleEntryOf(e, builtin) != "":
			// The first entry of a name wins, as in the wiring.
			if !taken[e.Name] {
				taken[e.Name] = true
				out = append(out, e)
			}
			continue
		}
		w, ok := wiredInstances[e.Name]
		if !ok {
			w, ok = clientInstances[e.Name]
		}
		if ok && !taken[e.Name] && reflect.DeepEqual(w, e) {
			taken[e.Name] = true
			out = append(out, e)
		}
	}
	return out
}

// builtinRoles returns the role -> clientKey registrations that are not
// instances: those WireInstanceTrees did not make.
func builtinRoles() map[string]string {
	out := make(map[string]string, len(roleToClientKey))
	for role, key := range roleToClientKey {
		if _, inst := wiredInstances[role]; !inst {
			out[role] = key
		}
	}
	return out
}

// findChild reports whether root already has a subcommand answering to name,
// as its name or as one of its aliases.
func findChild(root *cobra.Command, name string) *cobra.Command {
	for _, c := range root.Commands() {
		if c.Name() == name || c.HasAlias(name) {
			return c
		}
	}
	return nil
}

// knownRoleList lists the roles with an instance tree that the tool
// drives, for a refusal.
func knownRoleList() string {
	names := make([]string, 0, len(knownInstanceRoles))
	for r := range knownInstanceRoles {
		if drives(r) {
			names = append(names, r)
		}
	}
	slices.Sort(names)
	return strings.Join(names, ", ")
}
