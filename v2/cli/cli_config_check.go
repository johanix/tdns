/*
 * Copyright (c) Johan Stenstam, johani@johani.org
 *
 * `tdns-cli config check`: whether every apiservers: entry of the CLI
 * config can be used, and the command that fixes each one that cannot.
 */
package cli

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"
)

func newConfigCheckCliCmd() *cobra.Command {
	var name string
	var timeout time.Duration
	c := &cobra.Command{
		Use:   "check",
		Short: "Check that every entry of the CLI config can be used",
		Long:  configCheckLong(),
		Args:  cobra.NoArgs,
		Run: func(cmd *cobra.Command, args []string) {
			cfg := cliConfigPath(cmd)
			entries, err := ReadApiServers(cfg)
			if errors.Is(err, os.ErrNotExist) {
				daemonCfg, err := adviceDaemonConfig("")
				if err != nil {
					fatalf("no CLI config %s, and\n%v", cfg, err)
				}
				fatalf("no CLI config %s. This writes one:\n%s", cfg,
					commandLines(ConfigAddHint(cfg)+" "+shellQuote(daemonCfg), 3))
			}
			if err != nil {
				fatalf("%v", err)
			}
			if cmd.Flags().Changed("name") {
				failed, err := CheckCliEntry(os.Stdout, cmd.Root(), cfg, entries, name, ReadCliClientConf(cfg), timeout)
				if err != nil {
					fatalf("%v", err)
				}
				if failed {
					os.Exit(1)
				}
				return
			}
			n := CheckCliConfig(os.Stdout, cmd.Root(), cfg, entries, obsoleteEntryKeysIn(cfg))
			// Warnings, not problems: the entries can be used, but daemon
			// start and restart would refuse to start their daemons, or
			// their daemon configs say another program runs them.
			lv := launchWarnings(cmd.Root(), entries)
			for _, w := range lv.warnings {
				fmt.Printf("\nWarning: %s\n", w)
			}
			for _, n := range lv.allNotes() {
				fmt.Printf("\nNote: %s\n", strings.Join(wrapText(n, 66), "\n      "))
			}
			if n := commonCommandNote(cfg); n != "" {
				fmt.Printf("\nNote: %s\n", strings.Join(wrapText(n, 66), "\n      "))
			}
			if n > 0 {
				os.Exit(1)
			}
		},
	}
	c.Flags().StringVar(&name, "name", "", "only this entry, and ask its daemon: the details of its verdict")
	c.Flags().DurationVar(&timeout, "timeout", 5*time.Second, "with --name: how long to wait for its daemon's answer")
	return c
}

// configCheckLong is config check's help, its example of an old name taken
// from the roles the tool drives when the command is built.
func configCheckLong() string {
	name := "an old name"
	if old, _ := oldNamesOf(toolRoles()); len(old) > 0 {
		name += " such as " + old[0]
	}
	text := "Checks every apiservers: entry of the CLI config without asking any daemon: its name (" + name + " must be renamed: an entry's name is now its command word), its role, its address (https, or the local socket through config-file:) and its pins. Each problem comes with the command that fixes it. The exit status is non-zero if there is any. A local entry needs a config-file: and a command:, and fails when the program its command: names is missing or not executable: daemon start runs that program and nothing else. A complete local entry whose daemon is on this host (its TCP address, or its daemon config or socket) also gets a warning when daemon start could not start it: its daemon config is not there or does not load. And it gets a note when that daemon config has no service.binary, the program that runs it, and a warning when its service.binary is another program than the entry's command:. A common.command in the CLI config gets a note: the CLI ignores it. config list --check asks the daemons as well. With --name, config check checks that entry alone and asks its daemon too: the details behind its verdict in config list, and how to fix it."
	return strings.Join(wrapText(text, 72), "\n")
}

// CheckCliConfig writes the verdict on entries, the apiservers: list of
// the CLI config cfg, to w, verdict first, and returns the number of
// problems. obsolete holds, per entry name, the keys of the API key era
// the entry still has (obsoleteEntryKeysIn): notes, not problems, as the
// CLI ignores them.
func CheckCliConfig(w io.Writer, root *cobra.Command, cfg string, entries []ApiDetails, obsolete map[string][]string) int {
	vs := entryVerdicts(root, cfg, entries)
	var problems []entryVerdict
	var notes []string
	for _, v := range vs {
		if v.failed() {
			problems = append(problems, v)
		}
		notes = append(notes, v.Notes...)
		if n := obsoleteNote(v.Name, obsolete); n != "" {
			notes = append(notes, n)
		}
	}

	switch n := len(problems); {
	case n == 0:
		fmt.Fprintf(w, "CLI config %s: ok, %d entr%s.\n", cfg, len(entries), plural(len(entries), "y", "ies"))
	default:
		fmt.Fprintf(w, "CLI config %s: %d problem%s.\n", cfg, n, plural(n, "", "s"))
	}
	for _, p := range problems {
		fmt.Fprintf(w, "\n%s\n", problemText(p))
		if p.Fix != "" {
			fmt.Fprintln(w, commandLines(p.Fix, 3))
		}
	}
	for _, n := range notes {
		fmt.Fprintf(w, "\nNote: %s\n", strings.Join(wrapText(n, 66), "\n      "))
	}
	for _, d := range duplicatePins(cfg, entries) {
		fmt.Fprintf(w, "\nWarning: %s\n", d)
	}
	return len(problems)
}

// problemText is a failed entry's verdict as config check prints it: its
// name, why, and what to do before the fix, wrapped at 72.
func problemText(v entryVerdict) string {
	if v.FixIntro == "" {
		// As it was given: it may hold its own line breaks.
		return v.Name + ": " + v.Why
	}
	return strings.Join(wrapText(v.Name+": "+v.Why+". "+v.FixIntro, 72), "\n")
}

// obsoleteNote is config check's note on the keys of the API key era the
// entry name still has (obsoleteEntryKeysIn), "" when it has none.
func obsoleteNote(name string, obsolete map[string][]string) string {
	keys := obsolete[name]
	if len(keys) == 0 {
		return ""
	}
	return fmt.Sprintf("%s has %s: lines of the API key era, which the CLI ignores; the next config update of %s drops them",
		name, strings.Join(keys, ":, "), name)
}

// CheckCliEntry writes config check --name's verdict on the entry name of
// the CLI config cfg to w, asking its daemon too (askDaemon), as config
// list --check does: the details behind that verdict, with the command
// that fixes a failure, its notes, and the warnings daemon start and
// restart would give. It says whether the entry fails, or the error that
// there is no such entry. Several entries with the name are a failure,
// said first, as config list shows each of them: the details of each
// follow, in order.
func CheckCliEntry(w io.Writer, root *cobra.Command, cfg string, entries []ApiDetails, name string, cc CliClientConf, timeout time.Duration) (bool, error) {
	var named []int
	for i, e := range entries {
		if e.Name == name {
			named = append(named, i)
		}
	}
	if len(named) == 0 {
		return false, fmt.Errorf("the CLI config %s has no entry named %q.\nThis lists its entries:\n%s", cfg, name,
			commandLines(cliFor(cfg)+" config list", 3))
	}
	defer adviceFor(cfg)()
	vs := entryVerdicts(root, cfg, entries)
	var details []string
	failed := false
	for k, i := range named {
		v := askDaemon(cfg, vs[i], entries[i], cc, timeout)
		if n := obsoleteNote(name, obsoleteEntryKeysIn(cfg)); n != "" && k == 0 {
			v.Notes = append(v.Notes, n)
		}
		// What daemon start and restart would say of it: judged on the
		// entry alone, as every other entry is another daemon's.
		var others []string
		if v.Verdict != verdictIgnored {
			lv := launchWarnings(root, entries[i:i+1])
			for _, x := range lv.warnings {
				others = append(others, "Warning: "+x)
			}
			for _, x := range lv.allNotes() {
				others = append(others, "Note: "+strings.Join(wrapText(x, 66), "\n      "))
			}
		}
		var sb strings.Builder
		printEntryDetails(&sb, v, others)
		details = append(details, sb.String())
		failed = failed || v.failed()
	}
	if len(named) > 1 && failed {
		fmt.Fprintf(w, "%s\n\n", strings.Join(wrapText(fmt.Sprintf("%s: FAILURE: %d entries have this name; the CLI uses the first and ignores the others.",
			name, len(named)), 72), "\n"))
	}
	fmt.Fprint(w, strings.Join(details, "\n"))
	return failed, nil
}

// launchVerdict is config check's verdict on whether daemon start and
// restart could start the daemons of a CLI config's entries, and whether
// their daemon configs agree with them on the program (launchWarnings).
type launchVerdict struct {
	// warnings are the refusals start and restart would give, and the
	// daemon configs whose service.binary is another program than the
	// entry's command:.
	warnings []string
	// notes are the daemon configs that have no service.binary, one
	// each, with the line to add.
	notes []string
	// elsewhere are the entries reached over a local socket whose daemons
	// are not on this host: not judged.
	elsewhere []string
	// unread are the entries whose config files this user may not read,
	// and that start would have to read: not judged.
	unread []string
}

// allNotes are config check's notes: on the daemon configs with no
// service.binary, then on the entries it did not judge, one line each for
// a few names.
func (lv launchVerdict) allNotes() []string {
	out := slices.Clone(lv.notes)
	if len(lv.elsewhere) > 0 {
		out = append(out, "not on this host, so whether daemon start can start them is not judged: "+strings.Join(lv.elsewhere, ", ")+".")
	}
	if len(lv.unread) > 0 {
		out = append(out, "config not readable, daemon start not judged (run as root): "+strings.Join(lv.unread, ", ")+".")
	}
	return out
}

// commonCommandNote is config check's note on the CLI config cfg when it
// still has common.command, which nothing reads since 2026-12-17: daemon
// start and restart run only each entry's command:. "" when it has none.
func commonCommandNote(cfg string) string {
	if commonCommandIn(cfg) == "" {
		return ""
	}
	return "the CLI config has common.command, which the CLI ignores: daemon start and restart run only each entry's command:. Remove it."
}

// launchWarnings is config check's verdict on the complete local entries
// whose daemons are on this host (daemonHere) and that the tool uses
// through a command tree: the refusal daemon start and restart would give
// before they stop anything, when the daemon config their command line
// names (config-file:, or command:'s own --config) is not there or does
// not load (configFileProblem); and, when it loads, what it says of the
// program (Johan, 2026-12-17): a note when it has no service.binary, with
// the line to add, and a warning when its service.binary is not an
// absolute path, or is another program than the entry's command: (paths
// resolved), naming both.
//
// An entry that is incomplete (entryIncomplete) or whose command: cannot
// run (commandProblem) is not judged here: its verdict fails it, with
// its fix. Nor a remote entry, nor one of another host: its daemon,
// binary and config are on its own host (an entry reached over a local
// socket is noted). Nor one whose config file this user may not read: it
// is noted. Nor a role-less entry that no command tree reaches
// (CheckCliConfig notes it): there is no daemon start to judge.
func launchWarnings(root *cobra.Command, entries []ApiDetails) launchVerdict {
	verdicts := checkInstanceEntries(commandsWithoutInstances(root), entries, builtinRoles())
	var lv launchVerdict
	for i, e := range entries {
		v := verdicts[i]
		if v.NotDriven != "" || v.Rename != "" || !(v.Canonical || v.Wire) || e.Remote {
			continue
		}
		if v.Canonical && v.RoleEntry == "" && e.Role == "" {
			continue
		}
		if entryIncomplete(e) != nil || commandProblem(e) != "" {
			continue
		}
		if !daemonHere(e) {
			if e.BaseURL == "" || isUnixURL(e.BaseURL) {
				lv.elsewhere = append(lv.elsewhere, e.Name)
			}
			continue
		}
		bin, args, err := daemonCommandLine(e.Command, []string{"--config", e.ConfigFile})
		if err != nil {
			continue // commandProblem says it
		}
		var unread unreadConfig
		if err := configFileProblem(e.Name, args); err != nil {
			if errors.As(err, &unread) && errors.Is(err, fs.ErrPermission) {
				lv.unread = append(lv.unread, e.Name)
			} else {
				lv.warnings = append(lv.warnings, err.Error())
			}
			continue
		}
		cfg, _ := configArg(args)
		sb, err := configServiceBinary(cfg)
		switch {
		case err != nil:
			// It loaded for configFileProblem: nothing to say.
		case sb == "":
			lv.notes = append(lv.notes, fmt.Sprintf("%s (entry %s) has no service.binary; add binary: %s under service:", cfg, e.Name, yamlScalar(bin)))
		case !filepath.IsAbs(sb):
			lv.warnings = append(lv.warnings, fmt.Sprintf("%s\n   %s\n%s",
				textAfter("Warning: ", fmt.Sprintf("service.binary in %s (entry %s) is not an absolute path:", cfg, e.Name)), sb,
				strings.Join(wrapText("Fix: make it the absolute path of the program that runs the daemon.", 72), "\n")))
		case resolvedPath(sb) != resolvedPath(bin):
			lv.warnings = append(lv.warnings, fmt.Sprintf("%s\n   command:         %s\n   service.binary:  %s\n%s",
				textAfter("Warning: ", fmt.Sprintf("entry %s and its daemon config %s name two programs:", e.Name, cfg)), bin, sb,
				strings.Join(wrapText("Fix: correct the one that is wrong. daemon start runs the entry's command:; the daemon warns at start when service.binary is not the program running.", 72), "\n")))
		}
	}
	return lv
}

// daemonHere says whether e's daemon plausibly runs on this host, so that
// config check judges whether daemon start could start it. A TCP address
// says where it is: here when it is this host's, or when its daemon config
// here (config-file:, else its role's default) lists that address, a name
// (ns1.example.net:8989) as much as an address, as daemon start, stop and
// restart take it (lifecycleSocketClient). An entry reached over a local
// socket (no baseurl, or unix://) does not, since a CLI config may list
// entries of daemons on other hosts (one config for several): it is here
// when its daemon config is or its socket is.
func daemonHere(e ApiDetails) bool {
	cfg := e.ConfigFile
	if cfg == "" {
		cfg, _ = defaultDaemonConfig(entryRole(e))
	}
	if e.BaseURL != "" && !isUnixURL(e.BaseURL) {
		hp := hostPort(e.BaseURL)
		if onThisHost(hp) {
			return true
		}
		if cfg == "" {
			return false
		}
		_, listen := daemonSocket(cfg)
		return listedAddress(listen, hp)
	}
	if isUnixURL(e.BaseURL) && present(e.BaseURL[len("unix://"):]) {
		return true
	}
	return cfg != "" && present(cfg)
}

// present says whether path is there: anything but its not existing, as
// a file this user may not look at is there for its owner.
func present(path string) bool {
	_, err := os.Stat(path)
	return !errors.Is(err, fs.ErrNotExist)
}

// commonCommandIn is the CLI config cfg's common.command, "" when it has
// none or does not load: config check notes that the CLI ignores it
// (commonCommandNote).
func commonCommandIn(cfg string) string {
	v, _, err := loadCliViper(cfg, nil)
	if err != nil {
		return ""
	}
	return v.GetString("common.command")
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

// obsoleteEntryKeysIn reads the CLI config cfg's apiservers: list raw, and
// returns, per entry name, which of ObsoleteEntryKeys it has. Best effort:
// a config that does not load has none.
func obsoleteEntryKeysIn(cfg string) map[string][]string {
	v, _, err := loadCliViper(cfg, nil)
	if err != nil {
		return nil
	}
	list, _ := v.Get("apiservers").([]interface{})
	out := map[string][]string{}
	for _, it := range list {
		m, ok := it.(map[string]interface{})
		if !ok {
			continue
		}
		name, _ := m["name"].(string)
		for _, k := range ObsoleteEntryKeys {
			if _, has := m[k]; has && !slices.Contains(out[name], k) {
				out[name] = append(out[name], k)
			}
		}
	}
	return out
}
