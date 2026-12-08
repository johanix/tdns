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
	"os"
	"slices"
	"strings"

	"github.com/spf13/cobra"
)

func newConfigCheckCliCmd() *cobra.Command {
	return &cobra.Command{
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
			n := CheckCliConfig(os.Stdout, cmd.Root(), cfg, entries, obsoleteEntryKeysIn(cfg))
			// Warnings, not problems: the entries can be used, but daemon
			// start and restart would refuse to start their daemons.
			common := commonCommandIn(cfg)
			for _, w := range launchWarnings(cmd.Root(), entries, common) {
				fmt.Printf("\nWarning: %s\n", w)
			}
			if common != "" {
				fmt.Printf("\nNote: %s\n", strings.Join(wrapText("common.command is deprecated: a role's default binary comes first, and command: in an entry names another.", 66), "\n      "))
			}
			if n > 0 {
				os.Exit(1)
			}
		},
	}
}

// configCheckLong is config check's help, its example of an old name taken
// from the roles the tool drives when the command is built.
func configCheckLong() string {
	name := "an old name"
	if old, _ := oldNamesOf(toolRoles()); len(old) > 0 {
		name += " such as " + old[0]
	}
	text := "Checks every apiservers: entry of the CLI config without asking any daemon: its name (" + name + " must be renamed: an entry's name is now its command word), its role, its address (https, or the local socket through config-file:) and its pins. Each problem comes with the command that fixes it. The exit status is non-zero if there is any. An entry whose daemon is on this host gets a warning when daemon start could not start it: its launch binary (command:, else the role's default) is missing or not executable. config list --check asks the daemons as well."
	return strings.Join(wrapText(text, 72), "\n")
}

// CheckCliConfig writes the verdict on entries, the apiservers: list of
// the CLI config cfg, to w, verdict first, and returns the number of
// problems. obsolete holds, per entry name, the keys of the API key era
// the entry still has (obsoleteEntryKeysIn): notes, not problems, as the
// CLI ignores them.
func CheckCliConfig(w io.Writer, root *cobra.Command, cfg string, entries []ApiDetails, obsolete map[string][]string) int {
	verdicts := checkInstanceEntries(commandsWithoutInstances(root), entries, builtinRoles())
	type problem struct{ what, fix string }
	var problems []problem
	var notes []string
	for i, e := range entries {
		v := verdicts[i]
		_, fix, err := entryFix(cfg, e)
		lower := strings.ToLower(e.BaseURL)
		switch {
		case v.NotDriven != "":
			// Not this tool's entry: its address and pins are not its
			// business either.
			notes = append(notes, fmt.Sprintf("%s is an entry for %s, which %s does not drive", e.Name, v.NotDriven, ToolName))
		case err != nil && (v.Rename != "" || v.Canonical || v.Wire):
			// An entry the CLI would use, or once renamed, whose role has
			// no daemon record: what config list says too.
			problems = append(problems, problem{fmt.Sprintf("%s: %v", e.Name, err), ""})
		case v.Rename != "":
			problems = append(problems, problem{fmt.Sprintf("%s: the old name of the %s entry; an entry's name is\nnow its command word. Rename it:", e.Name, v.Rename), fix})
		case !v.Canonical && !v.Wire:
			problems = append(problems, problem{trimEntryPrefixKeep(v.Why), ""})
		case strings.HasPrefix(lower, "http://"):
			problems = append(problems, problem{fmt.Sprintf("%s: plain http, and the management API is TLS only.\nAs root on the daemon's host:", e.Name), fix})
		case lower != "" && !strings.HasPrefix(lower, "https://") && !strings.HasPrefix(lower, "unix://"):
			// What buildApiClient refuses: neither https:// nor the local
			// socket (empty, or unix://).
			problems = append(problems, problem{fmt.Sprintf("%s: baseurl %s is neither https:// nor unix://,\nso the CLI refuses it. As root on the daemon's host:", e.Name, e.BaseURL), fix})
		case strings.HasPrefix(lower, "https://") && len(e.Pins) == 0:
			problems = append(problems, problem{fmt.Sprintf("%s: no pin of its daemon's certificate. As root on\nthe daemon's host:", e.Name), fix})
		case v.Canonical && v.RoleEntry == "" && e.Role == "":
			notes = append(notes, fmt.Sprintf("%s has no role: and no command tree in this CLI reaches it", e.Name))
		}
		if keys := obsolete[e.Name]; len(keys) > 0 {
			notes = append(notes, fmt.Sprintf("%s has %s: lines of the API key era, which the CLI ignores; the next config update of %s drops them",
				e.Name, strings.Join(keys, ":, "), e.Name))
		}
	}

	switch n := len(problems); {
	case n == 0:
		fmt.Fprintf(w, "CLI config %s: ok, %d entr%s.\n", cfg, len(entries), plural(len(entries), "y", "ies"))
	default:
		fmt.Fprintf(w, "CLI config %s: %d problem%s.\n", cfg, n, plural(n, "", "s"))
	}
	for _, p := range problems {
		fmt.Fprintf(w, "\n%s\n", p.what)
		if p.fix != "" {
			fmt.Fprintln(w, commandLines(p.fix, 3))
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

// launchWarnings are config check's warnings about the entries whose
// daemons daemon start and restart could not start on this host: each one
// that the tool uses and whose daemon is here (its socket, or a TCP
// address of this host), with a launch command (launchCommandWith, common
// as common.command) that resolves to no binary, or to one that is not an
// executable file, or that is refused (a config file another program's
// service.name names). The refusal start and restart would give, before
// they stop anything. An entry of another host is not judged: its binary
// is there.
func launchWarnings(root *cobra.Command, entries []ApiDetails, common string) []string {
	verdicts := checkInstanceEntries(commandsWithoutInstances(root), entries, builtinRoles())
	var out []string
	for i, e := range entries {
		v := verdicts[i]
		if v.NotDriven != "" || v.Rename != "" || !(v.Canonical || v.Wire) || !daemonOnThisHost(e) {
			continue
		}
		command, from, err := launchCommandWith(&e, common)
		if err != nil {
			// The config is another program's: start would refuse it.
			out = append(out, err.Error())
			continue
		}
		var flags []string
		if e.ConfigFile != "" {
			flags = []string{"--config", e.ConfigFile}
		}
		bin, _, err := daemonCommandLine(command, flags)
		if err == nil {
			err = daemonBinaryProblem(e.Name, &e, from, bin)
		} else {
			// Printed after "Warning: ", wrapped at 72.
			err = errors.New(textAfter("Warning: ", fmt.Sprintf("entry %q cannot start its daemon: %v", e.Name, err)))
		}
		if err != nil {
			out = append(out, err.Error())
		}
	}
	return out
}

// daemonOnThisHost says whether e's daemon runs on this host, as far as
// e says: it is reached over its local socket (no baseurl, or unix://), or
// at a TCP address of this host.
func daemonOnThisHost(e ApiDetails) bool {
	return e.BaseURL == "" || isUnixURL(e.BaseURL) || onThisHost(hostPort(e.BaseURL))
}

// commonCommandIn is the CLI config cfg's common.command (deprecated: see
// launchCommandWith), "" when it has none or does not load.
func commonCommandIn(cfg string) string {
	v, _, err := loadCliViper(cfg, nil)
	if err != nil {
		return ""
	}
	return v.GetString("common.command")
}

// trimEntryPrefixKeep is an instance refusal as config check prints it: the
// entry's name first, without the quotes and the "apiservers entry" lead.
func trimEntryPrefixKeep(why string) string {
	const lead = `apiservers entry "`
	if strings.HasPrefix(why, lead) {
		if i := strings.Index(why[len(lead):], `": `); i >= 0 {
			name := why[len(lead) : len(lead)+i]
			return name + ": " + why[len(lead)+i+3:]
		}
	}
	return why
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
