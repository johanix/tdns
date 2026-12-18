/*
 * Copyright (c) Johan Stenstam, johani@johani.org
 *
 * The verdict on one apiservers: entry: config list shows its first word,
 * config check each problem, and config check --name all of it.
 */
package cli

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	tdns "github.com/johanix/tdns/v2"
)

// The verdicts on an entry.
const (
	verdictOK      = "ok"
	verdictFailure = "FAILURE"
	// An entry for a role the tool does not drive: another tool's.
	verdictIgnored = "ignored"
)

// entryVerdict is the verdict on one apiservers: entry, and what config
// list and config check --name show of it. One check for both
// (entryVerdicts, askDaemon), so that they cannot disagree (Johan,
// 2026-12-16).
type entryVerdict struct {
	Name string
	// Command is the command word that reaches the entry, "" when none
	// does.
	Command string
	Kind    string
	// API is the entry's baseurl, or "local socket".
	API string
	// DaemonConfig is the entry's config-file:.
	DaemonConfig string
	// Remote: a remote entry (remote: true), whose daemon config is on its
	// daemon's host; ClientCert is the certificate of its own pair.
	Remote     bool
	ClientCert string
	Pins       int
	Verdict    string
	// Why says why the entry fails or is ignored, or, when its daemon
	// answered, how.
	Why string
	// Fix is the command that fixes a failure, FixIntro what to say
	// before it ("As root on the daemon's host:"); "" when none is known.
	FixIntro, Fix string
	// Notes are config check's notes on the entry: not problems.
	Notes []string
	// Asked: its daemon was asked (askDaemon), and Warning is what the
	// client said of how it reached it. TLS: it answered over TLS, so
	// its certificate is one of the pins (not over its local admin
	// socket, which checks none).
	Asked   bool
	Warning string
	TLS     bool
}

func (v entryVerdict) failed() bool { return v.Verdict == verdictFailure }

// entryVerdicts is the verdict on every entry of the CLI config cfg
// without asking any daemon: what config check judges. The instance rules
// are the ones WireInstanceTrees applies, against the CLI as it was before
// any instance was wired (root has instance trees on it by now).
func entryVerdicts(root *cobra.Command, cfg string, entries []ApiDetails) []entryVerdict {
	builtin := builtinRoles()
	ivs := checkInstanceEntries(commandsWithoutInstances(root), entries, builtin)
	out := make([]entryVerdict, len(entries))
	for i, e := range entries {
		out[i] = staticVerdict(cfg, e, ivs[i], builtin)
	}
	return out
}

// staticVerdict is entryVerdicts' verdict on e, whose instance verdict is
// iv: what kind of entry it is, and the first problem config check finds
// with it, with the command that fixes it.
func staticVerdict(cfg string, e ApiDetails, iv instanceVerdict, builtin map[string]string) entryVerdict {
	v := entryVerdict{Name: e.Name, API: e.BaseURL, DaemonConfig: e.ConfigFile, Pins: len(e.Pins), Verdict: verdictOK,
		Remote: e.Remote, ClientCert: e.Client.Cert}
	if (e.BaseURL == "" || isUnixURL(e.BaseURL)) && !e.Remote {
		v.API = "local socket" // its daemon's, found through config-file:
	}
	switch {
	case iv.Rename != "":
		v.Kind = "old name"
	case iv.RoleEntry != "":
		v.Command, v.Kind = iv.RoleEntry, iv.RoleEntry
	case iv.NotDriven != "":
		v.Kind = iv.NotDriven
		if !iv.Canonical {
			v.Kind = "instance of " + e.Role
		}
	case iv.Canonical:
		v.Kind = "other"
	default:
		v.Kind = "instance of " + e.Role
		if e.Role == "" || roleEntryOf(e, builtin) != "" {
			v.Kind = "duplicate"
		}
		if iv.Wire {
			v.Command = e.Name
		}
	}
	if e.Remote {
		v.Kind = "remote " + v.Kind
	}

	_, fix, err := entryFix(cfg, e)
	lower := strings.ToLower(e.BaseURL)
	https := strings.HasPrefix(lower, "https://")
	const asRoot = "As root on the daemon's host:"
	fail := func(why, intro, fix string) {
		v.Verdict, v.Why, v.FixIntro, v.Fix = verdictFailure, why, intro, fix
	}
	// Each asked once: the files they look at may change between a case
	// and its message (CodeRabbit on #1363).
	incomplete, cmdProblem := entryIncomplete(e), ""
	if !e.Remote {
		cmdProblem = commandProblem(e)
	}
	switch {
	case iv.NotDriven != "":
		// Not this tool's entry: its address and pins are not its
		// business either.
		v.Verdict, v.Why = verdictIgnored, ToolName+" does not drive "+iv.NotDriven
		v.Notes = append(v.Notes, fmt.Sprintf("%s is an entry for %s, which %s does not drive", e.Name, iv.NotDriven, ToolName))
	case err != nil && !errors.Is(err, errIncomplete) && (iv.Rename != "" || iv.Canonical || iv.Wire):
		// An entry the CLI would use, or once renamed, whose role has no
		// daemon record.
		fail(err.Error(), "", "")
	case incomplete != nil:
		// A local entry with no config-file:, whatever else it lacks:
		// config add writes one always, and an entry without one is not
		// repaired in place. Or a remote entry that lacks what config
		// remote add writes, or either kind with what only the other has.
		// The entry's kind (its remote: marker) says which fix.
		how, fix := incompleteAdvice(cfg, e)
		fail(incomplete.Error(), how, fix)
	case iv.Rename != "":
		fail(fmt.Sprintf("the old name of the %s entry; an entry's name is now its command word", iv.Rename), "Rename it:", fix)
	case !iv.Canonical && !iv.Wire:
		fail(trimEntryPrefix(iv.Why), "", "")
	case e.Remote:
		// Complete under the remote rule (entryIncomplete): its address
		// and pins are checked there, and nothing here is its daemon's.
	case cmdProblem != "":
		// A command: daemon start could not run: start and restart
		// refuse it before anything is stopped (daemonBinaryProblem).
		fail(cmdProblem, "", "")
	case strings.HasPrefix(lower, "http://"):
		fail("plain http, and the management API is TLS only", asRoot, fix)
	case lower != "" && !https && !isUnixURL(e.BaseURL):
		// What buildApiClient refuses: neither https:// nor the local
		// socket (empty, or unix://).
		fail(fmt.Sprintf("baseurl %s is neither https:// nor unix://, so the CLI refuses it", e.BaseURL), asRoot, fix)
	case https && len(e.Pins) == 0:
		fail("no pin of its daemon's certificate, so the daemon cannot be verified", asRoot, fix)
	case iv.Canonical && iv.RoleEntry == "" && e.Role == "":
		v.Notes = append(v.Notes, fmt.Sprintf("%s has no role: and no command tree in this CLI reaches it", e.Name))
	}
	return v
}

// commandProblem is why the command: of e, a complete local entry, cannot
// start its daemon, as start and restart check it, with its config-file:
// as they give it: it cannot be split, its --config names another config
// file, it names no program (blanks), or its program is not an absolute
// path of an executable file. "" when it can.
func commandProblem(e ApiDetails) string {
	var flags []string
	if e.ConfigFile != "" {
		flags = []string{"--config", e.ConfigFile}
	}
	bin, _, err := daemonCommandLine(e.Command, flags)
	if err != nil {
		return err.Error()
	}
	if bin == "" {
		return "its command: names no program"
	}
	if p := programPathProblem(bin); p != "" {
		return "its command: " + bin + " " + p
	}
	return ""
}

// askDaemon is v, the verdict on e without asking, once its daemon is asked
// as ping asks it: ok and how it answered, or the failure and, where one is
// known, its fix. An entry that fails or is ignored without asking is not
// asked.
func askDaemon(cfg string, v entryVerdict, e ApiDetails, cc CliClientConf, timeout time.Duration) entryVerdict {
	if v.Verdict != verdictOK {
		return v
	}
	r := askEntry(cfg, e, cc, timeout)
	v.Asked, v.Warning = true, r.warn
	if r.err == "" {
		v.Why, v.TLS = r.how, r.tls
		return v
	}
	v.Verdict, v.Why = verdictFailure, r.err
	hp, listed := "", []string(nil)
	if r.refused {
		hp, listed = addressNotListed(e)
	}
	switch {
	case hp != "":
		// Refused at an address its daemon config does not list: the
		// daemon may well run, on one it lists. The fix is the
		// entry's, as ping says, not a start.
		v.Why = fmt.Sprintf("nothing answers at %s; %s has the daemon on %s", hp, e.ConfigFile, strings.Join(listed, ", "))
		if _, fix, err := entryFix(cfg, e); err == nil && fix != "" {
			v.FixIntro, v.Fix = "As root on the daemon's host:", fix
		}
	case r.refused && v.Command != "" && !e.Remote:
		// Not for a remote entry: daemon start runs on the daemon's
		// host, with its own entry there.
		v.FixIntro, v.Fix = "To start it, on the daemon's host:", cliFor(cfg)+" "+shellQuote(v.Command)+" daemon start"
	case r.pinMismatch, r.noClient && v.API == "local socket":
		// A replaced certificate takes its new pin; a daemon root
		// cannot reach over its socket here gets its TCP address.
		if _, fix, err := entryFix(cfg, e); err == nil && fix != "" {
			v.FixIntro, v.Fix = "As root on the daemon's host:", fix
		}
	}
	return v
}

// askDaemons asks the daemons of vs (askDaemon) at once, each within
// timeout. cfg, the CLI config they are in, is passed to each client's
// construction (askEntry): no global names it, so a client still built
// after its timeout names cfg as well.
func askDaemons(cfg string, vs []entryVerdict, entries []ApiDetails, cc CliClientConf, timeout time.Duration) {
	done := make(chan struct{})
	for i := range vs {
		go func(i int) {
			vs[i] = askDaemon(cfg, vs[i], entries[i], cc, timeout)
			done <- struct{}{}
		}(i)
	}
	for range vs {
		<-done
	}
}

// pingResult is how an entry's daemon answered a ping (askEntry).
type pingResult struct {
	// how says how it was reached, as whom, how long it has been up and
	// its version; err, one line, why it was not.
	how, err string
	// warn is the warning the client gives when it uses the entry.
	warn string
	// refused: nothing listens at its address. pinMismatch: its
	// certificate is not the one pinned. noClient: no client could be
	// built for it (as the socket of a daemon root alone may use).
	refused, pinMismatch, noClient bool
	// tls: it answered over TLS, with its certificate one of the pins.
	tls bool
}

// askEntry pings e's daemon, as every other command would reach it,
// within timeout: building its client (which may ask the daemon on its
// local admin socket which config it runs) and the ping together. cfg is
// the CLI config e is in, which the fixes of its refusals name.
func askEntry(cfg string, e ApiDetails, cc CliClientConf, timeout time.Duration) pingResult {
	deadline := time.After(timeout)
	type built struct {
		api  *tdns.ApiClient
		warn string
		err  error
		down bool
	}
	bc := make(chan built, 1)
	go func() {
		api, warn, err := newApiClientFor(cfg, e, cc)
		bc <- built{api, warn, err, err != nil && socketDown(e)}
	}()
	var b built
	select {
	case b = <-bc:
	case <-deadline:
		return pingResult{err: fmt.Sprintf("no answer within %s", timeout)}
	}
	switch {
	case b.down:
		return pingResult{err: "nothing listens on its local admin socket; is the daemon running?", refused: true}
	case b.err != nil:
		return pingResult{err: trimEntryLead(oneLine(b.err.Error()), e.Name), noClient: true}
	}
	api, warn := b.api, b.warn
	done := make(chan pingResult, 1)
	go func() {
		pr, err := api.SendPing(1, false)
		if err != nil {
			r := pingResult{err: oneLine(err.Error()), warn: warn}
			switch {
			case strings.Contains(r.err, "connection refused"):
				r.err, r.refused = "connection refused; is the daemon running?", true
			case api.Socket != "" && strings.Contains(r.err, "no such file or directory"):
				// A socket its baseurl names, not there: as socketDown.
				r.err, r.refused = "nothing listens on its local admin socket; is the daemon running?", true
			case strings.Contains(r.err, "which is not one of the"):
				// verifyServerPin: the daemon's certificate is not
				// the one this entry pins. Its fix is askDaemon's,
				// once, not the client's as well.
				r.pinMismatch = true
				r.err, _, _ = strings.Cut(r.err, "; fix: ")
			}
			done <- r
			return
		}
		// How it was reached and as whom, as ping says it.
		s := "(" + pingHow(api, pr) + ")"
		if !pr.BootTime.IsZero() {
			s += ", up " + shortDuration(time.Since(pr.BootTime))
		}
		if pr.Version != "" {
			s += ", " + pr.Version
		}
		tls := api.Socket == "" && strings.HasPrefix(strings.ToLower(api.BaseUrl), "https://")
		done <- pingResult{how: s, warn: warn, tls: tls}
	}()
	select {
	case r := <-done:
		return r
	case <-deadline:
		return pingResult{err: fmt.Sprintf("no answer within %s", timeout), warn: warn}
	}
}

// socketDown says whether nothing listens on the local admin socket of
// e, an entry that reaches its daemon there alone (config-file:, no
// baseurl): no socket, or one that refuses. Not one this user may not
// open: that is another failure.
func socketDown(e ApiDetails) bool {
	if e.BaseURL != "" || !socketCandidate(e) {
		return false
	}
	sock, _ := daemonSocket(e.ConfigFile)
	if sock == "" {
		return false
	}
	c, err := net.DialTimeout("unix", sock, time.Second)
	if err == nil {
		c.Close()
		return false
	}
	return errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, fs.ErrNotExist)
}

// sentence is s ending as a sentence does: with a full stop unless it has
// one, or a question mark.
func sentence(s string) string {
	if strings.HasSuffix(s, ".") || strings.HasSuffix(s, "?") {
		return s
	}
	return s + "."
}

// oneLine is s with its line breaks as spaces.
func oneLine(s string) string {
	return strings.Join(strings.Fields(strings.ReplaceAll(s, "\n", " ")), " ")
}

// trimEntryLead drops the `entry "name" ` an error about the entry name
// starts with: the verdict's line names it already.
func trimEntryLead(s, name string) string {
	return strings.TrimPrefix(s, fmt.Sprintf("entry %q ", name))
}

// checkNameCmd is the config check --name that gives the details of the
// entry name of the CLI config cfg.
func checkNameCmd(cfg, name string) string {
	return cliFor(cfg) + " config check --name " + shellQuote(name)
}

// listVerdict is v's verdict as config list's column shows it: "fail"
// for a failure, in the style of "ok" (Johan, 2026-12-17); config check
// --name says FAILURE.
func listVerdict(v entryVerdict) string {
	if v.failed() {
		return "fail"
	}
	return v.Verdict
}

// printEntryList is config list's output: the verdict on the CLI config
// cfg first, then one line per entry, its verdict last. verbose adds a
// line under each entry: for one that can be used, its API and daemon
// config, and for one that cannot, the config check --name that says why
// and how to fix it. Without verbose, a list with an entry that is not ok
// ends with that command, for any entry. At most 72 columns, but for long
// paths.
func printEntryList(w io.Writer, cfg string, vs []entryVerdict, verbose bool) {
	if len(vs) == 0 {
		fmt.Fprintf(w, "CLI config %s: no apiservers entries. Add one with:\n%s\n", cfg,
			commandLines(ConfigAddHint(cfg)+" <daemon-config.yaml>", 3))
		return
	}
	n, notOK := 0, 0
	nameW, kindW := len("NAME"), len("KIND")
	for _, v := range vs {
		if v.failed() {
			n++
		}
		if v.Verdict != verdictOK {
			notOK++
		}
		nameW, kindW = max(nameW, len(v.Name)), max(kindW, len(v.Kind))
	}
	entries := fmt.Sprintf("%d entr%s", len(vs), plural(len(vs), "y", "ies"))
	if n == 0 {
		fmt.Fprintf(w, "CLI config %s: ok, %s.\n", cfg, entries)
	} else {
		fmt.Fprintf(w, "CLI config %s: %s, %d failure%s.\n", cfg, entries, n, plural(n, "", "s"))
	}
	fmt.Fprintf(w, "\n%-*s  %-*s  %s\n", nameW, "NAME", kindW, "KIND", "VERDICT")
	for _, v := range vs {
		verdict := listVerdict(v)
		if !verbose {
			fmt.Fprintf(w, "%-*s  %-*s  %s\n", nameW, v.Name, kindW, v.Kind, verdict)
			continue
		}
		if v.Verdict != verdictOK {
			verdict += ", for details:"
		}
		fmt.Fprintf(w, "%-*s  %-*s  %s\n", nameW, v.Name, kindW, v.Kind, verdict)
		if v.Verdict != verdictOK {
			fmt.Fprintln(w, commandLines(checkNameCmd(cfg, v.Name), 3))
			continue
		}
		where := "   " + v.API
		// A remote entry's daemon config is on its daemon's host.
		daemonCfg := v.DaemonConfig
		if v.Remote {
			daemonCfg = "remote"
		}
		switch {
		case daemonCfg == "":
		case len(where)+2+len(daemonCfg) <= 72:
			where += "  " + daemonCfg
		default:
			where += "\n   " + daemonCfg
		}
		fmt.Fprintln(w, where)
	}
	if !verbose && notOK > 0 {
		fmt.Fprintf(w, "\nWhy an entry is not ok, and how to fix it:\n%s\n",
			commandLines(cliFor(cfg)+" config check --name <entry>", 3))
	}
}

// printEntryDetails is config check --name's output on the entry of v, in
// the CLI config cfg: its verdict first, then its API, daemon config and
// pins, the command that fixes a failure, and its notes and warnings
// (others). At most 72 columns, but for long paths.
func printEntryDetails(w io.Writer, v entryVerdict, others []string) {
	var first string
	switch {
	case v.Verdict == verdictOK && v.Asked:
		first = v.Name + ": ok " + v.Why
	case v.Verdict == verdictOK:
		first = v.Name + ": ok"
	case v.failed() && !v.Asked:
		first = v.Name + ": FAILURE: " + oneLine(v.Why) + "; it was not asked"
	default:
		first = v.Name + ": " + v.Verdict + ": " + oneLine(v.Why)
	}
	fmt.Fprintln(w, strings.Join(wrapText(sentence(first), 72), "\n"))
	fmt.Fprintf(w, "\n%-16s%s\n", "API:", v.API)
	daemonCfg := v.DaemonConfig
	switch {
	case v.Remote && daemonCfg == "":
		daemonCfg = "none here (remote)"
	case daemonCfg == "":
		daemonCfg = "none"
	}
	fmt.Fprintf(w, "%-16s%s\n", "Daemon config:", daemonCfg)
	if v.Remote && v.ClientCert != "" {
		fmt.Fprintf(w, "%-16s%s\n", "Client:", v.ClientCert)
	}
	if strings.HasPrefix(strings.ToLower(v.API), "https://") {
		pins := fmt.Sprint(v.Pins)
		if v.Verdict == verdictOK && v.Asked && v.TLS {
			pins += ", the daemon's certificate matches"
		}
		fmt.Fprintf(w, "%-16s%s\n", "Pins:", pins)
	}
	if v.Fix != "" {
		fmt.Fprintf(w, "\n%s\n%s\n", v.FixIntro, commandLines(v.Fix, 3))
	}
	for _, n := range v.Notes {
		fmt.Fprintf(w, "\nNote: %s\n", strings.Join(wrapText(n, 66), "\n      "))
	}
	if v.Warning != "" {
		// A warning of more than one line is laid out already, the
		// command that fixes it as commandLines lays one out: kept so.
		warn := strings.Join(wrapText(oneLine(v.Warning), 63), "\n")
		if strings.Contains(v.Warning, "\n") {
			warn = v.Warning
		}
		lines := strings.Split(warn, "\n")
		for i := 1; i < len(lines); i++ {
			if !strings.HasPrefix(lines[i], " ") {
				lines[i] = "         " + lines[i]
			}
		}
		fmt.Fprintf(w, "\nWarning: %s\n", strings.Join(lines, "\n"))
	}
	for _, o := range others {
		fmt.Fprintf(w, "\n%s\n", o)
	}
}
