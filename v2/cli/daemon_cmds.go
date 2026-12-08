/*
 * Copyright (c) Johan Stenstam, johani@johani.org
 */
package cli

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/johanix/tdns/v2"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

var newapi bool

const timelayout = "2006-01-02 15:04:05"

var ServerName string = "PLACEHOLDER"

var updateBinary bool
var clearLogFile string

// MaxWait bound by --maxwait on "daemon start".
var MaxWait int

// extractDaemonFlags collects flags from the CLI command that should be
// passed through to the daemon when it starts (e.g., --config, --debug, -v)
func extractDaemonFlags(cmd *cobra.Command) []string {
	return daemonFlagsFrom(cmd, true)
}

// daemonFlagsFrom is extractDaemonFlags, with the root --config passed on
// only when withConfig is set.
func daemonFlagsFrom(cmd *cobra.Command, withConfig bool) []string {
	var flags []string

	// Walk up to root command to collect all flags
	root := cmd.Root()

	// Check for --config flag
	if configFlag := root.Flag("config"); withConfig && configFlag != nil && configFlag.Changed {
		flags = append(flags, "--config", configFlag.Value.String())
	}

	// Check for --debug flag
	if debugFlag := root.Flag("debug"); debugFlag != nil && debugFlag.Changed {
		flags = append(flags, "--debug")
	}

	// Check for -v/--verbose flag
	if verboseFlag := root.Flag("verbose"); verboseFlag != nil && verboseFlag.Changed {
		flags = append(flags, "-v")
	}

	return flags
}

// daemonStartFlags is extractDaemonFlags for starting the daemon behind ad:
// when ad has a config-file:, the daemon is started with --config
// <config-file:>. Without it the daemon reads its compiled-in default, which
// is the canonical daemon's file: `auth2 daemon start` would start a second
// tdns-auth on the first one's config, and then wait in vain for auth2's API.
//
// The CLI's own --config is then not passed on. It names the CLI config
// (tdns-cli.yaml), not a daemon's, so it must neither replace the entry's
// config-file: nor follow it.
//
// A named instance (an entry with a role:) with no config-file: is refused:
// its daemon would read the compiled-in default, the canonical daemon's
// config, and the CLI's --config is the CLI's. Neither is the instance's, so
// there is nothing right to start it with. A canonical entry with no
// config-file: gets the flags as before, the CLI's --config included.
func daemonStartFlags(cmd *cobra.Command, ad *ApiDetails) ([]string, error) {
	switch {
	case ad != nil && ad.ConfigFile != "":
		return append([]string{"--config", ad.ConfigFile}, daemonFlagsFrom(cmd, false)...), nil
	case ad != nil && ad.Role != "" && roleEntryOf(*ad, builtinRoles()) == "":
		// An instance (auth2). A role's own entry (auth, as config update
		// --rename writes it, role: and all) starts on the role's default
		// config, as it did without role:.
		return nil, fmt.Errorf("apiservers entry %q has no config-file:, so its daemon would start on the "+
			"canonical daemon's config. Add config-file: <its daemon config> to the entry", ad.Name)
	}
	return extractDaemonFlags(cmd), nil
}

// daemonCommandLine is how to start the daemon: the binary and its arguments.
// command is the launch command (launchCommand), split as a shell
// splits a command line, so that it may carry arguments, as in
// "/usr/local/libexec/tdns-auth --config /etc/tdns-enc/tdns-auth.yaml".
// flags (daemonStartFlags) follow its own options, before a "--" in it: after
// "--" an option is an argument to the daemon. A --config in both is passed
// once when the two name the same file, and refused when they do not: the
// daemon would start on the one while the entry waits for the other. So is a
// command: naming two different config files (the daemon takes the last), and
// one with a one-dash -config, which the daemons (pflag) do not take: the new
// daemon would exit at once. All of it is decided before anything is stopped. An empty command gives an
// empty binary, which start and restart refuse (daemonBinaryProblem).
func daemonCommandLine(command string, flags []string) (string, []string, error) {
	words, err := splitCommandLine(command)
	if err != nil {
		return "", nil, fmt.Errorf("command: %q: %v", command, err)
	}
	if len(words) == 0 {
		return "", flags, nil
	}
	bin, own := words[0], words[1:]
	opts, rest := own, []string(nil)
	if i := slices.Index(own, "--"); i >= 0 {
		opts, rest = own[:i], own[i:]
	}
	for _, a := range opts {
		if a == "-config" || strings.HasPrefix(a, "-config=") {
			return "", nil, fmt.Errorf("command: has %s with one dash; the daemons take --config (two dashes)", a)
		}
	}
	if cmdCfgs := configArgs(opts); len(cmdCfgs) > 0 {
		for _, c := range cmdCfgs[1:] {
			if resolvedPath(c) != resolvedPath(cmdCfgs[0]) {
				return "", nil, fmt.Errorf("command: names two config files, %s and %s; the daemon would start on the last. Keep one", cmdCfgs[0], c)
			}
		}
		if flagCfg, ok := configArg(flags); ok {
			if resolvedPath(cmdCfgs[0]) != resolvedPath(flagCfg) {
				return "", nil, fmt.Errorf("command: starts the daemon with --config %s, but its entry's config file is %s; make them the same (or take --config out of command:)",
					cmdCfgs[0], flagCfg)
			}
			flags = withoutConfigArg(flags)
		}
	}
	args := append(append([]string(nil), opts...), flags...)
	return bin, append(args, rest...), nil
}

// configArgs are the values of the --config arguments in args, in order, up
// to a "--": --config x and --config=x, the forms pflag takes (the daemons
// parse their flags with it; a one-dash -config is refused before this).
func configArgs(args []string) []string {
	var out []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--":
			return out
		case a == "--config" && i+1 < len(args):
			out = append(out, args[i+1])
			i++
		case strings.HasPrefix(a, "--config="):
			out = append(out, strings.TrimPrefix(a, "--config="))
		}
	}
	return out
}

// configArg is the value of the first --config argument in args (configArgs).
func configArg(args []string) (string, bool) {
	if c := configArgs(args); len(c) > 0 {
		return c[0], true
	}
	return "", false
}

// withoutConfigArg is args without its --config argument.
func withoutConfigArg(args []string) []string {
	var out []string
	for i := 0; i < len(args); i++ {
		switch {
		case args[i] == "--config" && i+1 < len(args):
			i++
		case strings.HasPrefix(args[i], "--config="):
		default:
			out = append(out, args[i])
		}
	}
	return out
}

// splitCommandLine splits s into words as a POSIX shell does, without
// expanding anything: blanks separate words; single quotes keep everything
// up to the next one; double quotes keep everything but \" and \\, which a
// backslash escapes; outside quotes a backslash escapes the next character.
func splitCommandLine(s string) ([]string, error) {
	var words []string
	var cur strings.Builder
	inWord := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == ' ' || c == '\t' || c == '\n':
			if inWord {
				words = append(words, cur.String())
				cur.Reset()
				inWord = false
			}
		case c == '\'':
			j := strings.IndexByte(s[i+1:], '\'')
			if j < 0 {
				return nil, errors.New("a single quote is not closed")
			}
			cur.WriteString(s[i+1 : i+1+j])
			i += j + 1
			inWord = true
		case c == '"':
			i++
			for ; i < len(s) && s[i] != '"'; i++ {
				if s[i] == '\\' && i+1 < len(s) && (s[i+1] == '"' || s[i+1] == '\\') {
					i++
				}
				cur.WriteByte(s[i])
			}
			if i >= len(s) {
				return nil, errors.New("a double quote is not closed")
			}
			inWord = true
		case c == '\\':
			if i+1 < len(s) {
				i++
				cur.WriteByte(s[i])
			}
			inWord = true
		default:
			cur.WriteByte(c)
			inWord = true
		}
	}
	if inWord {
		words = append(words, cur.String())
	}
	return words, nil
}

// mustDaemonCommandLine is daemonCommandLine, exiting on its refusal: before
// anything is stopped or started.
func mustDaemonCommandLine(command string, flags []string) (string, []string) {
	bin, args, err := daemonCommandLine(command, flags)
	if err != nil {
		fmt.Printf("Error: %v\n", err)
		os.Exit(1)
	}
	return bin, args
}

// launchCommand is the command that starts the daemon of the entry ad, and
// where it comes from, for a refusal (launchCommandWith), common.command
// taken from the CLI config this run read.
func launchCommand(ad *ApiDetails) (command, from string, err error) {
	return launchCommandWith(ad, viper.GetString("common.command"))
}

// launchCommandWith is the command that starts the daemon of the entry ad,
// and where it comes from, for a refusal. In order:
//
//   - the entry's command:, which may carry arguments;
//   - the binary of its role's daemon record (RoleDaemon.Binary), where
//     make install and the package put it: an instance (auth2, role: auth)
//     runs its role's, with its own --config. Unless its config file is
//     named for one of the role's other programs (RoleDaemon.AltBinaries):
//     tdns-signer.yaml, as config add --role auth writes the signer's
//     entry, runs tdns-signer (roleLaunch);
//   - common, the CLI config's common.command: deprecated, since it is one
//     command for every role (an imr restart would start tdns-auth), and
//     only reached for a role whose record names no binary.
//
// So an entry as config add writes it, with no command:, starts its daemon
// on a host laid out as the packages lay it out; command: is for another
// layout. Whatever is chosen, start and restart check it before anything is
// stopped or started (daemonBinaryProblem). err is a refusal, also before
// anything is stopped: the config is another role's, or which program runs
// it cannot be told (roleLaunch).
func launchCommandWith(ad *ApiDetails, common string) (command, from string, err error) {
	if ad == nil {
		return common, "common.command", nil
	}
	if ad.Command != "" {
		return ad.Command, "its command:", nil
	}
	if role := entryRole(*ad); role != "" {
		if bin := roleBinary(role); bin != "" {
			return roleLaunch(ad, role, bin)
		}
	}
	return common, "common.command", nil
}

// roleLaunch is launchCommandWith's choice for the entry ad, of role, with
// no command:: bin, the role's binary, unless the entry's config file is
// another program's. That would start the wrong daemon: tdns-signer is
// tdns-auth built as a second binary, and an auth instance of it run as
// tdns-auth has tdns-auth's process name (which tdns-auth's rc script
// stops) and tdns-auth's algorithms.
//
// Only the programs the tool knows count (launchPrograms): the role's
// binary and its AltBinaries, and those of the other roles it drives. Any
// other name, tdns-west.yaml as much as west.yaml, is the role's own: an
// operator's name for an instance, as config add takes it.
//
//   - The config file's name, less its extension, is a program's, trailing
//     digits allowed, as a daemon's default config is named after its
//     binary: the role's own (tdns-auth2.yaml) runs bin, and one of its
//     AltBinaries (tdns-signer.yaml) runs that, from bin's directory
//     (/usr/local/libexec/tdns-signer).
//   - Its name ends in a program's after a separator: the role's own
//     (sec-tdns-auth.yaml) runs bin; one of its AltBinaries
//     (west-tdns-signer.yaml) is refused, since only the program's own
//     name picks it.
//   - Its name or, for a name of no program, its service.name names
//     another role's program (tdns-imr.yaml, or TDNS-IMR in west.yaml
//     under auth): a refusal. The entry is filed under the wrong role.
//   - A name of no program: its service.name. One of the role's
//     AltBinaries (TDNS-SIGNER in signer.yaml) is refused: a service.name
//     is evidence, not proof, so no binary is picked by it. A config that
//     cannot be read is refused too: which program runs it cannot be
//     told. Read as YAML, whatever its extension, as the daemons read it.
func roleLaunch(ad *ApiDetails, role, bin string) (command, from string, err error) {
	own, def := filepath.Base(bin), "the "+role+roleDefaultSuffix
	if ad.ConfigFile == "" {
		return bin, def, nil
	}
	progs := launchPrograms(role, own)
	if p, exact, ok := programNamed(daemonName(ad.ConfigFile), progs); ok {
		switch {
		case p.role != role:
			return "", "", configRefusal(ad, fmt.Sprintf("is named for %s, a daemon of the %s role, but the entry's role is %s.",
				p.name, p.role, role), otherRoleFix(p.role))
		case !p.alt:
			return bin, def, nil
		case exact:
			return filepath.Join(filepath.Dir(bin), p.name), fromConfigName, nil
		}
		return "", "", configRefusal(ad, fmt.Sprintf("has %s in its name, but only a config named %s (or %s) picks that program; the %s role's binary is %s.",
			p.name, p.name+filepath.Ext(ad.ConfigFile), p.name+"2"+filepath.Ext(ad.ConfigFile), role, own),
			"set command: <path to "+p.name+"> in the entry.")
	}
	name, rerr := configServiceName(ad.ConfigFile)
	if rerr != nil {
		return "", "", unreadConfig{configRefusal(ad, fmt.Sprintf("cannot be read (%s), and with no program in its name, only its service.name could tell which binary runs it.",
			readProblem(rerr)), "correct config-file:, or set command: <path to the binary> in the entry."), rerr}
	}
	p, _, ok := programNamed(name, progs)
	switch {
	case !ok || p.role == role && !p.alt:
		return bin, def, nil
	case p.role != role:
		return "", "", configRefusal(ad, fmt.Sprintf("has service.name %s: it is %s's config, a daemon of the %s role, but the entry's role is %s.",
			name, p.name, p.role, role), otherRoleFix(p.role))
	}
	return "", "", configRefusal(ad, fmt.Sprintf("has service.name %s: it is %s's config, and the %s role's binary is %s.",
		name, p.name, role, own), "set command: <path to "+p.name+"> in the entry.")
}

// fromConfigName is the from of launchCommandWith for the program the
// entry's config file is named for (roleLaunch).
const fromConfigName = "the name of its config file"

// launchProgram is a program roleLaunch knows by name: the base name of
// its binary, the role whose daemon it runs, and whether it is one of
// that role's AltBinaries rather than its own.
type launchProgram struct {
	name, role string
	alt        bool
}

// launchPrograms are the programs roleLaunch knows for an entry of role,
// whose binary's base name is own: own and role's AltBinaries, and the
// binaries and AltBinaries of every other role the tool drives, by base
// name. A role the tool does not drive is not its business: tdns-mpcli's
// signer role knows nothing of tdns's tdns-signer. The first role to name
// a program keeps it, role first.
func launchPrograms(role, own string) []launchProgram {
	var out []launchProgram
	add := func(p launchProgram) {
		if p.name != "" && !slices.ContainsFunc(out, func(q launchProgram) bool { return q.name == p.name }) {
			out = append(out, p)
		}
	}
	add(launchProgram{name: own, role: role})
	for _, r := range append([]string{role}, roleDaemonOrder...) {
		d, ok := roleDaemons[r]
		if !ok || r != role && !drives(r) {
			continue
		}
		if d.Binary != "" {
			add(launchProgram{name: filepath.Base(d.Binary), role: r})
		}
		for _, a := range d.AltBinaries {
			add(launchProgram{name: a, role: r, alt: true})
		}
	}
	return out
}

// programNamed is the program of progs that s, a config file's name less
// its extension or a service.name, is named for, case folded: exact when
// s is its name, with trailing digits allowed (tdns-signer2), else s ends
// in its name after a character that is neither a letter nor a digit
// (west-tdns-signer, but not mytdns-signer). The longest name wins. ok is
// false when s names none.
func programNamed(s string, progs []launchProgram) (p launchProgram, exact, ok bool) {
	s = strings.ToLower(s)
	bare := strings.TrimRight(s, "0123456789")
	for _, q := range progs {
		n := strings.ToLower(q.name)
		isExact := s == n || bare == n
		isTail := false
		for _, t := range []string{s, bare} {
			if i := len(t) - len(n); i > 0 && t[i:] == n && !isAlnum(t[i-1]) {
				isTail = true
			}
		}
		if (isExact || isTail) && (!ok || len(n) > len(p.name)) {
			p, exact, ok = q, isExact, true
		}
	}
	return p, exact, ok
}

// isAlnum says whether c is an ASCII letter or digit.
func isAlnum(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}

// otherRoleFix is the fix for an entry whose config is a daemon of
// another role's (roleLaunch).
func otherRoleFix(role string) string {
	return "set role: " + role + " in the entry, or command: <path to the binary>."
}

// configRefusal is a refusal of roleLaunch for the entry ad: its config
// file on a line of its own, then why and the fix, wrapped at 72.
func configRefusal(ad *ApiDetails, why, fix string) error {
	return fmt.Errorf("entry %q cannot start its daemon: its config file\n   %s\n%s\n%s", ad.Name, ad.ConfigFile,
		strings.Join(wrapText(why, 72), "\n"), strings.Join(wrapText("Fix: "+fix, 72), "\n"))
}

// unreadConfig is roleLaunch's refusal of an entry whose config file it
// had to read and could not, with why it could not: config check, run by
// someone who may not read a daemon's config, tells that apart.
type unreadConfig struct {
	error
	cause error
}

func (u unreadConfig) Unwrap() error { return u.cause }

// readProblem is why a config file did not read, for a refusal.
func readProblem(err error) string {
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return "it does not exist"
	case errors.Is(err, fs.ErrPermission):
		return "permission denied"
	}
	return err.Error()
}

// configServiceName is the service.name of the daemon config file path,
// read as YAML whatever its extension, as the daemons read their configs
// (signer.conf, signer.yaml.bak, a file with none); "" when it has none.
func configServiceName(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	v := viper.New()
	v.SetConfigType("yaml")
	if err := v.ReadConfig(bytes.NewReader(data)); err != nil {
		return "", err
	}
	return v.GetString("service.name"), nil
}

// roleDefaultSuffix ends the from of launchCommandWith for a role's
// binary: "the auth role's default".
const roleDefaultSuffix = " role's default"

// launchFix is how to give an entry whose launch command came from from
// (launchCommandWith) a daemon binary it can start: command: in the entry,
// or for the role's default binary, or the program its config file is
// named for, the daemon installed there.
func launchFix(from string) string {
	if strings.HasSuffix(from, roleDefaultSuffix) || from == fromConfigName {
		return "Fix: install the daemon there, or set command: <path to the\nbinary> in the entry."
	}
	return "Fix: set command: <path to the binary> in the entry."
}

// daemonBinaryProblem is why bin, the daemon binary of the entry named entry
// (ad, nil when the CLI config has none) as launchCommand gave it from from,
// cannot start the daemon, or nil: there is none, it does not exist, or it
// is not an executable file. start and restart ask it before anything is
// stopped or started: a restart that stops the daemon and then has nothing
// to start leaves it down.
func daemonBinaryProblem(entry string, ad *ApiDetails, from, bin string) error {
	lead := fmt.Sprintf("entry %q cannot start its daemon", entry)
	if ad == nil {
		lead = fmt.Sprintf("cannot start the daemon of %q", entry)
	}
	switch p := binaryProblem(bin); {
	case bin == "" && ad == nil:
		return fmt.Errorf("%s: there is no such\nentry and no common.command.\n"+
			"Fix: add the entry, with command: <path to the binary>.", lead)
	case bin == "":
		// No command:, and a role whose record names no binary (or no
		// role at all), and no common.command.
		return fmt.Errorf("%s: it has no\ncommand:, and neither its role nor common.command names a\nbinary.\n%s",
			lead, launchFix(from))
	case p != "":
		return fmt.Errorf("%s: the binary\n   %s\n(from %s) %s.\n%s", lead, bin, from, p, launchFix(from))
	}
	return nil
}

// binaryProblem is what keeps path from being run: "" when nothing does.
func binaryProblem(path string) string {
	fi, err := os.Stat(path)
	var pe *fs.PathError
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return "does not exist"
	case errors.As(err, &pe):
		return "cannot be checked: " + pe.Err.Error()
	case err != nil:
		return "cannot be checked: " + err.Error()
	case !fi.Mode().IsRegular() || fi.Mode().Perm()&0o111 == 0:
		return "is not an executable file"
	}
	return ""
}

// updateProblem is why restart --update cannot install the new binary
// over dst, the daemon binary: the new one, $TMPDIR/<the binary's name>,
// is not there or not an executable file. Asked before the stop, as
// daemonBinaryProblem is (which has checked dst).
func updateProblem(dst string) error {
	src := filepath.Join(os.TempDir(), filepath.Base(dst))
	if p := binaryProblem(src); p != "" {
		return fmt.Errorf("--update: the new binary\n   %s\n%s.", src, p)
	}
	return nil
}

// restartOldDaemonWait is how long restart gives a daemon that sent no pid
// in its stop reply (an older one) to wind down. A variable for the tests.
var restartOldDaemonWait = 4 * time.Second

// lifecycleEntry is role's apiservers entry, the one daemon start, stop
// and restart act on. Without it they stop here, before anything is
// stopped or started, with GetApiClient's refusal (roleEntry), the one
// every command that talks to role's daemon gives: an unknown role, an
// entry under its old name, or no entry and the config add that makes
// one. No entry, no communication: no default daemon config's socket
// stands in for a missing entry, and no other role's entry (auth) for an
// unknown role.
func lifecycleEntry(role string) *ApiDetails {
	ad, err := roleEntry(role)
	if err != nil {
		dieOn(err)
	}
	return ad
}

// lifecycleClient is the client daemon start, stop and restart use for
// role's entry ad (lifecycleEntry). They ask the daemon whether it runs,
// and need no API beyond that: starting needs only the command. So it is
// the entry's client when that can be built, else the daemon's local admin
// socket from its config, which is not there until the daemon runs (start
// then starts it, stop has nothing to stop). With neither, the entry's own
// refusal.
func lifecycleClient(role string, ad *ApiDetails) *tdns.ApiClient {
	api, err := GetApiClient(role, false)
	if err == nil {
		return api
	}
	sc, err := lifecycleSocketClient(role, ad, err)
	if err != nil {
		dieOn(err)
	}
	return sc
}

// lifecycleSocketClient is lifecycleClient's fallback when the entry ad has
// no client (err says why): its daemon's local admin socket, or err. Never
// with --tcp, which means no socket, and never without an entry (ad nil):
// no entry, no communication.
func lifecycleSocketClient(role string, ad *ApiDetails, err error) (*tdns.ApiClient, error) {
	if ForceTCP || ad == nil {
		return nil, err
	}
	cfg := ad.ConfigFile
	// Only this host's daemon: an entry with a TCP address on another host
	// that its daemon config does not list may be that host's daemon (as in
	// usableDaemonSocket).
	if ad.BaseURL != "" && !isUnixURL(ad.BaseURL) {
		path := cfg
		if path == "" {
			def, derr := defaultCfgFileForRole(role)
			if derr != nil {
				return nil, derr
			}
			path = def
		}
		_, listen := daemonSocket(path)
		if hp := hostPort(ad.BaseURL); !listedAddress(listen, hp) && !onThisHost(hp) {
			return nil, err
		}
	}
	if sc, serr := daemonSocketClient(role, cfg); serr == nil {
		return sc, nil
	}
	return nil, err
}

// mustDaemonStartFlags is daemonStartFlags, exiting on its refusal.
func mustDaemonStartFlags(cmd *cobra.Command, ad *ApiDetails) []string {
	flags, err := daemonStartFlags(cmd, ad)
	if err != nil {
		fmt.Printf("Error: %v\n", err)
		os.Exit(1)
	}
	return flags
}

// NewDaemonCmd returns a fresh "daemon" command tree bound to the given
// role. Each attachment point (auth, agent, imr, scanner in tdns-cli;
// signer, combiner, agent in mpcli; plus root "server") gets its own
// *cobra.Command. Like every command that talks to role's daemon, start,
// stop and restart need role's entry, and a role with no RegisterRole is
// an error (lifecycleEntry).
func NewDaemonCmd(role string) *cobra.Command {
	c := &cobra.Command{
		Use:   "daemon",
		Short: "Only useful via sub-commands",
	}

	status := &cobra.Command{
		Use:   "status",
		Short: "Query for the status of the management daemon",
		Long:  `Query for the status of the management daemon`,
		Run: func(cmd *cobra.Command, args []string) {
			api, _ := GetApiClient(role, true)
			_, resp, _ := api.UpdateDaemon(tdns.CommandPost{Command: "status"}, true)
			for _, w := range resp.Warnings {
				fmt.Println(w)
			}
			fmt.Printf("Status: %s Message: %s\n", resp.Status, resp.Msg)
		},
	}

	reload := &cobra.Command{
		Use:   "reload",
		Short: "Reload config from file",
		Long: `Reload config from file (the assumption is that something in the config has changed).
Right now this doesn't do much, but later on various services will be able to restart.`,
		Run: func(cmd *cobra.Command, args []string) {
			api, _ := GetApiClient(role, true)
			_, resp, _ := api.UpdateDaemon(tdns.CommandPost{Command: "reload"}, true)
			fmt.Printf("Reload: %s Message: %s\n", resp.Status, resp.Msg)
		},
	}

	start := &cobra.Command{
		Use:   "start",
		Short: "Start the tdns-" + role + " daemon",
		Long:  `Start the tdns-` + role + ` daemon. If it was already running, then this is a no-op.`,
		Run: func(cmd *cobra.Command, args []string) {
			maxwait := viper.GetInt("cli.maxwait")
			if maxwait < MaxWait {
				maxwait = MaxWait
			}

			// The role's entry, or GetApiClient's refusal: no entry, no
			// communication (lifecycleEntry).
			ad := lifecycleEntry(role)

			// Flags to pass to the daemon: --config <the entry's config-file:>
			// (or the CLI's --config, for a canonical entry without one),
			// --debug, -v.
			daemonFlags := mustDaemonStartFlags(cmd, ad)
			daemonCommand, from, err := launchCommand(ad)
			if err != nil {
				fmt.Printf("Error: %v\n", err)
				os.Exit(1)
			}
			// command: may carry arguments of its own, --config among them.
			daemonBinary, daemonArgs := mustDaemonCommandLine(daemonCommand, daemonFlags)
			if err := daemonBinaryProblem(ad.Name, ad, from, daemonBinary); err != nil {
				fmt.Printf("Error: %v\n", err)
				os.Exit(1)
			}

			lifecycleClient(role, ad).StartDaemon(maxwait, tdns.Globals.Slurp, daemonBinary, daemonArgs)
		},
	}
	start.Flags().BoolVarP(&tdns.Globals.Slurp, "slurp", "", false,
		"Slurp stdout/stderr for errors (debug tool only)")
	start.Flags().IntVarP(&MaxWait, "maxwait", "W", 5,
		"Max seconds to wait until declaring start to have failed")

	stop := &cobra.Command{
		Use:   "stop",
		Short: "Stop the management daemon",
		Long:  `Stop the management daemon. If it was not running, then this is a no-op.`,
		Run: func(cmd *cobra.Command, args []string) {
			if err := lifecycleClient(role, lifecycleEntry(role)).StopDaemon(); err != nil {
				os.Exit(1)
			}
		},
	}

	restart := &cobra.Command{
		Use:   "restart",
		Short: "Stop and then start the management daemon",
		Run: func(cmd *cobra.Command, args []string) {
			// The role's entry, or GetApiClient's refusal, before the stop:
			// no entry, no communication (lifecycleEntry).
			ad := lifecycleEntry(role)
			api := lifecycleClient(role, ad)

			// The flags as for start, worked out before the stop, so that a
			// refusal (a named instance with no config-file:) leaves the
			// running daemon alone.
			daemonFlags := mustDaemonStartFlags(cmd, ad)
			// The command line too: command:, else the role's binary, else
			// common.command (launchCommand); command: may carry arguments
			// of its own, --config among them.
			daemonCommand, from, problem := launchCommand(ad)
			daemonBinary, daemonArgs := mustDaemonCommandLine(daemonCommand, daemonFlags)
			// And a binary that can start the daemon again, the new one
			// too with --update: else the stop would leave it down.
			if problem == nil {
				problem = daemonBinaryProblem(ad.Name, ad, from, daemonBinary)
			}
			if problem == nil && updateBinary {
				problem = updateProblem(daemonBinary)
			}
			if problem != nil {
				fmt.Printf("Error: %v\nNothing was stopped.\n", problem)
				os.Exit(1)
			}

			// A daemon that refused to stop (a 403: stop needs admin) is
			// still running; starting another would only fail, so stop here.
			// So with one that is still shutting down: never two at once.
			gone, err := api.StopDaemonWait()
			if err != nil {
				var still tdns.DaemonStillRunning
				if errors.As(err, &still) {
					fmt.Printf("Not starting another %s while pid %d runs.\n", still.App, still.Pid)
				}
				os.Exit(1)
			}
			if !gone {
				// It sent no pid (an older daemon): when it is done is not
				// known, so give it time, as before.
				time.Sleep(restartOldDaemonWait)
			}

			if clearLogFile != "" {
				if f, err := os.OpenFile(clearLogFile, os.O_WRONLY|os.O_TRUNC, 0); err != nil {
					fmt.Printf("Warning: could not truncate log file %q: %v\n", clearLogFile, err)
				} else {
					f.Close()
					fmt.Printf("Log file truncated: %s\n", clearLogFile)
				}
			}

			maxwait := viper.GetInt("cli.maxwait")
			if maxwait < MaxWait {
				maxwait = MaxWait
			}

			if updateBinary {
				dstbin := daemonBinary
				srcbin := filepath.Join(os.TempDir(), filepath.Base(dstbin))
				dstat, err := os.Stat(dstbin)
				if err != nil {
					fmt.Printf("Error from stat(dst: %q): %v\n", dstbin, err)
					os.Exit(1)
				}
				if tdns.Globals.Debug {
					fmt.Printf("ModTime(%s): %v\n", dstbin, dstat.ModTime())
				}

				sstat, err := os.Stat(srcbin)
				if err != nil {
					fmt.Printf("Error from stat(src: %q): %v\n", srcbin, err)
					os.Exit(1)
				}
				if tdns.Globals.Debug {
					fmt.Printf("ModTime(%s): %v\n", srcbin, sstat.ModTime())
				}

				if sstat.ModTime().After(dstat.ModTime()) {
					fmt.Printf("%s is newer than %s. Will update installed binary.\n",
						srcbin, dstbin)
					n, err := tdns.CopyFile(srcbin, dstbin)
					if err != nil {
						fmt.Printf("Error copying %s to %s: %v\n", srcbin, dstbin, err)
						os.Exit(1)
					}
					fmt.Printf("Successfully copied %s to %s (%d bytes)\n", srcbin, dstbin, n)
				} else {
					fmt.Printf("%s is not newer than %s. No update.\n", srcbin, dstbin)
				}
			}

			api.StartDaemon(maxwait, false, daemonBinary, daemonArgs) // no slurping on restart
		},
	}
	restart.Flags().BoolVarP(&updateBinary, "update", "", false,
		"Install a newer $TMPDIR/<binary> over the daemon binary before starting")
	restart.Flags().StringVarP(&clearLogFile, "clear", "", "",
		"Truncate the specified log file before starting")

	apiCmd := &cobra.Command{
		Use:   "api",
		Short: "request an API summary from the tdns-" + role + " daemon",
		Long: `The daemon api command queries tdns-` + role + ` for the provided API
and prints that out in a (hopefully) comprehensible fashion.`,
		Run: func(cmd *cobra.Command, args []string) {
			api, _ := GetApiClient(role, true)
			if len(args) != 0 {
				log.Fatal("api must have no arguments")
			}
			api.ShowApi()
		},
	}

	c.AddCommand(status, reload, start, stop, restart, apiCmd)
	return c
}
