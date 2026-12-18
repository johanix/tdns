/*
 * Copyright (c) Johan Stenstam, johani@johani.org
 */
package cli

import (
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

// daemonStartFlags are the flags start and restart pass to the daemon of
// ad, a complete local entry (entryIncomplete: it has a config-file: and a
// command:): --config <its config-file:>, then --debug and -v when the CLI
// was given them. With --config the daemon starts on the entry's config,
// never on its compiled-in default, the canonical daemon's: `auth2 daemon
// start` would start a second tdns-auth on the first one's config, and
// then wait in vain for auth2's API.
//
// The CLI's own --config is not passed on. It names the CLI config
// (tdns-cli.yaml), not a daemon's, so it must neither replace the entry's
// config-file: nor follow it.
func daemonStartFlags(cmd *cobra.Command, ad *ApiDetails) []string {
	flags := []string{"--config", ad.ConfigFile}
	root := cmd.Root()
	if f := root.Flag("debug"); f != nil && f.Changed {
		flags = append(flags, "--debug")
	}
	if f := root.Flag("verbose"); f != nil && f.Changed {
		flags = append(flags, "-v")
	}
	return flags
}

// daemonCommandLine is how to start the daemon: the binary and its arguments.
// command is the entry's command:, the only thing start and restart run
// (Johan, 2026-12-17), split as a shell splits a command line, so that it
// may carry arguments, as in
// "/usr/local/libexec/tdns-auth --config /etc/tdns-enc/tdns-auth.yaml".
// flags (daemonStartFlags) follow its own options, before a "--" in it: after
// "--" an option is an argument to the daemon. A --config in both is passed
// once when the two name the same file, and refused when they do not: the
// daemon would start on the one while the entry waits for the other. So is a
// command: naming two different config files (the daemon takes the last), and
// one with a one-dash -config, which the daemons (pflag) do not take: the new
// daemon would exit at once. All of it is decided before anything is
// stopped. A command that is all blanks gives an empty binary, which start
// and restart refuse (daemonBinaryProblem).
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

// unreadConfig is configFileProblem's refusal of a config file that does
// not read or load, with why it does not: config check, run by someone who
// may not read a daemon's config, tells that apart (fs.ErrPermission).
type unreadConfig struct {
	error
	cause error
}

func (u unreadConfig) Unwrap() error { return u.cause }

// configServiceBinary is the service.binary of the daemon config file path,
// the program that runs it (Johan, 2026-12-17), read as the daemons read
// their configs (tdns.ReadDaemonConfigView): as YAML whatever its extension
// (signer.conf, a file with none), with its include: files, so that one
// set in an include: counts; "" when it has none. An include: that cannot
// be read is an error, as it is for the daemon, with the cause kept
// (fs.ErrPermission for config check). path is read as given, the
// --config the daemon gets, as configFileProblem reads it: a cleaned path
// is another file when a symlinked directory comes before a "..".
func configServiceBinary(path string) (string, error) {
	v, err := tdns.ReadDaemonConfigView(path, false)
	if err != nil {
		return "", err
	}
	return v.Service.Binary, nil
}

// commandProgramFix is the fix for an entry whose command:'s program
// cannot run: start and restart run nothing else (daemonBinaryProblem).
const commandProgramFix = "Fix: install the daemon there, or correct the entry's command:\n" +
	"(and service.binary in its daemon config)."

// programProblem is why bin, the program of the command: of the entry
// named entry, cannot start its daemon, without a fix, or "": it names
// none (a command: of blanks), it does not exist, or it is not an
// executable file. Printed after "Error: ", wrapped at 72.
func programProblem(entry, bin string) string {
	if bin == "" {
		return textAfter("Error: ", fmt.Sprintf("entry %q cannot start its daemon: its command: names no program.", entry))
	}
	if p := programPathProblem(bin); p != "" {
		return fmt.Sprintf("%s\n   %s\n%s.", textAfter("Error: ", fmt.Sprintf("entry %q cannot start its daemon: the program of its command:", entry)), bin, p)
	}
	return ""
}

// programPathProblem is what keeps bin, the program of a command:, from
// being the one start runs: a path that is not absolute (start would look
// for a bare name in $PATH, and this check in the current directory, and
// either depends on where it runs), or binaryProblem's. "" when nothing
// does.
func programPathProblem(bin string) string {
	if !filepath.IsAbs(bin) {
		return "is not an absolute path"
	}
	return binaryProblem(bin)
}

// samePrograms says whether a and b, two program paths, open one file:
// each stat'ed as given, so a symlink followed by ".." is followed as the
// system follows it. When either cannot be stat'ed, their resolved paths
// are compared instead.
func samePrograms(a, b string) bool {
	fa, ea := os.Stat(a)
	fb, eb := os.Stat(b)
	if ea == nil && eb == nil {
		return os.SameFile(fa, fb)
	}
	return resolvedPath(a) == resolvedPath(b)
}

// daemonBinaryProblem is programProblem with its fix, or nil. start and
// restart ask it before anything is stopped or started: a restart that
// stops the daemon and then has nothing to start leaves it down. Only the
// entry's command: runs: no role's binary, no program picked by the name
// of the config file and no common.command stands in for it (Johan,
// 2026-12-17: "Stuff should be explicit").
func daemonBinaryProblem(entry, bin string) error {
	if p := programProblem(entry, bin); p != "" {
		return errors.New(p + "\n" + commandProgramFix)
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

// configFileProblem is why the daemon of the entry named entry cannot start
// on the config file its arguments name (args, as daemonCommandLine gave
// them: config-file:, or the --config of command:): it does not exist, or
// cannot be read, or is a directory, or does not load as the daemon loads
// it (tdns.ReadDaemonConfigView), with its include: files: one of them is
// gone, or cannot be read, or its service:, apiserver: or listeners: block
// holds a value the daemon would not decode, or it has a key the daemon
// refuses as moved; or it has no top-level log: block the daemon takes
// (tdns.CheckLogConf). nil when they name none (the daemon's own default)
// or when it loads. start and restart ask it before anything is stopped or
// started, as daemonBinaryProblem: a restart that stops the daemon and
// starts another on a config that is gone leaves it down. A file this user
// may not read, an include: too, is an unreadConfig with its cause, for
// config check.
func configFileProblem(entry string, args []string) error {
	cfg, ok := configArg(args)
	if !ok {
		return nil
	}
	lead := fmt.Sprintf("entry %q cannot start its daemon: its config file\n   %s\n", entry, cfg)
	f, err := os.Open(cfg)
	if err == nil {
		var fi os.FileInfo
		fi, err = f.Stat()
		f.Close()
		if err == nil && fi.IsDir() {
			err = errors.New("is a directory")
		}
	}
	if err == nil {
		// cfg as the daemon gets it: a cleaned path is another file
		// when a symlinked directory comes before a "..".
		_, lerr := tdns.ReadDaemonConfigView(cfg, false)
		var pe *fs.PathError
		switch {
		case lerr == nil:
			// The daemon sets up its logging first, from the main
			// file's own top-level log: block, before it reads any
			// include: file: a log: block in one is not there to it.
			_, lerr = tdns.CheckLogConf(cfg)
			if lerr == nil {
				return nil
			}
			if errors.As(lerr, &pe) {
				err = lerr
				break
			}
			return unreadConfig{fmt.Errorf("%s%s\n%s\nFix: correct the config file.", lead,
				strings.Join(wrapText("does not set up the daemon's logging (from its own top-level log: block, read before any include: file):", 72), "\n"),
				strings.Join(wrapDaemonError(lerr.Error()), "\n")), lerr}
		case errors.As(lerr, &pe) && pe.Path != cfg:
			// An include: file (or one it includes).
			return unreadConfig{fmt.Errorf("%sincludes\n   %s\nwhich %s.\n%s", lead, pe.Path, pathProblem(lerr),
				strings.Join(wrapText("Fix: put the included file back, or correct the include: in the config file.", 72), "\n")), lerr}
		case errors.As(lerr, &pe):
			err = lerr
		default:
			// Its YAML, or an include: entry, or a merge, or a key the
			// daemon refuses as moved: the daemon's own words.
			return unreadConfig{fmt.Errorf("%sdoes not load as the daemon loads it:\n%s\nFix: correct the config file.", lead, strings.Join(wrapDaemonError(lerr.Error()), "\n")), lerr}
		}
	}
	return unreadConfig{fmt.Errorf("%s%s.\n%s", lead, pathProblem(err),
		strings.Join(wrapText("Fix: put the file back, or correct config-file: (or the --config of command:) in the entry.", 72), "\n")), err}
}

// wrapDaemonError is the daemon's error text s as configFileProblem prints
// it: every line wrapped at 72, its indent kept, and a list item's ("- ")
// further lines under its text.
func wrapDaemonError(s string) []string {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		t := strings.TrimLeft(l, " ")
		if t == "" {
			out = append(out, "")
			continue
		}
		indent := l[:len(l)-len(t)]
		hang := indent
		if strings.HasPrefix(t, "- ") {
			hang += "  "
		}
		for i, w := range wrapText(t, 72-len(hang)) {
			if i == 0 {
				out = append(out, indent+w)
			} else {
				out = append(out, hang+w)
			}
		}
	}
	return out
}

// pathProblem is why a file did not open or read, for configFileProblem:
// "does not exist", "cannot be read (permission denied)", and so on.
func pathProblem(err error) string {
	var pe *fs.PathError
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return "does not exist"
	case errors.Is(err, fs.ErrPermission):
		return "cannot be read (permission denied)"
	case errors.As(err, &pe):
		return "cannot be read: " + pe.Err.Error()
	}
	return err.Error()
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
	// Nor for a remote entry: its daemon is on another host.
	if ForceTCP || ad == nil || ad.Remote {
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

// lifecycleCommandEntry is lifecycleEntry for daemon start and restart:
// role's entry, refused before anything is asked, stopped or started when
// its daemon is on another host (a remote entry), or when it is incomplete
// (entryIncomplete): start and restart run the entry's command:, on its
// config-file:, and nothing else (Johan, 2026-12-17). An entry with no
// command: gets the refusal every command gives an incomplete entry, which
// says to add its command: (incompleteAdvice).
func lifecycleCommandEntry(role string) *ApiDetails {
	ad := lifecycleEntry(role)
	if err := needDaemonHost(ad); err != nil {
		fatalf("%v", err)
	}
	if err := entryIncomplete(*ad); err != nil {
		fatalf("%v", incompleteRefusal(runCliConfig(), *ad, err))
	}
	return ad
}

// reportRunning says that start leaves the daemon alone, as StartDaemon
// says it of a daemon that answers status with resp.
func reportRunning(resp tdns.CommandResponse) {
	if resp.Status == "ok" {
		fmt.Printf("Daemon is already running. No change needed.\n")
		return
	}
	fmt.Printf("Daemon already running, but status is strange. Status: %v. Message: %v\n",
		resp.Status, resp.Msg)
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
		Long: `Start the tdns-` + role + ` daemon: the entry's command:, with --config
<its config-file:>. Nothing else is run: an entry with no command: is
incomplete, and refused; add its command: to it, in place, and it keeps
its name and pins. If the daemon is already running, this is a no-op.`,
		Run: func(cmd *cobra.Command, args []string) {
			maxwait := viper.GetInt("cli.maxwait")
			if maxwait < MaxWait {
				maxwait = MaxWait
			}

			// The role's entry, or GetApiClient's refusal: no entry, no
			// communication (lifecycleEntry). A remote entry's daemon is
			// started on its own host, and an incomplete entry is
			// refused: it is the entry's command: that runs
			// (lifecycleCommandEntry).
			ad := lifecycleCommandEntry(role)

			// Flags to pass to the daemon: --config <the entry's
			// config-file:>, --debug, -v.
			daemonFlags := daemonStartFlags(cmd, ad)
			api := lifecycleClient(role, ad)
			// command: may carry arguments of its own, --config among them.
			daemonBinary, daemonArgs := mustDaemonCommandLine(ad.Command, daemonFlags)
			// A daemon that answers is left alone, whatever its entry
			// says about the binary and the config file: they are
			// checked only when nothing runs there, for a start that
			// will start a process. This status ask decides, and
			// StartDaemon (which asks again, and starts a process when
			// nothing answers) is reached only once the checks pass: a
			// daemon that exits between the two asks is never followed
			// by an unchecked start. Any other failure is not one a
			// binary would fix: said as StartDaemon says it, and
			// nothing is started.
			_, resp, serr := api.UpdateDaemon(tdns.CommandPost{Command: "status"}, false)
			switch {
			case serr == nil:
				reportRunning(resp)
				return
			case !tdns.DaemonNotRunning(serr):
				fmt.Printf("StartDaemon: Error: there is some other problem: %v\n", serr)
				os.Exit(1)
			}
			err := daemonBinaryProblem(ad.Name, daemonBinary)
			if err == nil {
				err = configFileProblem(ad.Name, daemonArgs)
			}
			if err != nil {
				fmt.Printf("Error: %v\n", err)
				os.Exit(1)
			}

			api.StartDaemon(maxwait, tdns.Globals.Slurp, daemonBinary, daemonArgs)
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
		Long: `Stop the daemon, then start it again as daemon start does: the
entry's command:, with --config <its config-file:>. What the start needs
is checked before the stop, so that a refusal leaves the running daemon
alone.`,
		Run: func(cmd *cobra.Command, args []string) {
			// The role's entry, or GetApiClient's refusal, before the stop:
			// no entry, no communication (lifecycleEntry). A remote
			// entry's daemon is restarted on its own host: from here the
			// stop would leave it down. An incomplete entry is refused
			// too: it has nothing to start again (lifecycleCommandEntry).
			ad := lifecycleCommandEntry(role)
			api := lifecycleClient(role, ad)

			// The command line as for start, worked out before the stop,
			// so that a refusal leaves the running daemon alone: the
			// entry's command:, which may carry arguments of its own,
			// --config among them, and the flags.
			daemonBinary, daemonArgs := mustDaemonCommandLine(ad.Command, daemonStartFlags(cmd, ad))
			// And a program that can start the daemon again, the new one
			// too with --update, on a config it can read: else the stop
			// would leave it down.
			problem := daemonBinaryProblem(ad.Name, daemonBinary)
			if problem == nil {
				problem = configFileProblem(ad.Name, daemonArgs)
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
				// It sent no pid (an older daemon), or it did not answer
				// (it may still be winding down from an earlier stop):
				// when it is done is not known, so give it time, as before.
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
