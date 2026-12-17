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
	if err := instanceConfigRefusal(ad); err != nil {
		return nil, err
	}
	if ad != nil && ad.ConfigFile != "" {
		return append([]string{"--config", ad.ConfigFile}, daemonFlagsFrom(cmd, false)...), nil
	}
	return extractDaemonFlags(cmd), nil
}

// instanceConfigRefusal is daemonStartFlags's refusal of the entry ad, an
// instance (auth2) with no config-file:, or nil. A role's own entry (auth,
// as config update --rename writes it, role: and all) starts on the role's
// default config, as it did without role:. config check gives the same
// refusal (launchWarnings).
func instanceConfigRefusal(ad *ApiDetails) error {
	if ad == nil || ad.ConfigFile != "" || ad.Role == "" || roleEntryOf(*ad, builtinRoles()) != "" {
		return nil
	}
	return fmt.Errorf("apiservers entry %q has no config-file:, so its daemon would start on the "+
		"canonical daemon's config. Add config-file: <its daemon config> to the entry", ad.Name)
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
//     entry, runs tdns-signer (roleLaunch). A path, not a command line:
//     it is quoted as one word (shellQuote), blanks and all;
//   - common, the CLI config's common.command: deprecated, since it is one
//     command for every role (an imr restart would start tdns-auth), and
//     only reached for a role whose record names no binary.
//
// So an entry as config add writes it, with no command:, starts its daemon
// on a host laid out as the packages lay it out; command: is for another
// layout. Whatever is chosen, start and restart check it before anything is
// stopped or started (daemonBinaryProblem). err is a refusal, also before
// anything is stopped: the config is another role's, or which program runs
// it cannot be told (roleLaunch). start still leaves a daemon that answers
// alone, as it starts nothing; restart refuses before the stop.
func launchCommandWith(ad *ApiDetails, common string) (command, from string, err error) {
	if ad == nil {
		return common, "common.command", nil
	}
	if ad.Command != "" {
		return ad.Command, "its command:", nil
	}
	if role := entryRole(*ad); role != "" {
		if bin := roleBinary(role); bin != "" {
			path, from, err := roleLaunch(ad, role, bin)
			if err != nil {
				return "", "", err
			}
			return shellQuote(path), from, nil
		}
	}
	return common, "common.command", nil
}

// roleLaunch is launchCommandWith's choice for the entry ad, of role, with
// no command:, as a path: bin, the role's binary, unless the entry's
// config file is another program's. That would start the wrong daemon:
// tdns-signer is tdns-auth built as a second binary, and an auth instance
// of it run as tdns-auth has tdns-auth's process name (which tdns-auth's
// rc script stops) and tdns-auth's algorithms.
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
//     Unless, for a name, config add files the config under the entry's
//     role all the same (configRole): by its service.name (TDNS-AUTH in
//     west-tdns-agent.yaml under auth), or by tdns-imr's shape (an
//     imrengine: block, no service: block, in west-tdns-auth.yaml under
//     imr). Then it runs bin. Not when the config cannot be read: the
//     name decides.
//   - A name of no program: its service.name, an instance's suffix
//     allowed (programInServiceName). One of the role's AltBinaries
//     (TDNS-SIGNER, or TDNS-SIGNER-WEST, in signer.yaml) is refused: a
//     service.name is evidence, not proof, so no binary is picked by
//     it. A config that cannot be read is refused too: which program
//     runs it cannot be told. Read as YAML, whatever its extension, with
//     its include: files, as the daemons read it (configServiceName).
func roleLaunch(ad *ApiDetails, role, bin string) (path, from string, err error) {
	own, def := filepath.Base(bin), "the "+role+roleDefaultSuffix
	if ad.ConfigFile == "" {
		return bin, def, nil
	}
	progs := launchPrograms(role, own)
	if p, exact, ok := programNamed(daemonName(ad.ConfigFile), progs); ok {
		switch {
		case p.role != role:
			refusal := wrongRoleRefusal(ad, fmt.Sprintf("is named for %s, a daemon of the %s role, but the entry's role is %s.",
				p.name, p.role, role), p.role)
			filed, rerr := configRole(ad.ConfigFile)
			switch {
			case rerr != nil:
				return "", "", unreadConfig{refusal, rerr}
			case filed == role:
				return bin, def, nil
			}
			return "", "", refusal
		case !p.alt:
			return bin, def, nil
		case exact:
			return filepath.Join(filepath.Dir(bin), p.name), fromConfigName, nil
		}
		return "", "", programRefusal(ad, fmt.Sprintf("has %s in its name, but only a config named %s (or %s) picks that program; the %s role's binary is %s.",
			p.name, p.name+filepath.Ext(ad.ConfigFile), p.name+"2"+filepath.Ext(ad.ConfigFile), role, own), p.name, bin)
	}
	name, rerr := configServiceName(ad.ConfigFile)
	if rerr != nil {
		return "", "", unreadConfig{configRefusal(ad, fmt.Sprintf("cannot be read (%s), and with no program in its name, only its service.name could tell which binary runs it.",
			readProblem(rerr)), "correct config-file:, or set command: <path to the binary> in the entry."), rerr}
	}
	p, ok := programInServiceName(name, progs)
	switch {
	case !ok || p.role == role && !p.alt:
		return bin, def, nil
	case p.role != role:
		return "", "", wrongRoleRefusal(ad, fmt.Sprintf("has service.name %s: it is %s's config, a daemon of the %s role, but the entry's role is %s.",
			name, p.name, p.role, role), p.role)
	}
	return "", "", programRefusal(ad, fmt.Sprintf("has service.name %s: it is %s's config, and the %s role's binary is %s.",
		name, p.name, role, own), p.name, bin)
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

// programInServiceName is the program of progs that name, a config's
// service.name, is named for, case folded: as programNamed has it, or
// with an instance's suffix after a separator (TDNS-SIGNER-WEST,
// TDNS-AUTH2-WEST, WEST-TDNS-SIGNER-2). That is, its name anywhere in
// name, with neither a letter nor a digit before it, and after it
// nothing, or digits, then a character that is neither. The longest
// name wins. A file's name keeps programNamed's rule: only its own name
// picks one of a role's AltBinaries, and a service.name picks none.
func programInServiceName(name string, progs []launchProgram) (p launchProgram, ok bool) {
	s := strings.ToLower(name)
	for _, q := range progs {
		n := strings.ToLower(q.name)
		if n == "" || ok && len(n) <= len(p.name) {
			continue
		}
		for i := 0; i+len(n) <= len(s); i++ {
			if s[i:i+len(n)] != n || i > 0 && isAlnum(s[i-1]) {
				continue
			}
			rest := strings.TrimLeft(s[i+len(n):], "0123456789")
			if rest == "" || !isAlnum(rest[0]) {
				p, ok = q, true
				break
			}
		}
	}
	return p, ok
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
func configRefusal(ad *ApiDetails, why, fix string) launchRefusal {
	head := fmt.Sprintf("entry %q cannot start its daemon: its config file\n   %s\n%s", ad.Name, ad.ConfigFile,
		strings.Join(wrapText(why, 72), "\n"))
	return launchRefusal{error: errors.New(head + "\n" + strings.Join(wrapText("Fix: "+fix, 72), "\n")), head: head}
}

// wrongRoleRefusal is configRefusal for a config of a daemon of another
// role, role.
func wrongRoleRefusal(ad *ApiDetails, why, role string) launchRefusal {
	r := configRefusal(ad, why, otherRoleFix(role))
	r.role = role
	return r
}

// programRefusal is configRefusal for a config of program, one of the
// role's other programs; bin is the role's binary, next to which
// roleLaunch looks for program.
func programRefusal(ad *ApiDetails, why, program, bin string) launchRefusal {
	r := configRefusal(ad, why, "set command: <path to "+program+"> in the entry.")
	r.program, r.path = program, filepath.Join(filepath.Dir(bin), program)
	return r
}

// launchRefusal is a refusal of roleLaunch: the text start and restart
// print, and what config add needs to give its own fix instead
// (addLaunchRefusal): head, the text less its Fix: line; the role the
// config is a daemon of, for a config of another role's; else the
// program that runs it, and path, where roleLaunch would run it from.
// Neither for a config that could not be read.
type launchRefusal struct {
	error
	head, role, program, path string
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
// read as the daemons read their configs (readDaemonConfig): as YAML
// whatever its extension (signer.conf, signer.yaml.bak, a file with none),
// with its include: files, so that a service.name set in one counts; ""
// when it has none. An include: that cannot be read is an error, as it is
// for the daemon, with the cause kept (fs.ErrPermission for config check).
// path is read as given, the --config the daemon gets, as
// configFileProblem reads it: a cleaned path is another file when a
// symlinked directory comes before a "..".
func configServiceName(path string) (string, error) {
	v, err := readDaemonConfig(path)
	if err != nil {
		return "", err
	}
	return v.GetString("service.name"), nil
}

// configRole is the role config add files the daemon config file path
// under, read as configServiceName reads it, path as given:
// detectDaemonRole on its service.name and its shape, as ReadDaemonApi
// asks it, so that config add and daemon start make one decision. "" when
// config add refuses it. err is why it could not be read.
func configRole(path string) (string, error) {
	v, err := readDaemonConfig(path)
	if err != nil {
		return "", err
	}
	role, _, derr := detectDaemonRole(v.GetString("service.name"), v.IsSet("service"), v.IsSet("imrengine"), path)
	if derr != nil {
		return "", nil
	}
	return role, nil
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

// configFileProblem is why the daemon of the entry named entry cannot start
// on the config file its arguments name (args, as daemonCommandLine gave
// them: config-file:, or the --config of command:): it does not exist, or
// cannot be read, or is a directory, or does not load as the daemon loads
// it (readDaemonConfig), with its include: files: one of them is gone, or
// cannot be read; or it has no top-level log: block the daemon takes
// (tdns.CheckLogConf). nil when they name none (the daemon's own default)
// or when it loads. start and restart ask it before anything is stopped or
// started, as daemonBinaryProblem: a restart that stops the daemon and
// starts another on a config that is gone leaves it down, whichever
// binary the config's name picked. A file this user may not read, an
// include: too, is an unreadConfig with its cause, for config check.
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
		_, lerr := readDaemonConfig(cfg)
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
			// The daemon's words, every line wrapped at 72, its
			// indent kept.
			var why []string
			for _, l := range strings.Split(lerr.Error(), "\n") {
				t := strings.TrimLeft(l, " ")
				if t == "" {
					why = append(why, "")
					continue
				}
				for _, w := range wrapText(t, 72-(len(l)-len(t))) {
					why = append(why, l[:len(l)-len(t)]+w)
				}
			}
			return unreadConfig{fmt.Errorf("%s%s\n%s\nFix: correct the config file.", lead,
				strings.Join(wrapText("does not set up the daemon's logging (from its own top-level log: block, read before any include: file):", 72), "\n"),
				strings.Join(why, "\n")), lerr}
		case errors.As(lerr, &pe) && pe.Path != cfg:
			// An include: file (or one it includes).
			return unreadConfig{fmt.Errorf("%sincludes\n   %s\nwhich %s.\n%s", lead, pe.Path, pathProblem(lerr),
				strings.Join(wrapText("Fix: put the included file back, or correct the include: in the config file.", 72), "\n")), lerr}
		case errors.As(lerr, &pe):
			err = lerr
		default:
			// Its YAML, or an include: entry, or a merge: the daemon's
			// own words, wrapped at 72 but for its indented lines (the
			// YAML context it shows).
			var why []string
			for _, l := range strings.Split(lerr.Error(), "\n") {
				if l == "" || strings.HasPrefix(l, " ") {
					why = append(why, l)
					continue
				}
				why = append(why, wrapText(l, 72)...)
			}
			return unreadConfig{fmt.Errorf("%sdoes not load as the daemon loads it:\n%s\nFix: correct the config file.", lead, strings.Join(why, "\n")), lerr}
		}
	}
	return unreadConfig{fmt.Errorf("%s%s.\n%s", lead, pathProblem(err),
		strings.Join(wrapText("Fix: put the file back, or correct config-file: (or the --config of command:) in the entry.", 72), "\n")), err}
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

// commonCommandUnused is the warning for the entry ad, whose daemon
// launchCommandWith starts with command, from from, when the CLI config's
// common.command (common) is set and is not that command: ad has no
// command:, and its role's binary (or the program its config file is
// named for) comes before the deprecated common.command, one command for
// every role (an imr restart would start tdns-auth). Before the roles had
// binaries common.command started every entry's daemon, so after an
// upgrade such an entry runs another command, without common.command's
// arguments: said, never silent. The fix, if the entry needs what
// common.command ran, is common.command, arguments and all, in that
// entry's own command:; else common.command goes. nil when there is
// nothing to say.
func commonCommandUnused(ad *ApiDetails, common, command, from string) error {
	if common == "" || ad == nil || ad.Command != "" || from == "common.command" || sameCommandLine(common, command) {
		return nil
	}
	bin := command
	if w, err := splitCommandLine(command); err == nil && len(w) > 0 {
		bin = w[0]
	}
	lead := fmt.Sprintf("entry %q does not start with common.command; daemon start and restart run", ad.Name)
	rest := fmt.Sprintf("(from %s), which comes before the deprecated common.command, one command for every role. "+
		"If this entry needs what common.command ran, move it, arguments and all, to its command:; "+
		"otherwise remove common.command.", from)
	return fmt.Errorf("%s\n   %s\n%s", textAfter("Warning: ", lead), bin, strings.Join(wrapText(rest, 72), "\n"))
}

// sameCommandLine says whether the command lines a and b run the same
// binary (resolvedPath) with the same arguments.
func sameCommandLine(a, b string) bool {
	wa, erra := splitCommandLine(a)
	wb, errb := splitCommandLine(b)
	if erra != nil || errb != nil || len(wa) == 0 || len(wa) != len(wb) {
		return false
	}
	return resolvedPath(wa[0]) == resolvedPath(wb[0]) && slices.Equal(wa[1:], wb[1:])
}

// warnCommonCommandUnused prints commonCommandUnused's warning for the
// entry ad, if any, as start and restart give it: before they check or
// start anything.
func warnCommonCommandUnused(ad *ApiDetails, command, from string) {
	if w := commonCommandUnused(ad, viper.GetString("common.command"), command, from); w != nil {
		fmt.Printf("Warning: %v\n", w)
	}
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

// mustDaemonStartFlags is daemonStartFlags, exiting on its refusal.
func mustDaemonStartFlags(cmd *cobra.Command, ad *ApiDetails) []string {
	flags, err := daemonStartFlags(cmd, ad)
	if err != nil {
		fmt.Printf("Error: %v\n", err)
		os.Exit(1)
	}
	return flags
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
		Long:  `Start the tdns-` + role + ` daemon. If it was already running, then this is a no-op.`,
		Run: func(cmd *cobra.Command, args []string) {
			maxwait := viper.GetInt("cli.maxwait")
			if maxwait < MaxWait {
				maxwait = MaxWait
			}

			// The role's entry, or GetApiClient's refusal: no entry, no
			// communication (lifecycleEntry). A remote entry's daemon is
			// started on its own host.
			ad := lifecycleEntry(role)
			if err := needDaemonHost(ad); err != nil {
				fatalf("%v", err)
			}

			// Flags to pass to the daemon: --config <the entry's config-file:>
			// (or the CLI's --config, for a canonical entry without one),
			// --debug, -v.
			daemonFlags := mustDaemonStartFlags(cmd, ad)
			api := lifecycleClient(role, ad)
			daemonCommand, from, err := launchCommand(ad)
			if err != nil {
				// Which program runs the config cannot be told, or it
				// is another role's (roleLaunch). A daemon that answers
				// is left alone all the same: nothing is started, so
				// no program is picked. A status ask that fails for
				// another reason than nothing running there is said,
				// as below. Else the refusal, and nothing is started
				// with another command in its place.
				_, resp, serr := api.UpdateDaemon(tdns.CommandPost{Command: "status"}, false)
				switch {
				case serr == nil:
					reportRunning(resp)
					return
				case !tdns.DaemonNotRunning(serr):
					fmt.Printf("StartDaemon: Error: there is some other problem: %v\n", serr)
					os.Exit(1)
				}
				fmt.Printf("Error: %v\n", err)
				os.Exit(1)
			}
			warnCommonCommandUnused(ad, daemonCommand, from)
			// command: may carry arguments of its own, --config among them.
			daemonBinary, daemonArgs := mustDaemonCommandLine(daemonCommand, daemonFlags)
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
			err = daemonBinaryProblem(ad.Name, ad, from, daemonBinary)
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
		Run: func(cmd *cobra.Command, args []string) {
			// The role's entry, or GetApiClient's refusal, before the stop:
			// no entry, no communication (lifecycleEntry). A remote
			// entry's daemon is restarted on its own host: from here the
			// stop would leave it down.
			ad := lifecycleEntry(role)
			if err := needDaemonHost(ad); err != nil {
				fatalf("%v", err)
			}
			api := lifecycleClient(role, ad)

			// The flags as for start, worked out before the stop, so that a
			// refusal (a named instance with no config-file:) leaves the
			// running daemon alone.
			daemonFlags := mustDaemonStartFlags(cmd, ad)
			// The command line too: command:, else the role's binary, else
			// common.command (launchCommand); command: may carry arguments
			// of its own, --config among them.
			daemonCommand, from, problem := launchCommand(ad)
			if problem == nil {
				warnCommonCommandUnused(ad, daemonCommand, from)
			}
			daemonBinary, daemonArgs := mustDaemonCommandLine(daemonCommand, daemonFlags)
			// And a binary that can start the daemon again, the new one
			// too with --update, on a config it can read: else the stop
			// would leave it down.
			if problem == nil {
				problem = daemonBinaryProblem(ad.Name, ad, from, daemonBinary)
			}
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
