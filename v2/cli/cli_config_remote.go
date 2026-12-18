/*
 * Copyright (c) Johan Stenstam, johani@johani.org
 *
 * `tdns-cli config remote prep|create|add`: an apiservers: entry for a
 * daemon on another host (design 2026-12-16, CLI remote entries). prep
 * runs on the CLI host and makes its remote-op pair, create runs on the
 * daemon's host and has the daemon enrol that pair's pin, and add runs on
 * the CLI host again and writes the entry once one request over TLS works.
 * Each prints the next command, complete; only public data crosses.
 */
package cli

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	tdns "github.com/johanix/tdns/v2"
)

// remoteOpName is the remote client's name: in its certificate, and in the
// daemon's access file unless config remote create --user names another
// (Johan, 2026-12-17: "simple and descriptive").
const remoteOpName = "remote-op"

// remoteOpPaths is this host's remote-op pair: next to the operator's own
// pair (DefaultClientCertPaths), in /etc/tdns/certs for root and in
// ~/.config/tdns/certs for anyone else. A second identity, so that a host
// that runs daemons of its own and reaches remote ones keeps the two apart.
func remoteOpPaths() (cert, key string) {
	c, _ := DefaultClientCertPaths()
	dir := filepath.Dir(c)
	return filepath.Join(dir, remoteOpName+".crt"), filepath.Join(dir, remoteOpName+".key")
}

// remotePrepCmd is the config remote prep that starts a remote entry. With
// no --config: prep reads no CLI config, and the commands it leads to run
// on another host first.
func remotePrepCmd() string {
	return toolCmd() + " config remote prep"
}

func newConfigRemoteCmd() *cobra.Command {
	c := &cobra.Command{
		Use:   "remote",
		Short: "Make an entry for a daemon on another host: prep, create, add",
		Long: strings.Join(wrapText("An entry for a daemon on another host, in three steps. Each prints the next command, complete, to paste on the other host; only public data crosses: this host's client pin one way, the daemon's address and pins the other.", 72), "\n") + `

  On the CLI host:
     ` + toolCmd() + ` config remote prep
  On the daemon's host, as root:
     ` + toolCmd() + ` config remote create <daemon-config.yaml> --pin P
  On the CLI host:
     ` + toolCmd() + ` config remote add --role R --baseurl URL --pin S

` + strings.Join(wrapText("The entry has remote: true, its role:, baseurl: and pins:, and a client: block that names the remote-op pair prep made. It has neither config-file: nor command:. The commands that need the daemon's host (daemon start and restart, the client commands, and those that read the daemon's config) refuse it; the others go over TCP.", 72), "\n"),
	}
	c.AddCommand(newRemotePrepCmd(), newRemoteCreateCmd(), newRemoteAddCmd())
	return c
}

// ---------------------------------------------------------------- remote prep

func newRemotePrepCmd() *cobra.Command {
	var alg string
	cert, key := remoteOpPaths()
	c := &cobra.Command{
		Use:   "prep",
		Short: "Make this host's remote client pair (once) and print the command for the daemon's host",
		Long: strings.Join(wrapText("Makes this host's remote client pair, "+filepath.Base(cert)+" and "+filepath.Base(key)+", next to your own client pair: in "+filepath.Dir(rootClientCert)+" for root, in ~/.config/tdns/certs for anyone else. It is client init's pair with another name: ECDSA P-384 unless --algorithm names another. An existing pair is never replaced: its pin is printed again, so prep runs once for every remote daemon. It writes nothing else.", 72), "\n") + `

` + strings.Join(wrapText("Then it prints the config remote create to run as root on the daemon's host, with this pair's pin. The daemon config there stays a placeholder: only that host knows its path.", 72), "\n"),
		Args: cobra.NoArgs,
		Run: func(cmd *cobra.Command, args []string) {
			cert, key := remoteOpPaths()
			pin, made, err := ensureClientCert(cert, key, remoteOpName, tdns.CertAlgorithm(alg))
			if err != nil {
				fatalf("%v", err)
			}
			printRemotePrep(os.Stdout, cert, key, pin, made)
		},
	}
	c.Flags().StringVar(&alg, "algorithm", string(defaultClientCertAlg), "key algorithm of a new pair: "+tdns.CertAlgorithmList(" | "))
	return c
}

// printRemotePrep says what prep did with the pair cert, key (made, or
// there already), its pin, and the command to run on the daemon's host.
func printRemotePrep(w io.Writer, cert, key, pin string, made bool) {
	line := func(lead, path string) {
		if len(lead)+1+len(path) <= 72 {
			fmt.Fprintf(w, "%s %s\n", lead, path)
		} else {
			fmt.Fprintf(w, "%s\n   %s\n", lead, path)
		}
	}
	if made {
		line("Created your remote client certificate:", cert)
		line("Its key (mode 0600):", key)
	} else {
		line("Your remote client certificate:", cert)
	}
	fmt.Fprintf(w, "Pin: %s\n\nOn the daemon's host, as root, run:\n%s\n", pin,
		commandLines(toolCmd()+" config remote create "+daemonConfigPlaceholder+" --pin "+shellQuote(pin), 3))
}

// -------------------------------------------------------------- remote create

func newRemoteCreateCmd() *cobra.Command {
	var o RemoteCreateOptions
	c := &cobra.Command{
		Use:   "create <daemon-config.yaml> --pin P [--user U] [--host H] [--role R]",
		Short: "Have a running daemon enrol a remote client's pin, and print the add for the CLI host",
		Long: strings.Join(wrapText("Run it as root on the daemon's host, with the daemon running: it asks the daemon over its local admin socket, as config add does. The daemon adds the pin (the one config remote prep printed) to its access file as remote-op, or --user, read-write. A pin that is there already, under any name, is used as it is.", 72), "\n") + `

` + strings.Join(wrapText("The role, the API address and the server pins come from the daemon config and the running daemon. The daemon must listen on an API address that is not loopback. When it listens on a wildcard address (0.0.0.0, ::) or on several, --host names the one the CLI host reaches it by: an address, or a name for one. A name that another client has with another pin is refused, with the first free remote-op-<n>.", 72), "\n") + `

` + strings.Join(wrapText("Then it prints the config remote add to run on the CLI host. It writes no CLI config here.", 72), "\n"),
		Args: cobra.ExactArgs(1),
		Run: func(cmd *cobra.Command, args []string) {
			o.DaemonConfig, o.CliConfig = args[0], cliConfigPath(cmd)
			res, err := CreateRemoteClient(o)
			if err != nil {
				fatalf("%v", err)
			}
			printRemoteCreate(os.Stdout, res)
		},
	}
	c.Flags().StringVar(&o.Pin, "pin", "", "the remote client's pin, as config remote prep printed it")
	c.Flags().StringVar(&o.User, "user", "", "the client's name in the daemon's access file (default: "+remoteOpName+")")
	c.Flags().StringVar(&o.Host, "host", "", "the address or name the CLI host reaches the daemon by")
	c.Flags().StringVar(&o.Role, "role", "", "daemon type: "+orList(toolRoles())+" (default: detect from the daemon config)")
	return c
}

// RemoteCreateOptions is the input to CreateRemoteClient.
type RemoteCreateOptions struct {
	// CliConfig is the CLI config of this run, named in the commands to run
	// here again; it is not read.
	CliConfig string
	// DaemonConfig is the daemon's config file.
	DaemonConfig string
	// Pin is the remote client's pin.
	Pin string
	// User is the client's name in the access file; "" is remote-op.
	User string
	// Host is the address or name the CLI host reaches the daemon by.
	Host string
	// Role is the daemon's role, when the daemon config does not say.
	Role string
}

// RemoteCreateResult is what CreateRemoteClient did.
type RemoteCreateResult struct {
	// User is the client's name in the access file, Role its role there,
	// File the access file.
	User, Role, File string
	// Reused: the pin was there already, as User.
	Reused bool
	// DaemonRole is the daemon's role (auth, imr, ...), BaseURL its API as
	// the CLI host reaches it, and Pins the pins of its API certificate.
	DaemonRole string
	BaseURL    string
	Pins       []string
	Notes      []string
}

// CreateRemoteClient has the running daemon of o.DaemonConfig enrol the
// remote client's pin o.Pin (design 2026-12-16 section 3.2): over its
// local admin socket, as remote-op or o.User, read-write, unless the pin
// is there already. Everything that can refuse is checked before the
// daemon is asked to change anything: the flags, an API address outside
// loopback (and --host where that is not one), the daemon running, its
// access file, and the client's name.
func CreateRemoteClient(o RemoteCreateOptions) (*RemoteCreateResult, error) {
	const cmd = "config remote create"
	if err := validPin(o.Pin); err != nil {
		retry := o
		retry.Pin = "<pin>"
		return nil, errors.New(textAfter("Error: ", fmt.Sprintf("--pin: %v. It is the pin config remote prep printed on the CLI host:", err)) +
			"\n" + commandLines(retryCreate(retry, o.User), 3))
	}
	user := o.User
	if user == "" {
		user = remoteOpName
	}
	if err := tdns.CheckAccessClientName(user); err != nil {
		return nil, fmt.Errorf("--user: %v", err)
	}
	if roles := toolRoles(); o.Role != "" && !slices.Contains(roles, o.Role) {
		return nil, fmt.Errorf("--role: %s is none of %s", o.Role, orList(roles))
	}
	info, err := ReadDaemonApi(o.DaemonConfig, o.Role)
	if err != nil {
		return nil, err
	}
	if info.MainOnly != "" {
		// Its main file alone may name another access file and socket
		// than the daemon uses: nothing is enrolled (as config add).
		return nil, errors.New(textAfter("Error: ", fmt.Sprintf(
			"%s does not read with its include: files (%s), so what the daemon runs is not known; nothing was enrolled. Fix the include, and run this again:",
			info.ConfigFile, info.MainOnly)) + "\n" + commandLines(retryCreate(o, o.User), 3))
	}
	if err := needSocket(info, cmd); err != nil {
		return nil, err
	}
	res := &RemoteCreateResult{DaemonRole: info.Role, Notes: append([]string(nil), info.Warnings...)}
	if res.BaseURL, err = remoteAddress(info, o); err != nil {
		return nil, err
	}
	retry := retryCreate(o, o.User)
	sock, list, running, err := askAccess(info, cmd)
	switch {
	case err != nil:
		return nil, err
	case !running:
		return nil, errors.New(textAfter("Error: ", fmt.Sprintf("the daemon of %s is not running: its local admin socket %s does not answer. Start it, then run this again:",
			info.ConfigFile, info.Socket)) + "\n" + commandLines(retry, 3))
	}
	if err := daemonReady(info, list, res.BaseURL, true, cliFor(o.CliConfig), retry); err != nil {
		return nil, err
	}
	res.File, res.Pins = list.File, list.ServerPins
	if res.File == "" {
		res.File = info.AccessFile
	}
	if c := enrolledAs(list.Clients, o.Pin); c != nil {
		if c.Disabled {
			enable := cliFor(o.CliConfig) + " " + info.Role + " client enable " + shellQuote(c.Name) + " --daemon-config " + shellQuote(info.ConfigFile)
			return nil, fmt.Errorf("%s\n%s\n%s", textAfter("Error: ", fmt.Sprintf("the pin is in the daemon's access file as %q, but disabled; nothing was changed. Enable it, then run this again:", c.Name)),
				commandLines(enable, 3), commandLines(retry, 3))
		}
		res.User, res.Role, res.Reused = c.Name, c.Role, true
		return res, nil
	}
	if list.WriteProblem != "" {
		return nil, fmt.Errorf("%s\n%s", list.WriteProblem, fixThenRetry(list, cliFor(o.CliConfig), info.Role, retry))
	}
	if clientNamed(list.Clients, user) != nil {
		return nil, nameTaken(user, res.File, "Nothing was changed.", retry,
			func(n string) string { return retryCreate(o, n) }, list.Clients)
	}
	ans, err := accessOver(sock, tdns.AccessPost{Command: "add", Name: user, Pin: o.Pin,
		Role: "read-write", Comment: ToolName + " " + cmd})
	switch {
	case err != nil:
		// The daemon may have added it and lost the answer.
		return nil, fmt.Errorf("%v\nNo answer that the daemon added the pin. Run this again,\nwhich takes a pin added as it is:\n%s", err, commandLines(retry, 3))
	case ans.Error:
		return nil, fmt.Errorf("the daemon did not add the pin:\n%s\nOnce that is fixed, run this again:\n%s", ans.ErrorMsg, commandLines(retry, 3))
	}
	if len(ans.ServerPins) > 0 {
		res.Pins = ans.ServerPins
	}
	res.User, res.Role = user, "read-write"
	return res, nil
}

// retryCreate is o's config remote create as a command line, with --user
// user when user is set: a refusal gives it to run again. A placeholder
// (<pin>, <address or name>) stands as it is, for the operator to fill in.
func retryCreate(o RemoteCreateOptions, user string) string {
	c := cliFor(o.CliConfig) + " config remote create " + shellQuote(o.DaemonConfig) + " --pin " + quoteOrPlaceholder(o.Pin)
	if o.Host != "" {
		c += " --host " + quoteOrPlaceholder(o.Host)
	}
	if o.Role != "" {
		c += " --role " + shellQuote(o.Role)
	}
	if user != "" {
		c += " --user " + shellQuote(user)
	}
	return c
}

// quoteOrPlaceholder is shellQuote(s), but a placeholder (<pin>) as it
// stands: the operator replaces it.
func quoteOrPlaceholder(s string) string {
	if strings.HasPrefix(s, "<") && strings.HasSuffix(s, ">") {
		return s
	}
	return shellQuote(s)
}

// hostPlaceholder stands for the --host that config remote create needs
// and only the operator knows: an address or a name for one.
const hostPlaceholder = "<host>"

// listenAddr is one of the daemon's apiserver.addresses, as create sorts
// them.
type listenAddr struct {
	addr, host, port string
	wildcard         bool
}

// remoteAddress is the base URL the CLI host reaches the daemon of info
// by (Q3, Johan 2026-12-17). Only an address outside loopback will do.
// One such address, and no --host: that one. A wildcard listener, or
// several addresses: --host, which the daemon must listen on. For a
// wildcard that is any address or name but loopback; else it is one of
// the addresses, or a name that resolves to one. The port is the address's
// own.
func remoteAddress(info *DaemonApi, o RemoteCreateOptions) (string, error) {
	// An IPv6 address in brackets, as in a URL, is that address.
	host := o.Host
	if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		host = host[1 : len(host)-1]
	}
	var outside, specific []listenAddr
	for _, a := range info.Addresses {
		host, port, err := net.SplitHostPort(a)
		if err != nil || port == "" {
			_, err := apiBaseURL(a)
			return "", fmt.Errorf("%s: %w", info.ConfigFile, err)
		}
		la := listenAddr{addr: a, host: host, port: port, wildcard: host == "" || host == "0.0.0.0" || host == "::"}
		switch {
		case la.wildcard:
			outside = append(outside, la)
		case !isLoopbackHost(host):
			outside = append(outside, la)
			specific = append(specific, la)
		}
	}
	withHost := func(h string) string {
		r := o
		r.Host = h
		return retryCreate(r, o.User)
	}
	listed := strings.Join(info.Addresses, ", ")
	if len(outside) == 0 {
		why := "lists no apiserver.addresses"
		if len(info.Addresses) > 0 {
			why = "listens only on loopback (" + listed + ")"
		}
		return "", errors.New(textAfter("Error: ", fmt.Sprintf("the daemon of %s %s, so no other host reaches its API. Add an address of this host to apiserver.addresses, restart the daemon, and run this again:",
			info.ConfigFile, why)) + "\n" + commandLines(retryCreate(o, o.User), 3))
	}
	if o.Host == "" {
		if len(outside) == 1 && len(specific) == 1 {
			return apiBaseURL(specific[0].addr)
		}
		what := "on " + listed
		if len(specific) == 0 {
			what = "on " + listed + ", every address of this host"
		}
		return "", errors.New(textAfter("Error: ", fmt.Sprintf("the daemon listens %s, and which address the CLI host reaches it by is not known here. Give it with --host, an address or a name:", what)) +
			"\n" + commandLines(withHost(hostPlaceholder), 3))
	}
	if isLoopbackHost(host) {
		return "", errors.New(textAfter("Error: ", fmt.Sprintf("--host %s is loopback: on the CLI host that is the CLI host itself. Give an address of this host that the CLI host reaches, or a name for one:", o.Host)) +
			"\n" + commandLines(withHost(hostPlaceholder), 3))
	}
	if isUnspecifiedHost(host) {
		return "", errors.New(textAfter("Error: ", fmt.Sprintf("--host %s is every address of this host, not one the CLI host reaches. Give an address of this host that the CLI host reaches, or a name for one:", o.Host)) +
			"\n" + commandLines(withHost(hostPlaceholder), 3))
	}
	for _, la := range specific {
		if sameHost(host, la.host) {
			return apiBaseURL(net.JoinHostPort(host, la.port))
		}
	}
	for _, la := range outside {
		if la.wildcard && wildcardCovers(la.host, host) {
			return apiBaseURL(net.JoinHostPort(host, la.port))
		}
	}
	fix := hostPlaceholder
	if len(specific) == 1 && len(outside) == 1 {
		fix = specific[0].host
	}
	return "", errors.New(textAfter("Error: ", fmt.Sprintf("--host %s is not an address the daemon listens on (%s), nor a name for one. Give one of them, or a name for it:",
		o.Host, listed)) + "\n" + commandLines(withHost(fix), 3))
}

// sameHost says whether h, an address or a name, is the address addr: the
// same address, or a name that resolves to it.
func sameHost(h, addr string) bool {
	want, err := netip.ParseAddr(addr)
	if err != nil {
		return strings.EqualFold(h, addr)
	}
	want = want.WithZone("").Unmap()
	if a, err := netip.ParseAddr(h); err == nil {
		return a.WithZone("").Unmap() == want
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", h)
	if err != nil {
		return false
	}
	for _, a := range ips {
		if a.WithZone("").Unmap() == want {
			return true
		}
	}
	return false
}

// wildcardCovers says whether a listener on the wildcard address w (""
// and :: take both families, 0.0.0.0 IPv4) takes connections at h, an
// address or a name: a name may be either.
func wildcardCovers(w, h string) bool {
	a, err := netip.ParseAddr(h)
	if err != nil || w == "" || w == "::" {
		return true
	}
	return a.Unmap().Is4()
}

// validPin says why s is not a SPKI SHA-256 pin, the form SPKISHA256 gives
// (44 characters of base64), or nil.
func validPin(s string) error {
	if s == "" {
		return errors.New("missing")
	}
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(b) != 32 || base64.StdEncoding.EncodeToString(b) != s {
		return fmt.Errorf("%s is not a pin (44 characters of base64)", s)
	}
	return nil
}

// printRemoteCreate says what create did, verdict first, and the config
// remote add to run on the CLI host: there, with its own CLI config, so
// with no --config of this one.
func printRemoteCreate(w io.Writer, r *RemoteCreateResult) {
	lead := fmt.Sprintf("Added %s (%s) to %s.", r.User, r.Role, r.File)
	if r.Reused {
		lead = fmt.Sprintf("The pin is enrolled already, as %s (%s), in %s; nothing was changed.", r.User, r.Role, r.File)
	}
	fmt.Fprintln(w, strings.Join(wrapText(lead, 72), "\n"))
	printStepsNotes(w, nil, r.Notes, false)
	fmt.Fprintf(w, "\nOn the CLI host, run:\n%s\n", commandLines(remoteAddCmd(r.DaemonRole, r.BaseURL, r.Pins), 3))
}

// remoteAddCmd is the config remote add for a daemon of role at baseurl
// with pins, as the CLI host runs it.
func remoteAddCmd(role, baseurl string, pins []string) string {
	c := toolCmd() + " config remote add --role " + shellQuote(role) + " --baseurl " + shellQuote(baseurl)
	for _, p := range pins {
		c += " --pin " + shellQuote(p)
	}
	return c
}

// ----------------------------------------------------------------- remote add

func newRemoteAddCmd() *cobra.Command {
	var o RemoteAddOptions
	c := &cobra.Command{
		Use:   "add --role R --baseurl URL --pin S1 [--pin S2] [--name N]",
		Short: "Add the entry for a daemon on another host, once one request over TLS works",
		Long: strings.Join(wrapText("Run on the CLI host the command config remote create printed on the daemon's host. It checks the flags (a role "+ToolName+" drives, an https baseurl outside loopback, well-formed pins), takes the entry's name, and makes one request over TLS with this host's remote-op pair and the pins. Only if that works is the entry written; if not, it says why: no connection, a pin that does not match, or a client the daemon does not know.", 72), "\n") + `

` + strings.Join(wrapText("Without --name it asks for the entry's name, with the role as the default when no entry has it. It asks only at a terminal; elsewhere it refuses, and prints the command with --name. The entry is written through config add's writer: the CLI config is created, mode 0600, if it is not there.", 72), "\n"),
		Args: cobra.NoArgs,
		Run: func(cmd *cobra.Command, args []string) {
			o.Ctx, o.CliConfig = cmd.Context(), cliConfigPath(cmd)
			o.CommandWordTaken, _ = treeLookups(cmd.Root())
			if stdinIsTTY() {
				o.AskName = promptEntryName(os.Stdin, os.Stderr, hostPort(o.BaseURL))
			}
			res, err := AddRemoteEntry(o)
			if err != nil {
				fatalf("%v", err)
			}
			printRemoteAdd(os.Stdout, res, o)
		},
	}
	c.Flags().StringVar(&o.Role, "role", "", "the daemon's type: "+orList(toolRoles()))
	c.Flags().StringVar(&o.BaseURL, "baseurl", "", "the daemon's API, as config remote create printed it")
	c.Flags().StringArrayVar(&o.Pins, "pin", nil, "a pin of the daemon's API certificate (more than one: give --pin again)")
	c.Flags().StringVar(&o.Name, "name", "", "name (and command word) for the entry (default: asked for at a terminal)")
	c.Flags().StringVar(&o.TargetFile, "file", "", "file to add the entry to, if the apiservers: list is not in the CLI config itself (an include or cli.localconfig)")
	return c
}

// RemoteAddOptions is the input to AddRemoteEntry.
type RemoteAddOptions struct {
	// Ctx ends the wait for another edit's lock. Nil means no end.
	Ctx context.Context
	// CliConfig is the CLI config to add to; TargetFile the file that holds
	// its apiservers: list, when that is another one.
	CliConfig, TargetFile string
	// Role, BaseURL and Pins are the daemon's, as config remote create
	// printed them; Name is the entry's.
	Role, BaseURL, Name string
	Pins                []string
	// Cert and Key are the remote-op pair; "" is remoteOpPaths' (tests set
	// them).
	Cert, Key string
	// AskName asks the entry's name, as config add's does; nil (no
	// terminal) makes a missing --name a refusal.
	AskName func(def string, ok func(string) error) (string, error)
	// CommandWordTaken reports whether a name is a command of the CLI.
	CommandWordTaken func(name string) bool
}

// AddRemoteEntry writes a remote entry for the daemon at o.BaseURL (design
// 2026-12-16 section 3.3): the flags checked, the name taken, one request
// over TLS with the remote-op pair and o.Pins, and only then the entry,
// through config add's writer, under the CLI config's lock. An entry that
// reaches the daemon's address already is left alone.
func AddRemoteEntry(o RemoteAddOptions) (*AddResult, error) {
	if err := remoteAddFlags(o); err != nil {
		return nil, err
	}
	cert, key := o.Cert, o.Key
	if cert == "" || key == "" {
		cert, key = remoteOpPaths()
	}
	if abs, err := filepath.Abs(cert); err == nil {
		cert = abs
	}
	if abs, err := filepath.Abs(key); err == nil {
		key = abs
	}
	pin, err := remotePair(cert, key)
	if err != nil {
		return nil, err
	}
	target := o.TargetFile
	if target == "" {
		target = o.CliConfig
	}
	if err := danglingSymlink(target); err != nil {
		return nil, err
	}
	res := &AddResult{Running: true}
	entry := ApiDetails{Remote: true, BaseURL: o.BaseURL, Pins: slices.Clone(o.Pins), Client: CliClientConf{Cert: cert, Key: key}}
	plan := func() (existing []ApiDetails, known bool, err error) {
		existing, missing, err := cliEntries(o.CliConfig)
		if err != nil {
			return nil, false, err
		}
		if known := remoteKnown(res, existing, o); known {
			return nil, true, nil
		}
		res.Created = missing && resolvedPath(target) == resolvedPath(o.CliConfig)
		if o.Name == "" {
			if o.Name, err = askRemoteName(o, existing); err != nil {
				return nil, false, err
			}
		}
		chosen := &AddResult{}
		if err := chooseEntryName(&entry, chosen, o.Role, existing, AddOptions{CliConfig: o.CliConfig, Name: o.Name, CommandWordTaken: o.CommandWordTaken}); err != nil {
			return nil, false, err
		}
		res.Canonical, res.Notes = chosen.Canonical, chosen.Notes
		return existing, false, nil
	}
	existing, known, err := plan()
	switch {
	case err != nil:
		return nil, err
	case known && len(res.Notes) > 0:
		// The entry there has other pins. Its advice (remove it, run
		// this again) is right only when these pins are the daemon's.
		check := entry
		check.Name, check.Role = o.Name, o.Role
		if _, err := remoteCheck(check, o, pin); err != nil {
			return nil, err
		}
		return res, nil
	case known:
		return res, nil
	}
	ok, err := remoteCheck(entry, o, pin)
	if err != nil {
		return nil, err
	}
	res.Steps = append(res.Steps, ok)
	unlock, err := lockEdit(o.Ctx, o.CliConfig, target)
	if err != nil {
		return nil, err
	}
	defer unlock()
	// Again under the lock: another edit may have come first.
	existing, known, err = plan()
	switch {
	case err != nil:
		return nil, err
	case known:
		return res, nil
	}
	out, err := renderAdd(AddOptions{CliConfig: o.CliConfig}, target, existing, entry, res.Created)
	if err != nil {
		return nil, err
	}
	if err := writeFileAtomic(target, out); err != nil {
		return nil, err
	}
	res.Entry, res.File, res.Wrote = entry, target, true
	return res, nil
}

// remoteAddFlags refuses o's flags when they are not a remote entry's:
// every problem at once, as one refusal.
func remoteAddFlags(o RemoteAddOptions) error {
	var bad []string
	switch roles := toolRoles(); {
	case o.Role == "":
		bad = append(bad, "--role: missing ("+orList(roles)+")")
	case !slices.Contains(roles, o.Role):
		bad = append(bad, fmt.Sprintf("--role: %s is none of %s", o.Role, orList(roles)))
	}
	if why := remoteURLProblem(o.BaseURL); why != "" {
		bad = append(bad, "--baseurl: "+strings.TrimPrefix(why, "is "))
	}
	if len(o.Pins) == 0 {
		bad = append(bad, "--pin: missing")
	}
	for _, p := range o.Pins {
		if err := validPin(p); err != nil {
			bad = append(bad, "--pin: "+err.Error())
		}
	}
	if len(bad) == 0 {
		return nil
	}
	var b strings.Builder
	b.WriteString("config remote add needs other flags; nothing was written:\n")
	for _, x := range bad {
		b.WriteString("   " + x + "\n")
	}
	b.WriteString("config remote create prints them, on the daemon's host.")
	return errors.New(b.String())
}

// remotePair is the pin of the remote-op pair cert, key, or the refusal:
// no pair yet (config remote prep makes it), or one that does not load.
func remotePair(cert, key string) (string, error) {
	data, err := os.ReadFile(cert)
	if errors.Is(err, os.ErrNotExist) {
		return "", errors.New(textAfter("Error: ", fmt.Sprintf("there is no remote client certificate here (%s); nothing was written. Make it, and have the daemon's host enrol its pin, starting with:", cert)) +
			"\n" + commandLines(remotePrepCmd(), 3))
	}
	if err != nil {
		return "", err
	}
	pin, err := pemCertPin(data)
	if err == nil {
		_, err = tls.LoadX509KeyPair(cert, key)
	}
	if err != nil {
		return "", errors.New(textAfter("Error: ", fmt.Sprintf("the remote client pair %s, %s does not load (%v); nothing was written. Mend it, or remove both and start again with:", cert, key, err)) +
			"\n" + commandLines(remotePrepCmd(), 3))
	}
	return pin, nil
}

// remoteKnown says whether existing has an entry that reaches the daemon
// at o.BaseURL (its host and port): it is left alone, and res says so,
// with a note when its pins are not o's.
func remoteKnown(res *AddResult, existing []ApiDetails, o RemoteAddOptions) bool {
	hp := hostPort(o.BaseURL)
	for _, e := range existing {
		if hp == "" || hostPort(e.BaseURL) != hp {
			continue
		}
		res.AlreadyKnown = e.Name
		if !samePins(e.Pins, o.Pins) {
			res.Notes = append(res.Notes, fmt.Sprintf("its pins are not these. To take them, remove %s from the CLI config, then run this again", e.Name))
		}
		return true
	}
	return false
}

// askRemoteName is the entry's name when --name is not given: asked for
// (o.AskName), with the role's name as the default when an entry may have
// it, as config add asks. Without a terminal it is a refusal that prints
// the command with --name. A role with no instance tree has one entry,
// named after the role: "" leaves that to chooseEntryName.
func askRemoteName(o RemoteAddOptions, existing []ApiDetails) (string, error) {
	if _, ok := knownInstanceRoles[o.Role]; !ok {
		return "", nil
	}
	ok := func(n string) error {
		var e ApiDetails
		return chooseEntryName(&e, &AddResult{}, o.Role, existing, AddOptions{CliConfig: o.CliConfig, Name: n, CommandWordTaken: o.CommandWordTaken})
	}
	def := roleEntryName(o.Role)
	if ok(def) != nil {
		def = ""
	}
	if o.AskName != nil {
		return o.AskName(def, ok)
	}
	with := o
	with.Name = def
	if def == "" {
		with.Name = "<name>"
	}
	return "", errors.New(textAfter("Error: ", "config remote add needs the entry's name, the command word that reaches it. It asks for one only at a terminal; give it with --name:") +
		"\n" + commandLines(retryRemoteAdd(with), 3))
}

// retryRemoteAdd is o's config remote add as a command line: a refusal
// gives it to run again.
func retryRemoteAdd(o RemoteAddOptions) string {
	c := cliFor(o.CliConfig) + " config remote add --role " + shellQuote(o.Role) + " --baseurl " + shellQuote(o.BaseURL)
	for _, p := range o.Pins {
		c += " --pin " + shellQuote(p)
	}
	if o.Name != "" {
		c += " --name " + quoteOrPlaceholder(o.Name)
	}
	if o.TargetFile != "" {
		c += " --file " + shellQuote(o.TargetFile)
	}
	return c
}

// rePinIn finds the daemon's pin in the client's refusal of its
// certificate (verifyServerPin).
var rePinIn = regexp.MustCompile(`has pin (\S+), which is not one of`)

// remoteCheck is add's one request over TLS to e, the entry to write: its
// pins, and the remote-op pair whose pin is pin. A failure is the refusal,
// and says why: no connection, a daemon certificate the pins do not match,
// or a client the daemon does not take, with what to do and the command
// that does it. Nothing is written after it.
func remoteCheck(e ApiDetails, o RemoteAddOptions, pin string) (string, error) {
	api, _, err := buildApiClient(o.CliConfig, e, CliClientConf{}, "", "")
	if err != nil {
		return "", err
	}
	timeout := 10 * time.Second
	api.Client.Timeout = timeout
	status, buf, err := api.RequestNG(http.MethodPost, "/ping", tdns.PingPost{Msg: "config remote add", Pings: 1}, false)
	hp := hostPort(e.BaseURL)
	retry := retryRemoteAdd(func() RemoteAddOptions { r := o; r.Name = e.Name; return r }())
	create := toolCmd() + " config remote create " + daemonConfigPlaceholder + " --pin " + shellQuote(pin)
	if err == nil {
		var pr tdns.PingResponse
		if json.Unmarshal(buf, &pr) != nil {
			return "", fmt.Errorf("the daemon at %s answered, but not with a ping response;\nnothing was written", hp)
		}
		return "TCP check: ok (" + pingHow(api, pr) + ")", nil
	}
	var nerr net.Error
	var operr *net.OpError
	switch {
	case status == http.StatusForbidden || status == http.StatusUnauthorized:
		body := oneLine(strings.TrimSpace(string(buf)))
		return "", errors.New(textAfter("Error: ", fmt.Sprintf("the daemon at %s does not take this host's remote client certificate (HTTP %d: %s). Nothing was written. On the daemon's host, as root, run:", hp, status, body)) +
			"\n" + commandLines(create, 3) + "\nthen run this again:\n" + commandLines(retry, 3))
	case rePinIn.MatchString(err.Error()):
		got := rePinIn.FindStringSubmatch(err.Error())[1]
		return "", errors.New(textAfter("Error: ", fmt.Sprintf("the daemon at %s has a certificate with pin %s, which is none of the --pin given. Nothing was written. On the daemon's host, as root, run this, and then the command it prints here:", hp, got)) +
			"\n" + commandLines(create, 3))
	case errors.As(err, &nerr) && nerr.Timeout():
		return "", errors.New(textAfter("Error: ", fmt.Sprintf("no answer from %s within %s. Nothing was written. Check that the daemon runs and that this host reaches that address, then run this again:", hp, timeout)) +
			"\n" + commandLines(retry, 3))
	case errors.As(err, &operr) && operr.Op == "dial":
		return "", errors.New(textAfter("Error: ", fmt.Sprintf("no connection to %s (%v). Nothing was written. Check that the daemon runs and that this host reaches that address, then run this again:", hp, operr.Err)) +
			"\n" + commandLines(retry, 3))
	}
	return "", fmt.Errorf("a request over TLS to %s failed: %v\nNothing was written", e.BaseURL, err)
}

// printRemoteAdd says what config remote add did, verdict first, as config
// add says it: the entry added, and the command that tries it.
func printRemoteAdd(w io.Writer, r *AddResult, o RemoteAddOptions) {
	printAddResult(w, r, false, o.CliConfig)
}
