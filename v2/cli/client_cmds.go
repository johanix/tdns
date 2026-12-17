/*
 * Copyright (c) Johan Stenstam, johani@johani.org
 *
 * tdns-cli's side of the management API's access control: the operator's own
 * client certificate (client init), and the daemon's access file (<daemon>
 * client add|list|disable|enable|set-role|keyauth), which the daemon writes
 * when asked over its local socket (/access). Design:
 * docs/2026-11-20-api-pinning-mtls-roles-design.md sections 3.3 and 3.7, and
 * docs/2026-11-25-tdns-ncli-cert-setup-design.md section 3.
 */
package cli

import (
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	tdns "github.com/johanix/tdns/v2"
)

// rootClientCert and rootClientKey are root's client certificate pair. The
// host's pair, not a tool's: named after no binary, so that renaming the CLI
// moves no certificate. The same file names as every other user's.
const (
	rootClientCert = "/etc/tdns/certs/client.crt"
	rootClientKey  = "/etc/tdns/certs/client.key"
)

// DefaultClientCertPaths is where the operator's certificate lives when the
// CLI config's client: block does not say: per user, so the key is a person's,
// except for root, whose key is kept in /etc/tdns/certs where it can be
// tracked rather than in /root/.config on every host. Always in a certs/
// directory, where certificates and keys are looked for, never loose next to
// the configs.
func DefaultClientCertPaths() (cert, key string) {
	return defaultClientCertPaths(os.Geteuid())
}

// defaultClientCertPaths is DefaultClientCertPaths for the user euid.
func defaultClientCertPaths(euid int) (cert, key string) {
	if euid == 0 {
		return rootClientCert, rootClientKey
	}
	home, err := os.UserHomeDir()
	if err != nil {
		home = "."
	}
	dir := filepath.Join(home, ".config", "tdns", "certs")
	return filepath.Join(dir, "client.crt"), filepath.Join(dir, "client.key")
}

func clientCertPaths(cc CliClientConf) (string, string) {
	cert, key := DefaultClientCertPaths()
	if cc.Cert != "" {
		cert = cc.Cert
	}
	if cc.Key != "" {
		key = cc.Key
	}
	return cert, key
}

// loadClientCert loads the operator's certificate and key.
func loadClientCert(cc CliClientConf) (*tls.Certificate, error) {
	certPath, keyPath := clientCertPaths(cc)
	c, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return nil, fmt.Errorf("no usable client certificate (%s, %s): %w", certPath, keyPath, err)
	}
	return &c, nil
}

// ---------------------------------------------------------------- client init

// NewClientTopCmd is tdns-cli's top-level `client`: the operator's own key.
func NewClientTopCmd() *cobra.Command {
	c := &cobra.Command{
		Use:   "client",
		Short: "Your own client certificate, for daemons that know you by it",
	}
	c.AddCommand(newClientInitCmd())
	return c
}

// defaultClientCertAlg is the key algorithm of a client pair that client init
// (without --algorithm) or config update --cert makes.
const defaultClientCertAlg = tdns.CertAlgECDSAP384

func newClientInitCmd() *cobra.Command {
	var certPath, keyPath, name, alg string
	c := &cobra.Command{
		Use:   "init",
		Short: "Create your client certificate (once) and print its pin",
		Long: `Create the key pair a daemon knows you by: a self-signed certificate (ECDSA
P-384 unless --algorithm names another) and its key (mode 0600). The default
location is ~/.config/tdns/certs/ (for root: ` + rootClientCert + ` and .key).
An existing pair is never overwritten, whatever its algorithm; its pin is
printed again. An ml-dsa-* pair works only with daemons built with Go 1.27
or later, and needs a tdns-cli built with Go 1.27 or later.

The pin is public. Give it to whoever runs the daemon (or run the printed line
on the daemon's host yourself). If this is the daemon's host, config update
<entry> --cert does both: it adds the pin, and gives the entry the daemon's
address and pins. It enrols this host's pair, so not from another host.`,
		Annotations: map[string]string{cliConfigAnnotation: "1"}, // needs no CLI config: it may be the first thing run
		Args:        cobra.NoArgs,
		Run: func(cmd *cobra.Command, args []string) {
			defCert, defKey := DefaultClientCertPaths()
			if certPath == "" {
				certPath = defCert
			}
			if keyPath == "" {
				keyPath = defKey
			}
			if name == "" {
				name = defaultClientName
			}
			pin, created, err := ensureClientCert(certPath, keyPath, name, tdns.CertAlgorithm(alg))
			if err != nil {
				fatalf("%v", err)
			}
			if created {
				fmt.Printf("Created your client certificate:\n   %s\n   %s (mode 0600)\n", certPath, keyPath)
			} else {
				fmt.Printf("Your client certificate exists (not changed):\n   %s\n", certPath)
			}
			fmt.Printf("\nPin: %s\n\n", pin)
			fmt.Printf("To let a daemon know you, run on its host (as root):\n\n")
			fmt.Printf("   %s <daemon> client add %s --pin %s --role read-write\n\n", toolCmd(), name, pin)
			// The client, and config update --cert, use the default pair
			// unless client: names another. So a pair made elsewhere is
			// named first: config update would enrol the default pair (and
			// make one if there is none), not the pin above.
			if certPath != defCert || keyPath != defKey {
				fmt.Printf("The pair is not in the default place, so name it first, at\nthe top level of the CLI config:\n\n   client:\n      cert: %s\n      key:  %s\n\n", yamlScalar(certPath), yamlScalar(keyPath))
			}
			fmt.Printf("If this is the daemon's host, this does that and gives the\nentry the daemon's address and pins:\n\n   %s config update <entry> --cert\n", cliFor(cliConfigPath(cmd)))
		},
	}
	c.Flags().StringVar(&certPath, "cert", "", "certificate file (default: see above)")
	c.Flags().StringVar(&keyPath, "key", "", "key file (default: see above)")
	c.Flags().StringVar(&name, "name", "", "the name to suggest for you in access files (default: "+defaultClientName+")")
	c.Flags().StringVar(&alg, "algorithm", string(defaultClientCertAlg), "key algorithm of a new pair: "+tdns.CertAlgorithmList(" | "))
	return c
}

// defaultClientName is the operator's name in a daemon's access file, and
// the name in the certificate made, when the operator names none: one name
// for every operator (Johan, 2026-12-11 on Q6 and 2026-12-16). One client
// per daemon is the usual case, so a name that is taken is refused, with
// the ways out (nameTaken), rather than another name made up.
const defaultClientName = "operator"

// ensureClientCert creates the key pair, with a key of algorithm alg, if the
// certificate does not exist and returns its pin. It never overwrites.
func ensureClientCert(certPath, keyPath, cn string, alg tdns.CertAlgorithm) (pin string, created bool, err error) {
	if data, err := os.ReadFile(certPath); err == nil {
		p, perr := pemCertPin(data)
		if perr != nil {
			return "", false, fmt.Errorf("%s exists but %v", certPath, perr)
		}
		// The pair, not the certificate alone: a pin for a certificate
		// whose key is gone or another one would enrol a client that can
		// never connect. Touch neither file.
		if _, kerr := tls.LoadX509KeyPair(certPath, keyPath); kerr != nil {
			return "", false, fmt.Errorf("%s exists, but it and %s are not a usable pair (%v); not touching either: fix the key, or remove both and run client init again",
				certPath, keyPath, kerr)
		}
		return p, false, nil
	}
	if _, err := os.Stat(keyPath); err == nil {
		return "", false, fmt.Errorf("%s exists without its certificate %s; not overwriting a key", keyPath, certPath)
	}
	for _, d := range []string{filepath.Dir(certPath), filepath.Dir(keyPath)} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return "", false, err
		}
	}
	key, err := tdns.GenerateCertKey(alg)
	if err != nil {
		return "", false, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return "", false, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		// The pin, not the validity period, is what a daemon trusts, but one
		// EC key should not be in use for longer than five years.
		NotAfter:    time.Now().AddDate(5, 0, 0),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		return "", false, err
	}
	kder, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return "", false, err
	}
	// The key first: a certificate without its key would make the next run
	// believe the pair exists. Both created exclusively: two client inits at
	// once both pass the checks above, and with a plain write the second
	// would replace the first one's key, or leave one run's key with the
	// other's certificate. With O_EXCL the second fails instead.
	if err := createNewFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kder}), 0o600); err != nil {
		return "", false, err
	}
	if err := createNewFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		os.Remove(keyPath) // this call created it
		return "", false, err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return "", false, err
	}
	return tdns.SPKISHA256(leaf), true, nil
}

// createNewFile writes data to path, which must not exist yet. A write that
// fails removes the file it created, and nothing else.
func createNewFile(path string, data []byte, perm os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		os.Remove(path)
		return err
	}
	if err := f.Close(); err != nil {
		os.Remove(path)
		return err
	}
	return nil
}

func pemCertPin(data []byte) (string, error) {
	for {
		var b *pem.Block
		b, data = pem.Decode(data)
		if b == nil {
			return "", errors.New("holds no certificate")
		}
		if b.Type == "CERTIFICATE" {
			c, err := x509.ParseCertificate(b.Bytes)
			if err != nil {
				return "", err
			}
			return tdns.SPKISHA256(c), nil
		}
	}
}

// ------------------------------------------------- <daemon> client ... commands

// daemonSocketClient is a client for the local admin socket of role's
// daemon: the daemon of daemonCfg (--daemon-config) when it is set, else of
// the daemon config of role's entry (its config-file:, else the role's
// default). Every request names that config, so another daemon on the
// socket refuses it (412) before it acts on it.
func daemonSocketClient(role, daemonCfg string) (*tdns.ApiClient, error) {
	cfg := daemonCfg
	if cfg == "" {
		// No entry, no communication: without --daemon-config the entry
		// names the daemon, and with no entry there is none to talk to.
		// The refusal is GetApiClient's (roleEntry), as for every command
		// that talks to role's daemon; no default daemon config stands in.
		// --daemon-config is the explicit way to a daemon the CLI config
		// has no entry for.
		ad, err := roleEntry(role)
		if err != nil {
			return nil, err
		}
		// A remote entry's daemon is on another host: its socket is there.
		if err := needDaemonHost(ad); err != nil {
			return nil, err
		}
		def, err := defaultCfgFileForRole(role)
		if err != nil {
			return nil, err
		}
		cfg = def
	}
	info, err := ReadDaemonApi(cfg, effectiveRole(role))
	// An entry without config-file: may reach another daemon altogether;
	// only the default daemon's own socket says it is that daemon.
	if ad := apiDetailsForRole(role); daemonCfg == "" && ad != nil && ad.ConfigFile == "" &&
		(err != nil || !entryIsDaemonSocket(*ad, info)) {
		why := ""
		if err != nil {
			why = "\nReading the default daemon config failed:\n" + err.Error()
		}
		return nil, fmt.Errorf("the entry %s has no config-file:, so nothing says\nwhich daemon it is. Give --daemon-config <file>, or add\nconfig-file: to the entry%s", ad.Name, why)
	}
	if err != nil {
		return nil, fmt.Errorf("cannot read %s's daemon config %s: %v", role, cfg, err)
	}
	return socketClientOf(info)
}

// socketClientOf is the client for the local admin socket of the daemon of
// info, naming its config on every request.
func socketClientOf(info *DaemonApi) (*tdns.ApiClient, error) {
	if info.Socket == "" {
		why := "socket: none"
		if info.SocketError != "" {
			why = info.SocketError
		}
		return nil, fmt.Errorf("%s serves no local admin socket\n(%s), which this command needs", info.ConfigFile, why)
	}
	return tdns.NewClientWithOptions(info.Role, "unix://"+info.Socket,
		tdns.ClientOptions{ExpectConfigFile: info.ConfigFile}), nil
}

// entryIsDaemonSocket says whether entry e is the local socket of the daemon
// whose API is info. The socket is the daemon's own: it creates it, in a
// directory only it may use. A TCP address identifies no daemon by itself.
// Compared raw, as the client dials it: the path after unix:// is not
// URL-decoded (a %5F in it is three characters).
func entryIsDaemonSocket(e ApiDetails, info *DaemonApi) bool {
	return info.Socket != "" && isUnixURL(e.BaseURL) && e.BaseURL[len("unix://"):] == info.Socket
}

// socketError says plainly why the local socket sock cannot be used from
// here, and what to do: not ours to open, no daemon there, or a file there
// that is not a socket. It keeps the errno for errors.As. Any other err, a
// daemon's refusal among them, is returned as it is. Lines of at most 72,
// apart from the socket's.
func socketError(sock string, err error) error {
	errno := socketErrno(err)
	if errno == 0 {
		return err
	}
	stopped, lerr := refusedSocketStopped(errno, sock)
	var why string
	switch {
	case lerr != nil:
		why = fmt.Sprintf("the path cannot be looked at\n(%v). Run the client commands as root on the daemon's\nhost", pathCause(lerr))
	case errno == syscall.ENOTSOCK || errno == syscall.ECONNREFUSED && !stopped:
		why = "a file that is not a socket is\nthere, so the daemon cannot serve its socket. Remove that\nfile, then start the daemon"
	case errno == syscall.EACCES || errno == syscall.EPERM:
		why = "not yours to open. Run the client\ncommands as root on the daemon's host"
	default: // ENOENT, ECONNREFUSED
		why = "no daemon answers there. The\nclient commands need the running daemon"
	}
	return fmt.Errorf("cannot use the daemon's local socket\n   %s\n(%w): %s", sock, errno, why)
}

// socketErrno is err's errno when it says the socket cannot be used: not
// ours to open (EACCES, EPERM), no daemon there (ENOENT, ECONNREFUSED), or a
// file there that is not a socket (ENOTSOCK on the BSDs; Linux says
// ECONNREFUSED).
func socketErrno(err error) syscall.Errno {
	var errno syscall.Errno
	if errors.As(err, &errno) && (errno == syscall.EACCES || errno == syscall.EPERM ||
		errno == syscall.ENOENT || errno == syscall.ECONNREFUSED || errno == syscall.ENOTSOCK) {
		return errno
	}
	return 0
}

// configAtDaemon sends post to the daemon of daemonCfg over its local admin
// socket (config reload --daemon-config), which needs no CLI config.
func configAtDaemon(role, daemonCfg string, post tdns.ConfigPost) (tdns.ConfigResponse, error) {
	c, err := daemonSocketClient(role, daemonCfg)
	if err != nil {
		return tdns.ConfigResponse{}, err
	}
	resp, err := SendConfigCommand(c, post)
	if err != nil && !resp.Error {
		err = socketError(c.Socket, err)
	}
	return resp, err
}

// accessAtDaemon sends post to role's daemon (see daemonSocketClient), which
// writes its access file and answers with what is in force.
func accessAtDaemon(role, daemonCfg string, post tdns.AccessPost) (tdns.AccessResponse, error) {
	c, err := daemonSocketClient(role, daemonCfg)
	if err != nil {
		return tdns.AccessResponse{}, err
	}
	return accessOver(c, post)
}

// thisCommandLine is the command line this run was given, as one shell
// line: the program by its name, each argument quoted where it must be. A
// refusal that is fixed outside the command (an access file to create)
// gives it to run again as it was.
func thisCommandLine() string {
	words := []string{filepath.Base(os.Args[0])}
	for _, a := range os.Args[1:] {
		words = append(words, shellQuote(a))
	}
	return strings.Join(words, " ")
}

// accessTimeout bounds one /access request, answer included: the daemon
// answers from memory, after at most one small file write.
var accessTimeout = 30 * time.Second

// accessOver sends post to the daemon on c, its local admin socket. A
// socket that cannot be used is a socketError.
func accessOver(c *tdns.ApiClient, post tdns.AccessPost) (tdns.AccessResponse, error) {
	var resp tdns.AccessResponse
	body, err := json.Marshal(post)
	if err != nil {
		return resp, err
	}
	if c.Client != nil && c.Client.Timeout == 0 {
		c.Client.Timeout = accessTimeout
	}
	status, buf, err := c.Post("/access", body)
	var nerr net.Error
	switch {
	case errors.As(err, &nerr) && nerr.Timeout(): // headers sent or not
		return resp, fmt.Errorf("the daemon did not answer on its local socket\n%s within %v", c.Socket, accessTimeout)
	case status == http.StatusNotFound:
		return resp, errors.New("the daemon has no /access route: it is older than\nthe client commands; update the daemon")
	case err != nil:
		return resp, socketError(c.Socket, err)
	}
	if err := json.Unmarshal(buf, &resp); err != nil {
		return resp, fmt.Errorf("the daemon's answer (HTTP %d) does not parse: %v", status, err)
	}
	return resp, nil
}

// runAccess sends post to role's daemon and prints its verdict, in its own
// words. A refusal is the error. One for want of an access file ends with
// this very command, to run again once the file is there.
func runAccess(role, daemonCfg string, post tdns.AccessPost) error {
	resp, err := accessAtDaemon(role, daemonCfg, post)
	switch {
	case err != nil:
		return err
	case resp.Error && resp.WriteProblem != "":
		return fmt.Errorf("%s\n%s", resp.ErrorMsg, fixThenRetry(resp, cliForThisRun(), role, thisCommandLine()))
	case resp.Error && resp.Missing:
		return fmt.Errorf("%s\nthen run this again:\n%s", resp.ErrorMsg, commandLines(thisCommandLine(), 3))
	case resp.Error:
		return errors.New(resp.ErrorMsg)
	}
	if post.Command == "list" {
		printAccessList(resp)
	} else {
		fmt.Println(resp.Msg)
		if resp.Rendered != "" {
			fmt.Printf("\n%s", resp.Rendered)
		}
	}
	// A list, a dry run or a change already made writes nothing: what
	// would refuse a write is said all the same.
	if resp.WriteProblem != "" {
		fmt.Printf("\n%s\n", resp.WriteProblem)
	}
	return nil
}

// fixThenRetry ends a refusal for an access file the daemon cannot write
// (resp.WriteProblem): the config reload, when the fix names a new file in
// the daemon's config, then retry, the command to run again.
func fixThenRetry(resp tdns.AccessResponse, tool, role, retry string) string {
	if !resp.WriteReload || resp.ConfigFile == "" {
		return "then run this again:\n" + commandLines(retry, 3)
	}
	reload := tool + " " + role + " config reload --daemon-config " + shellQuote(resp.ConfigFile)
	return "then reload the daemon's config and run this again:\n" + commandLines(reload, 3) + "\n" + commandLines(retry, 3)
}

// printAccessList prints what the daemon runs: the verdict, the access file,
// the clients, and the pins of the certificate its TCP API serves.
func printAccessList(resp tdns.AccessResponse) {
	fmt.Println(resp.Msg)
	if resp.File != "" && !resp.Missing {
		fmt.Printf("\nAccess file: %s\n", resp.File)
		if len(resp.Clients) > 0 {
			fmt.Println()
		}
		for _, c := range resp.Clients {
			state, note := "", ""
			if c.Disabled {
				state = ", disabled"
			}
			if c.Comment != "" {
				note = "  # " + c.Comment
			}
			fmt.Printf("   %-20s %-11s pin %s%s%s\n", c.Name, c.Role, c.Pin, state, note)
		}
	}
	if len(resp.ServerPins) == 0 {
		fmt.Printf("\nServer pins: none (no TLS listener on the TCP API)\n")
		return
	}
	fmt.Printf("\nServer pins (the certificate the TCP API serves):\n")
	for _, p := range resp.ServerPins {
		fmt.Printf("   %s\n", p)
	}
}

// NewClientCmd is the `client` subtree of one daemon's command tree.
func NewClientCmd(role string) *cobra.Command {
	var dryRun bool
	var daemonCfg string
	c := &cobra.Command{
		Use:   "client",
		Short: fmt.Sprintf("Manage who may use %s's management API over the network (its access file)", role),
		Long: fmt.Sprintf(`Manage %s's access file: the network clients, by the pin of their
certificate, with their roles.

The file is <config dir>/<config name>-access.yaml, or apiserver.access-file.
You create it (touch is enough): without it the daemon takes no remote
clients, and it never creates it. The daemon writes what is in it. Each
command goes to the running daemon over its local admin socket, so run
them as root on the daemon's host. The daemon checks every change with
its validator, writes it atomically (the previous file is kept as .prev)
and puts it in force at once.

The daemon is the one of the CLI config's entry for %s.
With no entry the commands refuse, as every command that talks to the
daemon does, unless --daemon-config names the daemon's config.

Roles are read-only and read-write. Admin is the local socket's alone.`, role, role),
	}
	c.PersistentFlags().BoolVar(&dryRun, "dry-run", false, "show the resulting file; change nothing")
	c.PersistentFlags().StringVar(&daemonCfg, "daemon-config", "",
		"the daemon's config file (default: the daemon of the role's entry, which is then needed)")
	c.PersistentFlags().Bool("no-reload", false, "ignored")
	_ = c.PersistentFlags().MarkDeprecated("no-reload", "the daemon puts every change it writes in force; the flag is ignored")
	// dieOn, not fatalf: with no entry (and no --daemon-config) the
	// refusal is GetApiClient's, printed as every command prints it.
	send := func(post tdns.AccessPost) {
		post.DryRun = dryRun
		if err := runAccess(role, daemonCfg, post); err != nil {
			dieOn(err)
		}
	}

	var pin, certFile, roleName, comment string
	add := &cobra.Command{
		Use:   "add <name> (--pin P | --cert F) --role read-only|read-write",
		Short: "Add a client: a name, the pin of its certificate, and a role",
		Args:  cobra.ExactArgs(1),
		Run: func(cmd *cobra.Command, args []string) {
			p := pin
			switch {
			case p != "" && certFile != "":
				fatalf("give --pin or --cert, not both")
			case certFile != "":
				data, err := os.ReadFile(certFile)
				if err != nil {
					fatalf("%v", err)
				}
				if p, err = pemCertPin(data); err != nil {
					fatalf("%s %v", certFile, err)
				}
			case p == "":
				fatalf("give the client's pin (--pin) or its certificate (--cert),\nnever its private key. Its pin is what\n   %s client init\nprints on the client's host", toolCmd())
			}
			if roleName == "" {
				fatalf("--role read-only|read-write is required:\n%s", commandLines(thisCommandLine()+" --role read-write", 3))
			}
			if err := tdns.CheckAccessClientName(args[0]); err != nil {
				fatalf("%v", err)
			}
			send(tdns.AccessPost{Command: "add", Name: args[0], Pin: p, Role: roleName, Comment: comment})
		},
	}
	add.Flags().StringVar(&pin, "pin", "", "the SPKI pin of the client's certificate ("+toolCmd()+" client init prints it)")
	add.Flags().StringVar(&certFile, "cert", "", "the client's certificate (public); its pin is computed")
	add.Flags().StringVar(&roleName, "role", "", "read-only or read-write")
	add.Flags().StringVar(&comment, "comment", "", "a note kept with the entry")

	setDisabled := func(use, short string) *cobra.Command {
		return &cobra.Command{
			Use:   use + " <name>",
			Short: short,
			Args:  cobra.ExactArgs(1),
			Run: func(cmd *cobra.Command, args []string) {
				send(tdns.AccessPost{Command: use, Name: args[0]})
			},
		}
	}

	setRole := &cobra.Command{
		Use:   "set-role <name> read-only|read-write",
		Short: "Change a client's role",
		Args:  cobra.ExactArgs(2),
		Run: func(cmd *cobra.Command, args []string) {
			send(tdns.AccessPost{Command: "set-role", Name: args[0], Role: args[1]})
		},
	}

	list := &cobra.Command{
		Use:   "list",
		Short: "List the clients the daemon runs, and the pins of its TCP API certificate",
		Args:  cobra.NoArgs,
		Run: func(cmd *cobra.Command, args []string) {
			if err := runAccess(role, daemonCfg, tdns.AccessPost{Command: "list"}); err != nil {
				dieOn(err)
			}
		},
	}

	c.AddCommand(add,
		setDisabled("disable", "Refuse a client, keeping its entry"),
		setDisabled("enable", "Accept a disabled client again"),
		setRole, list)
	return c
}
