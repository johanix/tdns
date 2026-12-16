package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"

	tdns "github.com/johanix/tdns/v2"
	cli "github.com/johanix/tdns/v2/cli"
)

// The advice the shared commands print names this binary as it was run
// ($0), and the root, whose name the usage lines give, its base name: a
// renamed binary is named so in both (Johan, 2026-12-16).
func TestRootNameIsToolName(t *testing.T) {
	if cli.ToolName != os.Args[0] {
		t.Errorf("the advice names %q, not $0 (%q)", cli.ToolName, os.Args[0])
	}
	if rootCmd.Name() != filepath.Base(cli.ToolName) {
		t.Errorf("root is %q but the advice names %q", rootCmd.Name(), cli.ToolName)
	}
}

// tdns-cli reads /etc/tdns/tdns-cli.yaml when --config is not given: the
// file tdns-oldcli reads too, and the one its advice leaves --config out
// for.
func TestDefaultCliConfigIsTdnsCli(t *testing.T) {
	if cli.DefaultCliConfigFile != tdns.DefaultCliCfgFile {
		t.Errorf("default CLI config %s, want %s", cli.DefaultCliConfigFile, tdns.DefaultCliCfgFile)
	}
	if got := cli.ConfigPathFromArgs([]string{"auth", "ping"}); got != tdns.DefaultCliCfgFile {
		t.Errorf("no --config: the instances are read from %s, want %s", got, tdns.DefaultCliCfgFile)
	}
	if f := rootCmd.PersistentFlags().Lookup("config"); f == nil || !strings.Contains(f.Usage, tdns.DefaultCliCfgFile) {
		t.Errorf("--config help does not name %s", tdns.DefaultCliCfgFile)
	}
}

// The no-config exemptions find the root by its place, not its name: under
// a renamed root, cert and util keys still need no CLI config, and a daemon
// command still does.
func TestNoConfigCommandsUnderARenamedRoot(t *testing.T) {
	keys := &cobra.Command{Use: "keys"}
	gen := &cobra.Command{Use: "generate", Run: func(*cobra.Command, []string) {}}
	keys.AddCommand(gen)
	cli.UtilCmd.AddCommand(keys)
	t.Cleanup(func() { cli.UtilCmd.RemoveCommand(keys) })

	savedUse := rootCmd.Use
	t.Cleanup(func() { rootCmd.Use = savedUse })
	for _, use := range []string{savedUse, "renamed-cli"} {
		rootCmd.Use = use
		find := func(args ...string) *cobra.Command {
			t.Helper()
			c, _, err := rootCmd.Find(args)
			if err != nil {
				t.Fatalf("%s %v: %v", use, args, err)
			}
			return c
		}
		if c := find("cert", "leaf"); !isCertCommand(c) {
			t.Errorf("%s cert leaf: not seen as a cert command", use)
		}
		if c := find("util", "keys", "generate"); !isRootKeysCommand(c) {
			t.Errorf("%s util keys generate: not seen as a keys command", use)
		}
		if c := find("auth", "ping"); isCertCommand(c) || isRootKeysCommand(c) {
			t.Errorf("%s auth ping: exempted from the CLI config", use)
		}
	}
}

// A cert command runs with no CLI config at all: the binary's tree, run in
// a child process (a missing config ends it), with --config naming a file
// that does not exist.
func TestCertRunsWithoutACliConfig(t *testing.T) {
	if os.Getenv("ROOT_TEST_ARGS") != "" {
		rootCmd.SetArgs(strings.Split(os.Getenv("ROOT_TEST_ARGS"), "\x1f"))
		if err := rootCmd.Execute(); err != nil {
			os.Exit(1)
		}
		os.Exit(0)
	}

	dir := t.TempDir()
	certFile := filepath.Join(dir, "c.crt")
	writeTestCert(t, certFile)
	args := []string{"--config", filepath.Join(dir, "no-such-cli-config.yaml"), "cert", "pin", certFile}
	cmd := exec.Command(os.Args[0], "-test.run=^TestCertRunsWithoutACliConfig$")
	cmd.Env = append(os.Environ(), "ROOT_TEST_ARGS="+strings.Join(args, "\x1f"))
	out, err := cmd.CombinedOutput()
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	if err != nil || len(lines[len(lines)-1]) != 44 { // the pin: base64 of a SHA-256
		t.Errorf("%s %s, no CLI config: %v\n%s", rootCmd.Name(), strings.Join(args, " "), err, out)
	}
}

// writeTestCert writes a self-signed certificate to path.
func writeTestCert(t *testing.T, path string) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		t.Fatal(err)
	}
}

// An unknown subcommand under a parent with no Run exits 1 with an error
// and no usage screen, and the parent alone, or with help, prints its help
// and exits 0, before the CLI config is read (--config names a file that
// does not exist): the binary's tree, as Execute prepares it
// (prepareTree), run in a child process.
func TestUnknownSubcommandExitsOne(t *testing.T) {
	if env := os.Getenv("UNKNOWN_TEST_ARGS"); env != "" {
		args := strings.Split(env, "\x1f")
		prepareTree(args)
		rootCmd.SetArgs(args)
		if err := rootCmd.Execute(); err != nil {
			os.Stderr.WriteString("Error: " + err.Error() + "\n") // as cobra.CheckErr
			os.Exit(1)
		}
		os.Exit(0)
	}
	missing := filepath.Join(t.TempDir(), "no-such-cli-config.yaml")
	// The root is named after the binary ($0): here the test binary.
	root := rootCmd.Name()
	for _, tc := range []struct {
		args []string
		code int
		want string
	}{
		{[]string{"auth", "nosuch"}, 1, "Error: unknown command \"nosuch\" for \"" + root + " auth\""},
		{[]string{"auth", "zone", "nosuch"}, 1, "Error: unknown command \"nosuch\" for \"" + root + " auth zone\""},
		{[]string{"auth"}, 0, "Available Commands:"},
		{[]string{"auth", "zone"}, 0, "Available Commands:"},
		{[]string{"auth", "help"}, 0, "Available Commands:"},
		{[]string{"auth", "help", "zone"}, 0, root + " auth zone [command]"},
	} {
		cmd := exec.Command(os.Args[0], "-test.run=^TestUnknownSubcommandExitsOne$")
		cmd.Env = append(os.Environ(), "UNKNOWN_TEST_ARGS="+strings.Join(append([]string{"--config", missing}, tc.args...), "\x1f"))
		out, err := cmd.CombinedOutput()
		code := 0
		if ee, ok := err.(*exec.ExitError); ok {
			code = ee.ExitCode()
		} else if err != nil {
			t.Fatal(err)
		}
		if code != tc.code || !strings.Contains(string(out), tc.want) {
			t.Errorf("%s: exit %d, output:\n%s\nwant exit %d and %q", strings.Join(tc.args, " "), code, out, tc.code, tc.want)
		}
		if tc.code != 0 && (strings.Contains(string(out), "Usage:") || strings.Count(string(out), "Error:") != 1) {
			t.Errorf("%s: output:\n%s\nwant one error line and no usage screen", strings.Join(tc.args, " "), out)
		}
	}
}
