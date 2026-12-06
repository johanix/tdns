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

// The advice the shared commands print names this binary: the root's name
// and cli.ToolName must agree, or every printed command line names another
// tool.
func TestRootNameIsToolName(t *testing.T) {
	if rootCmd.Name() != cli.ToolName {
		t.Errorf("root is %q but the advice names %q", rootCmd.Name(), cli.ToolName)
	}
}

// tdns-cli reads /etc/tdns/tdns-cli.yaml when --config is not given: the
// file tdns-cli-legacy reads too, and the one its advice leaves --config out
// for.
func TestDefaultCliConfigIsTdnsCli(t *testing.T) {
	if rootCmd.Name() != "tdns-cli" {
		t.Errorf("root is %q, want tdns-cli", rootCmd.Name())
	}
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
