/*
 * Copyright (c) Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */
package cli

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	tdns "github.com/johanix/tdns/v2"
)

// certChildEnv carries the arguments of a cert command for TestCertChild:
// the cert commands end in os.Exit on an error, so they run in a child.
const certChildEnv = "TDNS_TEST_CERT_ARGS"

func TestCertChild(t *testing.T) {
	args := os.Getenv(certChildEnv)
	if args == "" {
		t.Skip("run by runCert only")
	}
	CertCmd.SetArgs(strings.Split(args, "\x1f"))
	if err := CertCmd.Execute(); err != nil {
		os.Exit(2)
	}
	os.Exit(0)
}

// runCert runs "cert <args>" in a child process, returning its output and
// exit status.
func runCert(t *testing.T, args ...string) (string, int) {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestCertChild$")
	cmd.Env = append(os.Environ(), certChildEnv+"="+strings.Join(args, "\x1f"))
	out, err := cmd.CombinedOutput()
	var ee *exec.ExitError
	switch {
	case err == nil:
		return string(out), 0
	case errors.As(err, &ee):
		return string(out), ee.ExitCode()
	}
	t.Fatalf("cert %s: %v", strings.Join(args, " "), err)
	return "", 0
}

// mldsaBuild says whether this test binary can make ML-DSA keys: it can when
// built with Go 1.27 or later.
func mldsaBuild() bool {
	_, err := tdns.GenerateCertKey(tdns.CertAlgMLDSA65)
	return err == nil
}

// readCert is the parts of the certificate at path that these tests check.
func readCert(t *testing.T, path string) *certSummary {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	c, err := tdns.ParseCertPEM(data)
	if err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	return &certSummary{c.Subject.String(), c.Issuer.String(), tdns.SPKISHA256(c), c.IsCA, c.PublicKeyAlgorithm.String()}
}

type certSummary struct {
	subject, issuer, pin string
	isCA                 bool
	keyAlg               string
}

func checkMode(t *testing.T, path string, want os.FileMode) {
	t.Helper()
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != want {
		t.Errorf("%s: mode %v, want %v", path, fi.Mode().Perm(), want)
	}
}

// cert selfsign: a self-signed leaf, its paths and pin printed, its key 0600,
// no issued.log, and nothing overwritten without --force.
func TestCertSelfsign(t *testing.T) {
	dir := t.TempDir()
	crt, key := filepath.Join(dir, "api.test.crt"), filepath.Join(dir, "api.test.key")
	out, rc := runCert(t, "selfsign", "--name", "api.test", "--dns", "api.test", "--ip", "127.0.0.1",
		"--algorithm", "ecdsa-p384", "--out-dir", dir, "--emit-pin")
	if rc != 0 {
		t.Fatalf("selfsign: exit %d:\n%s", rc, out)
	}
	c := readCert(t, crt)
	if c.subject != c.issuer || c.isCA || c.keyAlg != "ECDSA" {
		t.Errorf("selfsign made %+v, want a self-signed ECDSA leaf", c)
	}
	for _, want := range []string{"certificate: " + crt, "private key: " + key, "spki pin (for pins: / +pin=): " + c.pin} {
		if !strings.Contains(out, want) {
			t.Errorf("output does not say %q:\n%s", want, out)
		}
	}
	checkMode(t, crt, 0o644)
	checkMode(t, key, 0o600)
	if _, err := os.Stat(filepath.Join(dir, "issued.log")); err == nil {
		t.Error("selfsign wrote an issued.log, with no CA to log for")
	}
	keyData, _ := os.ReadFile(key)
	k, err := tdns.ParsePrivateKeyPEM(keyData)
	if err != nil {
		t.Fatal(err)
	}
	if ek, ok := k.(*ecdsa.PrivateKey); !ok || ek.Curve != elliptic.P384() {
		t.Errorf("selfsign --algorithm ecdsa-p384 made a %T key", k)
	}

	// Again, without --force: refused, both files as they were.
	before, _ := os.ReadFile(crt)
	if out, rc := runCert(t, "selfsign", "--name", "api.test", "--out-dir", dir); rc == 0 || !strings.Contains(out, "already exists") {
		t.Errorf("selfsign over an existing pair: exit %d:\n%s", rc, out)
	}
	if after, _ := os.ReadFile(crt); string(after) != string(before) {
		t.Error("the certificate was overwritten without --force")
	}
	// Only the key there: refused before a certificate is written next to it.
	os.Remove(crt)
	if out, rc := runCert(t, "selfsign", "--name", "api.test", "--out-dir", dir); rc == 0 || !strings.Contains(out, key+" already exists") {
		t.Errorf("selfsign over an existing key: exit %d:\n%s", rc, out)
	}
	if _, err := os.Stat(crt); err == nil {
		t.Error("a certificate was written next to a key that is not its own")
	}
	// A dangling symlink where the key goes is there too: refused before a
	// certificate is written, where os.Stat would follow it and find nothing.
	dcrt, dkey := filepath.Join(dir, "dangling.test.crt"), filepath.Join(dir, "dangling.test.key")
	if err := os.Symlink(filepath.Join(dir, "missing", "dangling.test.key"), dkey); err != nil {
		t.Fatal(err)
	}
	if out, rc := runCert(t, "selfsign", "--name", "dangling.test", "--out-dir", dir); rc == 0 || !strings.Contains(out, dkey+" already exists") {
		t.Errorf("selfsign over a dangling key symlink: exit %d:\n%s", rc, out)
	}
	if _, err := os.Lstat(dcrt); err == nil {
		t.Error("a certificate was written next to a dangling key symlink")
	}
	// With --force: a new pair.
	if out, rc := runCert(t, "selfsign", "--name", "api.test", "--out-dir", dir, "--force"); rc != 0 {
		t.Fatalf("selfsign --force: exit %d:\n%s", rc, out)
	}
	if n := readCert(t, crt); n.pin == c.pin || n.keyAlg != "Ed25519" {
		t.Errorf("selfsign --force made %+v, want a new ed25519 (the default) pair", n)
	}

	// No CA flags: selfsign has none.
	for _, f := range []string{"ca", "ca-key"} {
		if certSelfsignCmd.Flags().Lookup(f) != nil {
			t.Errorf("selfsign has --%s", f)
		}
	}
}

// Every new algorithm through the commands: ca, leaf (with that CA), csr and
// sign, and selfsign. An ML-DSA one with a build older than Go 1.27 is
// refused, saying so, and writes nothing.
func TestCertCommandsNewAlgorithms(t *testing.T) {
	for _, alg := range []string{"ecdsa-p384", "ml-dsa-65", "ml-dsa-87"} {
		t.Run(alg, func(t *testing.T) {
			dir := t.TempDir()
			refused := strings.HasPrefix(alg, "ml-dsa") && !mldsaBuild()
			out, rc := runCert(t, "ca", "--name", "ca", "--algorithm", alg, "--out-dir", dir)
			if refused {
				if rc == 0 || !strings.Contains(out, alg+" needs a tdns-cli built with Go 1.27 or later") {
					t.Fatalf("ca --algorithm %s with an older Go: exit %d:\n%s", alg, rc, out)
				}
				if entries, _ := os.ReadDir(dir); len(entries) != 0 {
					t.Errorf("a refused ca wrote %d files", len(entries))
				}
				return
			}
			if rc != 0 {
				t.Fatalf("ca: exit %d:\n%s", rc, out)
			}
			ca, caKey := filepath.Join(dir, "ca.crt"), filepath.Join(dir, "ca.key")
			wantAlg := map[string]string{"ecdsa-p384": "ECDSA", "ml-dsa-65": "ML-DSA", "ml-dsa-87": "ML-DSA"}[alg]
			if c := readCert(t, ca); c.keyAlg != wantAlg || !c.isCA {
				t.Fatalf("ca made %+v", c)
			}
			run := func(args ...string) string {
				t.Helper()
				out, rc := runCert(t, args...)
				if rc != 0 {
					t.Fatalf("cert %s: exit %d:\n%s", strings.Join(args, " "), rc, out)
				}
				return out
			}
			run("leaf", "--ca", ca, "--ca-key", caKey, "--name", "leaf.test", "--dns", "leaf.test",
				"--algorithm", alg, "--out-dir", dir, "--client")
			run("csr", "--name", "remote.test", "--dns", "remote.test", "--algorithm", alg, "--out-dir", dir)
			run("sign", "--ca", ca, "--ca-key", caKey, "--csr", filepath.Join(dir, "remote.test.csr"),
				"--out-dir", dir)
			run("selfsign", "--name", "self.test", "--algorithm", alg, "--out-dir", dir)
			for _, n := range []string{"leaf.test", "remote.test", "self.test"} {
				c := readCert(t, filepath.Join(dir, n+".crt"))
				if c.keyAlg != wantAlg || c.isCA {
					t.Errorf("%s: %+v, want an %s leaf", n, c, wantAlg)
				}
				keyData, err := os.ReadFile(filepath.Join(dir, n+".key"))
				if err != nil {
					t.Fatal(err)
				}
				k, err := tdns.ParsePrivateKeyPEM(keyData)
				if err != nil {
					t.Fatalf("%s key: %v", n, err)
				}
				// The pin of the certificate is the pin of the key it was
				// made for: for remote.test, the CSR's key.
				crtData, _ := os.ReadFile(filepath.Join(dir, n+".crt"))
				cert, _ := tdns.ParseCertPEM(crtData)
				if !k.Public().(interface{ Equal(crypto.PublicKey) bool }).Equal(cert.PublicKey) {
					t.Errorf("%s: the certificate is not for its key", n)
				}
			}
			if c := readCert(t, filepath.Join(dir, "self.test.crt")); c.subject != c.issuer {
				t.Errorf("selfsign: issuer %s, subject %s", c.issuer, c.subject)
			}
		})
	}
}

func TestCertAlgorithmHelp(t *testing.T) {
	for _, c := range []struct {
		name string
		long string
		flag string
	}{
		{"cert", CertCmd.Long, ""},
		{"selfsign", certSelfsignCmd.Long, certSelfsignCmd.Flags().Lookup("algorithm").Usage},
		{"ca", "", certCaCmd.Flags().Lookup("algorithm").Usage},
		{"leaf", "", certLeafCmd.Flags().Lookup("algorithm").Usage},
		{"csr", "", certCsrCmd.Flags().Lookup("algorithm").Usage},
		{"init", "", certInitCmd.Flags().Lookup("algorithm").Usage},
	} {
		if c.long != "" {
			for _, want := range []string{"ecdsa-p384", "ml-dsa-65", "ml-dsa-87", "Go 1.27", "NSD, BIND and Unbound", "XoT"} {
				if !strings.Contains(c.long, want) {
					t.Errorf("%s help does not say %q", c.name, want)
				}
			}
		}
		if c.flag != "" && !strings.Contains(c.flag, "ecdsa-p384 | rsa2048 | ml-dsa-65 | ml-dsa-87") {
			t.Errorf("%s --algorithm: %q", c.name, c.flag)
		}
	}
	if !strings.Contains(CertCmd.Long, "cert selfsign") {
		t.Error("cert help does not list selfsign")
	}
	if f := certSelfsignCmd.Flags().Lookup("algorithm"); f.DefValue != "ed25519" {
		t.Errorf("selfsign --algorithm default %q, want ed25519", f.DefValue)
	}
}

// client init makes a P-384 pair unless --algorithm names another.
func TestClientInitDefaultsToP384(t *testing.T) {
	if f := newClientInitCmd().Flags().Lookup("algorithm"); f == nil || f.DefValue != "ecdsa-p384" {
		t.Fatalf("client init --algorithm: %+v, want default ecdsa-p384", f)
	}
	dir := t.TempDir()
	cert, key := filepath.Join(dir, "c.crt"), filepath.Join(dir, "c.key")
	if _, _, err := ensureClientCert(cert, key, "anna", defaultClientCertAlg); err != nil {
		t.Fatal(err)
	}
	keyData, _ := os.ReadFile(key)
	k, err := tdns.ParsePrivateKeyPEM(keyData)
	if err != nil {
		t.Fatal(err)
	}
	if ek, ok := k.(*ecdsa.PrivateKey); !ok || ek.Curve != elliptic.P384() {
		t.Fatalf("client init made a %T key, want ECDSA P-384", k)
	}
	certData, _ := os.ReadFile(cert)
	c, err := tdns.ParseCertPEM(certData)
	if err != nil {
		t.Fatal(err)
	}
	if want := time.Now().AddDate(5, 0, 0); c.NotAfter.After(want) || c.NotAfter.Before(want.Add(-time.Hour)) {
		t.Errorf("client init cert valid until %v, want five years from now", c.NotAfter)
	}
	if _, err := loadClientCert(CliClientConf{Cert: cert, Key: key}); err != nil {
		t.Errorf("the P-384 pair does not load: %v", err)
	}

	// Another algorithm on request; ML-DSA only with a Go 1.27 build.
	for _, alg := range []tdns.CertAlgorithm{tdns.CertAlgEd25519, tdns.CertAlgMLDSA65} {
		c, k := filepath.Join(dir, string(alg)+".crt"), filepath.Join(dir, string(alg)+".key")
		_, made, err := ensureClientCert(c, k, "anna", alg)
		if alg == tdns.CertAlgMLDSA65 && !mldsaBuild() {
			if err == nil || !strings.Contains(err.Error(), "Go 1.27") {
				t.Errorf("%s with an older Go: err = %v, want the Go 1.27 refusal", alg, err)
			}
			if _, serr := os.Stat(k); serr == nil {
				t.Errorf("%s: a refused pair left a key", alg)
			}
			continue
		}
		if err != nil || !made {
			t.Fatalf("%s: %v %v", alg, made, err)
		}
		if _, err := loadClientCert(CliClientConf{Cert: c, Key: k}); err != nil {
			t.Errorf("%s: the pair does not load: %v", alg, err)
		}
	}
}
