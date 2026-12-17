package cli

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	tdns "github.com/johanix/tdns/v2"
)

// withToolName runs the test as a binary called name.
func withToolName(t *testing.T, name string) {
	t.Helper()
	saved := ToolName
	t.Cleanup(func() { ToolName = saved })
	ToolName = name
}

// The advice names the tool through ToolName, so a renamed binary prints
// its own name: the command lines, the new file's header and the refusal
// of a file it does not edit.
func TestAdviceFollowsToolName(t *testing.T) {
	asToolRun(t)
	withToolName(t, "other-cli")
	if got := cliFor(tdns.DefaultCliCfgFile); got != "other-cli" {
		t.Errorf("cliFor(default) = %q, want other-cli", got)
	}
	if got := cliFor("/tmp/lab.yaml"); got != "other-cli --config /tmp/lab.yaml" {
		t.Errorf("cliFor(/tmp/lab.yaml) = %q", got)
	}
	var r clientRefusal
	savedEntries := allEntries
	t.Cleanup(func() { allEntries = savedEntries })
	allEntries = nil
	if err := missingEntry("auth", "auth"); !errors.As(err, &r) || !strings.HasPrefix(r.fix, "other-cli config add ") {
		t.Errorf("missingEntry fix = %q, want it to start with other-cli", r.fix)
	}
	if h := newCliConfigHeader(); !strings.Contains(h, "# other-cli configuration.") || !strings.Contains(h, "`other-cli config add") || strings.Contains(h, "tdns-cli") {
		t.Errorf("header names another tool:\n%s", h)
	}
	if msg := errFlowApiservers.Error(); !strings.Contains(msg, "which other-cli does not edit") {
		t.Errorf("errFlowApiservers = %q", msg)
	}
}

// Root's client certificate is the host's, not the tool's: renaming the
// binary must not move it, or root would lose TCP access with "no usable
// client certificate" until the pair was moved by hand.
func TestRootClientCertIgnoresToolName(t *testing.T) {
	withToolName(t, "other-cli")
	cert, key := defaultClientCertPaths(0)
	if cert != "/etc/tdns/certs/client.crt" || key != "/etc/tdns/certs/client.key" {
		t.Errorf("root's pair = %s, %s; want /etc/tdns/certs/client.{crt,key}", cert, key)
	}
	// The user's home is theirs to name, even after a tool: only the path
	// below it is the CLI's choice.
	home := "/home/tdns-cli"
	t.Setenv("HOME", home)
	cert, key = defaultClientCertPaths(1000)
	if filepath.Base(cert) != "client.crt" || filepath.Base(key) != "client.key" ||
		!strings.HasSuffix(filepath.Dir(cert), filepath.Join(".config", "tdns", "certs")) {
		t.Errorf("a user's pair = %s, %s; want ~/.config/tdns/certs/client.{crt,key}", cert, key)
	}
	below := func(p string) string {
		rel, err := filepath.Rel(home, p)
		if err != nil || strings.HasPrefix(rel, "..") {
			t.Errorf("%s is not below %s", p, home)
		}
		return rel
	}
	for _, p := range []string{below(cert), below(key), rootClientCert, rootClientKey} {
		if strings.Contains(p, "other-cli") || strings.Contains(p, "tdns-cli") {
			t.Errorf("%s names a tool", p)
		}
	}
}

// ToolName is $0 as it was run, path and all, so that a renamed binary's
// advice names it; gen-docs takes the base name (Johan, 2026-12-16).
func TestToolNameIsDollarZero(t *testing.T) {
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"/usr/local/bin/foobar", "config", "list"}, "/usr/local/bin/foobar"},
		{[]string{"foobar"}, "foobar"},
		{[]string{"./build/tdns-cli", "--config", "x.yaml", "gen-docs"}, "tdns-cli"},
		{[]string{"./build/tdns-cli", "-v", "gen-docs", "--dir", "d"}, "tdns-cli"},
		{[]string{"./build/tdns-cli", "--config=x.yaml", "gen-docs"}, "tdns-cli"},
		// A flag's value is not the gen-docs command: the advice keeps
		// the path the binary was run as.
		{[]string{"./build/foobar", "config", "check", "--name", "gen-docs"}, "./build/foobar"},
		{nil, "tdns-cli"},
	} {
		if got := toolName(c.args); got != c.want {
			t.Errorf("toolName(%q) = %q, want %q", c.args, got, c.want)
		}
	}
}

// ToolName is $0, which may be a path (./tdns-cli): the CLI config is
// still written, its temporary file named after the base name.
func TestWriteFileAtomicToolNamePath(t *testing.T) {
	withToolName(t, "./build/tdns-cli")
	p := filepath.Join(t.TempDir(), "tdns-cli.yaml")
	writeFile(t, p, "old\n")
	if err := writeFileAtomic(p, []byte("new\n")); err != nil {
		t.Fatalf("writeFileAtomic as ./build/tdns-cli: %v", err)
	}
	if b, _ := os.ReadFile(p); string(b) != "new\n" {
		t.Errorf("%s holds %q", p, b)
	}
}

// $0 with a space in its path is quoted where a command line is printed
// for the operator to run, so that it runs as pasted; the prose that names
// the tool keeps it as it is.
func TestAdviceQuotesToolName(t *testing.T) {
	asToolRun(t)
	withToolName(t, "/tmp/tdns tools/foobar")
	const q = "'/tmp/tdns tools/foobar'"
	if got := cliFor(DefaultCliConfigFile); got != q {
		t.Errorf("cliFor(default) = %q, want %s", got, q)
	}
	if got := cliFor("/tmp/lab.yaml"); got != q+" --config /tmp/lab.yaml" {
		t.Errorf("cliFor(/tmp/lab.yaml) = %q", got)
	}
	if got := configUpdateIntro(); !strings.Contains(got, "\n  "+q+" config update ") {
		t.Errorf("config update's examples:\n%s", got)
	}
	if h := newCliConfigHeader(); !strings.Contains(h, "`"+q+" config add ") || !strings.HasPrefix(h, "# /tmp/tdns tools/foobar configuration.") {
		t.Errorf("header:\n%s", h)
	}
	out := captureStdout(t, func() { printMweNextSteps("auth", "auth", "/opt/tdns/libexec/tdns-auth", "/etc/tdns/tdns-auth.yaml") })
	if !strings.Contains(out, "\n   "+q+" config add /etc/tdns/tdns-auth.yaml\n") ||
		!strings.Contains(out, "\n   /opt/tdns/libexec/tdns-auth --config /etc/tdns/tdns-auth.yaml\n") {
		t.Errorf("mwe next steps:\n%s", out)
	}
}
