/*
 * Copyright (c) 2026 Johan Stenstam, johani@johani.org
 */
package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	tdns "github.com/johanix/tdns/v2"
	cli "github.com/johanix/tdns/v2/cli"
)

// runToolChild runs the binary's tree with args, as Execute runs it
// (prepareTree), in a child process: config mwe and config check end it
// on a refusal or a FAIL. HOME is home, so your client certificate is
// made there, and the daemons' admin sockets are looked for in sockDir.
// It returns the output and the exit code.
func runToolChild(t *testing.T, home, sockDir string, args []string) (string, int) {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestConfigMweCliConfigClashRunsAsPrinted$")
	cmd.Env = append(os.Environ(), "HOME="+home, "MWE_CLASH_SOCKDIR="+sockDir,
		"MWE_CLASH_ARGS="+strings.Join(args, "\x1f"))
	out, err := cmd.CombinedOutput()
	if ee, ok := err.(*exec.ExitError); ok {
		return string(out), ee.ExitCode()
	} else if err != nil {
		t.Fatal(err)
	}
	return string(out), 0
}

// printedCommands are the commands of the tool that out prints, each on
// lines of its own indented by three spaces and continued with " \",
// joined into one line each.
func printedCommands(out string) []string {
	var cmds []string
	lines := strings.Split(out, "\n")
	for i := 0; i < len(lines); i++ {
		if !strings.HasPrefix(lines[i], "   "+cli.ToolName+" ") {
			continue
		}
		c := strings.TrimSpace(lines[i])
		for strings.HasSuffix(c, " \\") && i+1 < len(lines) {
			i++
			c = strings.TrimSuffix(c, "\\") + strings.TrimSpace(lines[i])
		}
		cmds = append(cmds, c)
	}
	return cmds
}

// printedArgs are the arguments of the one command of out that has word
// in it, without the tool's name.
func printedArgs(t *testing.T, out, word string) []string {
	t.Helper()
	for _, c := range printedCommands(out) {
		if strings.Contains(c, word) {
			if strings.ContainsAny(c, `'"`) {
				t.Fatalf("the command is quoted, which this test does not parse: %s", c)
			}
			return strings.Fields(c)[1:]
		}
	}
	t.Fatalf("no command with %q printed:\n%s", word, out)
	return nil
}

// A CLI config that is not there yet, at the path of the MWE's daemon
// config or of its access file, is refused before anything is written, as
// is an offer of a --name whose file the CLI config is. The command
// offered, run as printed, makes the MWE, and the config check it prints,
// run as printed, passes.
func TestConfigMweCliConfigClashRunsAsPrinted(t *testing.T) {
	if env := os.Getenv("MWE_CLASH_ARGS"); env != "" {
		tdns.DefaultApiSocketDir = os.Getenv("MWE_CLASH_SOCKDIR")
		initGlobals()
		args := strings.Split(env, "\x1f")
		prepareTree(args)
		rootCmd.SetArgs(args)
		if err := rootCmd.Execute(); err != nil {
			os.Stderr.WriteString("Error: " + err.Error() + "\n") // as cobra.CheckErr
			os.Exit(1)
		}
		os.Exit(0)
	}

	for _, tc := range []struct {
		what, cli, name string
		// first is a run with another CLI config that makes tdns-auth.yaml.
		first bool
		want  string // in the refusal
	}{
		{what: "the daemon config", cli: "tdns-auth.yaml",
			want: "the daemon config of the MWE, is the CLI config"},
		{what: "the access file", cli: "tdns-auth-access.yaml",
			want: "the access file of the MWE, is the CLI config"},
		{what: "the daemon config with a name", cli: "tdns-auth-x.yaml", name: "x",
			want: "the daemon config of the MWE, is the CLI config"},
		{what: "the offered name's daemon config", cli: "tdns-auth-auth2.yaml", first: true,
			want: "tdns-auth.yaml exists"},
	} {
		t.Run(tc.what, func(t *testing.T) {
			base := t.TempDir()
			home, dir := filepath.Join(base, "home"), filepath.Join(base, "etc")
			// config add needs the daemon's admin socket path, and asks it:
			// nothing answers, so the daemon is stopped. Short, as a socket
			// path is.
			sockDir, err := os.MkdirTemp("/tmp", "mwe")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { os.RemoveAll(sockDir) })
			for _, d := range []string{home, dir} {
				if err := os.MkdirAll(d, 0o755); err != nil {
					t.Fatal(err)
				}
			}
			mwe := []string{"config", "mwe", "--role", "auth", "--dir", dir}
			if tc.first {
				args := append([]string{"--config", filepath.Join(base, "cli.yaml")}, mwe...)
				if out, code := runToolChild(t, home, sockDir, args); code != 0 {
					t.Fatalf("the first run: exit %d\n%s", code, out)
				}
			}
			if tc.name != "" {
				mwe = append(mwe, "--name", tc.name)
			}
			before, err := os.ReadDir(dir)
			if err != nil {
				t.Fatal(err)
			}
			cfg := filepath.Join(dir, tc.cli)
			out, code := runToolChild(t, home, sockDir, append([]string{"--config", cfg}, mwe...))
			if code != 1 || !strings.Contains(strings.Join(strings.Fields(out), " "), tc.want) {
				t.Fatalf("exit %d, output:\n%s\nwant exit 1 and %q", code, out, tc.want)
			}
			if after, err := os.ReadDir(dir); err != nil || len(after) != len(before) {
				t.Fatalf("the refused run wrote in %s: %v, %v", dir, after, err)
			}

			offered := printedArgs(t, out, " config mwe ")
			if offered[0] != "--config" || offered[1] != cfg {
				t.Fatalf("the offered command does not run with --config %s: %v", cfg, offered)
			}
			out, code = runToolChild(t, home, sockDir, offered)
			if code != 0 {
				t.Fatalf("the offered command %v: exit %d\n%s", offered, code, out)
			}
			if fi, err := os.Stat(cfg); err != nil || fi.Size() == 0 {
				t.Fatalf("the offered command made no CLI config %s: %v\n%s", cfg, err, out)
			}
			entries, err := cli.ReadApiServers(cfg)
			if err != nil || len(entries) != 1 || entries[0].ConfigFile == cfg ||
				tdns.ApiAccessFilePath("", entries[0].ConfigFile) == cfg {
				t.Fatalf("the CLI config %s has %+v (%v); want one entry, of a daemon config that is not it", cfg, entries, err)
			}

			check := printedArgs(t, out, " config check")
			out, code = runToolChild(t, home, sockDir, check)
			if code != 0 || !strings.Contains(out, "Result: 0 FAIL") {
				t.Errorf("the printed config check %v: exit %d\n%s", check, code, out)
			}
		})
	}
}
