// Package interop tests v2/xfr as a primary against real BIND 9 and NSD
// secondaries on this machine. See README.md. Every test is skipped unless
// XFR_INTEROP=1.
package interop

import (
	"crypto/rand"
	"encoding/base64"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"text/template"
	"time"

	"github.com/johanix/tdns/v2/xfr"
	"github.com/miekg/dns"
)

func requireRig(t *testing.T) {
	t.Helper()
	if os.Getenv("XFR_INTEROP") != "1" {
		t.Skip("set XFR_INTEROP=1 to run against named and nsd")
	}
}

func binary(t *testing.T, name string) string {
	t.Helper()
	if p := os.Getenv("XFR_INTEROP_" + strings.ToUpper(name)); p != "" {
		return p
	}
	if p, err := exec.LookPath(name); err == nil {
		return p
	}
	p := "/opt/local/sbin/" + name
	if _, err := os.Stat(p); err != nil {
		t.Fatalf("no %s: set XFR_INTEROP_%s to its path", name, strings.ToUpper(name))
	}
	return p
}

// freePort returns a port of 127.0.0.1 that was free for UDP and TCP just now.
func freePort(t *testing.T) int {
	t.Helper()
	for range 50 {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		pc, err := net.ListenPacket("udp", l.Addr().String())
		port := l.Addr().(*net.TCPAddr).Port
		l.Close()
		if err != nil {
			continue
		}
		pc.Close()
		return port
	}
	t.Fatal("no port free for both UDP and TCP")
	return 0
}

// --- TSIG keys ---

type tsigKey struct{ Name, Alg, Secret string }

func newKey(name, alg string) tsigKey {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return tsigKey{Name: name, Alg: alg, Secret: base64.StdEncoding.EncodeToString(b)}
}

func (k tsigKey) xfrKey() xfr.Key { return xfr.Key{Algorithm: dns.Fqdn(k.Alg), Secret: k.Secret} }

// --- processes ---

// guard runs "$@" and sends it SIGTERM when stdin closes: on stop, and also when
// the test process dies without running its cleanups (a -timeout panic).
const guard = `exec 3<&0
"$@" </dev/null 3<&- &
child=$!
( cat <&3 >/dev/null; kill -TERM $child ) 2>/dev/null &
exec 3<&-
wait $child`

type process struct {
	name  string
	cmd   *exec.Cmd
	stdin io.WriteCloser
	done  chan struct{}
}

func startProcess(t *testing.T, name, output, path string, args ...string) *process {
	t.Helper()
	out, err := os.OpenFile(output, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("/bin/sh", append([]string{"-c", guard, "guard", path}, args...)...)
	cmd.Stdout, cmd.Stderr = out, out
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	p := &process{name: name, cmd: cmd, stdin: stdin, done: make(chan struct{})}
	go func() {
		_ = cmd.Wait()
		out.Close()
		close(p.done)
	}()
	return p
}

func (p *process) running() bool {
	select {
	case <-p.done:
		return false
	default:
		return true
	}
}

// pgid is the process group of this one nameserver and its children.
func (p *process) pgid() int { return p.cmd.Process.Pid }

// stop ends this process and its children, and nothing else: they are alone in
// their process group.
func (p *process) stop(t *testing.T) {
	t.Helper()
	_ = p.stdin.Close()
	select {
	case <-p.done:
	case <-time.After(60 * time.Second):
		t.Errorf("%s did not stop on SIGTERM; killing its process group", p.name)
		_ = syscall.Kill(-p.pgid(), syscall.SIGKILL)
		<-p.done
	}
	for range 100 {
		if syscall.Kill(-p.pgid(), 0) != nil {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Errorf("%s left processes behind; killing its process group", p.name)
	_ = syscall.Kill(-p.pgid(), syscall.SIGKILL)
}

// --- secondaries ---

// secZone is one zone as a secondary is configured with it.
type secZone struct {
	Name string
	Addr string // the primary's address
	Port int
	Key  tsigKey // the zero value: unsigned
	UDP  bool    // NSD only: ask for IXFR over UDP first
}

func (z secZone) File() string { return z.Name + "db" }

type secondary struct {
	t     *testing.T
	Label string
	Kind  string // "bind" or "nsd"
	Dir   string
	Port  int
	Zones []secZone
	proc  *process
}

func newSecondary(t *testing.T, kind, label string, zones ...secZone) *secondary {
	t.Helper()
	s := &secondary{t: t, Label: label, Kind: kind, Dir: t.TempDir(), Port: freePort(t), Zones: zones}
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("--- tail of %s log ---\n%s", s.Label, tail(s.log(), 60))
		}
		s.stop()
	})
	return s
}

func newBIND(t *testing.T, label string, zones ...secZone) *secondary {
	t.Helper()
	return newSecondary(t, "bind", label, zones...)
}

func newNSD(t *testing.T, label string, zones ...secZone) *secondary {
	t.Helper()
	return newSecondary(t, "nsd", label, zones...)
}

func (s *secondary) addr() string { return net.JoinHostPort("127.0.0.1", strconv.Itoa(s.Port)) }

// LogPath holds named's stderr (it runs with -g) or NSD's log file.
func (s *secondary) LogPath() string { return filepath.Join(s.Dir, s.Kind+".log") }

// Keys is every key the zones name, once.
func (s *secondary) Keys() []tsigKey {
	var out []tsigKey
	seen := map[string]bool{}
	for _, z := range s.Zones {
		if z.Key.Name != "" && !seen[z.Key.Name] {
			seen[z.Key.Name] = true
			out = append(out, z.Key)
		}
	}
	return out
}

// start writes the configuration, starts the nameserver and waits until it
// answers. Started again after stop, it has the files it left.
func (s *secondary) start() {
	t := s.t
	t.Helper()
	name, tmpl := "named", "named.conf.tmpl"
	if s.Kind == "nsd" {
		name, tmpl = "nsd", "nsd.conf.tmpl"
	}
	conf := filepath.Join(s.Dir, name+".conf")
	f, err := os.Create(conf)
	if err != nil {
		t.Fatal(err)
	}
	err = template.Must(template.ParseFiles(filepath.Join("testdata", tmpl))).Execute(f, s)
	f.Close()
	if err != nil {
		t.Fatal(err)
	}
	args, output := []string{"-g", "-d", "3", "-c", conf}, s.LogPath()
	if s.Kind == "nsd" {
		args, output = []string{"-d", "-c", conf}, filepath.Join(s.Dir, "output")
	}
	s.proc = startProcess(t, s.Label, output, binary(t, name), args...)

	m := new(dns.Msg)
	m.SetQuestion("rig.invalid.", dns.TypeSOA)
	c := &dns.Client{Timeout: 200 * time.Millisecond}
	for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline) && s.proc.running(); {
		if _, _, err := c.Exchange(m, s.addr()); err == nil {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	out, _ := os.ReadFile(filepath.Join(s.Dir, "output"))
	t.Fatalf("%s did not come up:\n%s\n%s", s.Label, tail(string(out), 40), tail(s.log(), 40))
}

func (s *secondary) stop() {
	if s.proc != nil {
		s.proc.stop(s.t)
		s.proc = nil
	}
}

func (s *secondary) log() string {
	b, _ := os.ReadFile(s.LogPath())
	return string(b)
}

// logAt is the length of the log now, for grep from there on.
func (s *secondary) logAt() int { return len(s.log()) }

// grep returns the lines logged after from that match pattern.
func (s *secondary) grep(from int, pattern string) []string {
	return grepString(s.log()[from:], pattern)
}

func tail(s string, lines int) string {
	all := strings.Split(strings.TrimRight(s, "\n"), "\n")
	if len(all) > lines {
		all = all[len(all)-lines:]
	}
	return strings.Join(all, "\n")
}

func grepString(text, pattern string) []string {
	re := regexp.MustCompile(pattern)
	var out []string
	for _, line := range strings.Split(text, "\n") {
		if re.MatchString(line) {
			out = append(out, line)
		}
	}
	return out
}

func firstLines(lines []string, n int) []string { return lines[:min(n, len(lines))] }
