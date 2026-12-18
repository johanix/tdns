/*
 * Copyright (c) Johan Stenstam, johani@johani.org
 */

package tdns

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestReadDaemonConfigView: tdns-cli's typed read of a daemon config
// follows include: files (or not, mainOnly), reads service.binary and the
// apiserver: block as the daemon types them, sees an imrengine: block
// whatever its case, refuses a value the daemon would not decode, and does
// not decode the sections it has no use for.
func TestReadDaemonConfigView(t *testing.T) {
	saved := DefaultApiSocketDir
	t.Cleanup(func() { DefaultApiSocketDir = saved })
	DefaultApiSocketDir = ""

	dir := t.TempDir()
	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	write("api.yaml", "apiserver:\n   addresses: [ 127.0.0.1:8989 ]\n   socket: /var/run/x.sock\n")
	main := write("tdns-auth.yaml", `include:
   - api.yaml
service:
   name: TDNS-AUTH
   binary: /usr/local/libexec/tdns-auth
listeners:
   addresses: [ 127.0.0.1:5354 ]
   ports:
      dot: [ 853 ]
# Not this reader's: a zone it cannot decode, a tdns-mp block.
zones: notalist
multi-provider:
   active: true
`)

	v, err := ReadDaemonConfigView(main, false)
	if err != nil {
		t.Fatal(err)
	}
	if v.Service.Name != "TDNS-AUTH" || v.Service.Binary != "/usr/local/libexec/tdns-auth" {
		t.Errorf("service %+v", v.Service)
	}
	if len(v.ApiServer.Addresses) != 1 || v.ApiServer.Addresses[0] != "127.0.0.1:8989" || v.ApiServer.Socket != "/var/run/x.sock" {
		t.Errorf("apiserver from the include: %+v", v.ApiServer)
	}
	if len(v.Listeners.Ports.DoT) != 1 || v.Listeners.Ports.DoT[0] != 853 {
		t.Errorf("listeners.ports %+v", v.Listeners.Ports)
	}
	if v.HasImrEngine {
		t.Error("an imrengine: block where there is none")
	}

	// The main file alone: the include's apiserver: block is not read.
	m, err := ReadDaemonConfigView(main, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(m.ApiServer.Addresses) != 0 || m.Service.Binary != "/usr/local/libexec/tdns-auth" {
		t.Errorf("main file only: %+v", m)
	}

	// A tdns-imr config: an imrengine: block in another case, a service:
	// block with only binary:, and the socket and access file worked out
	// from the file name, as the daemon does.
	imr := write("tdns-imr.yaml", "service:\n   binary: /usr/local/libexec/tdns-imr\nImrEngine:\n   active: true\napiserver:\n   addresses: [ 127.0.0.1:8075 ]\n")
	v, err = ReadDaemonConfigView(imr, false)
	if err != nil {
		t.Fatal(err)
	}
	if !v.HasImrEngine || v.Service.Name != "" || v.Service.Binary != "/usr/local/libexec/tdns-imr" {
		t.Errorf("imr: %+v", v)
	}
	if want := ApiAccessFilePath("", imr); v.ApiServer.AccessFile != want {
		t.Errorf("imr access file %q, want %q", v.ApiServer.AccessFile, want)
	}

	// A value the daemon would not decode: a scalar where it wants a list,
	// a quoted port where it wants a number.
	for name, body := range map[string]string{
		"scalar.yaml": "apiserver:\n   addresses: 127.0.0.1:8989\n",
		"quoted.yaml": "listeners:\n   ports:\n      dot: [ \"853\" ]\n",
	} {
		if _, err := ReadDaemonConfigView(write(name, body), false); err == nil || !strings.Contains(err.Error(), "error decoding config") {
			t.Errorf("%s: err %v, want a decode error", name, err)
		}
	}

	// An include: that is not there: an error, and the main file alone
	// still reads.
	broken := write("broken.yaml", "include:\n   - nosuch.yaml\nservice:\n   binary: /bin/sh\n")
	if _, err := ReadDaemonConfigView(broken, false); err == nil {
		t.Error("a missing include: read without error")
	}
	if v, err := ReadDaemonConfigView(broken, true); err != nil || v.Service.Binary != "/bin/sh" {
		t.Errorf("main file only of a broken include: %+v, %v", v, err)
	}
}

// A config the daemon refuses at load for a moved key (dnsengine:, an
// imrengine: listener key, a stub server's alpn:) does not read here
// either, with the daemon's words: restart checks the config with this
// reader before it stops the running daemon (configFileProblem). In an
// include: file too, and with mainOnly in the main file.
func TestReadDaemonConfigViewRefusesMovedKeys(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	api := "apiserver:\n   addresses: [ 127.0.0.1:8989 ]\n"
	for _, tc := range []struct {
		name, body, want string
	}{
		{"dnsengine", api + "dnsengine:\n   addresses: [ 127.0.0.1:53 ]\n", "the dnsengine: block is gone"},
		{"imr-listener", api + "imrengine:\n   addresses: [ 127.0.0.1:53 ]\n", "imrengine.addresses moved to listeners.addresses"},
		{"stub-alpn", api + "IMRENGINE:\n   stubs:\n      - zone: example.\n        servers:\n           - name: ns.example.\n             alpn: [ dot ]\n", "alpn: is no longer supported"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			main := write(tc.name+".yaml", tc.body)
			for _, mainOnly := range []bool{false, true} {
				if _, err := ReadDaemonConfigView(main, mainOnly); err == nil || !strings.Contains(err.Error(), tc.want) || !strings.Contains(err.Error(), main) {
					t.Errorf("mainOnly %v: err = %v; want the daemon's refusal, naming %s", mainOnly, err, main)
				}
			}
			inc := write(tc.name+"-inc.yaml", strings.TrimPrefix(tc.body, api))
			top := write(tc.name+"-top.yaml", "include:\n   - "+inc+"\n"+api)
			if _, err := ReadDaemonConfigView(top, false); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("in an include: file: err = %v; want the daemon's refusal", err)
			}
		})
	}
}
