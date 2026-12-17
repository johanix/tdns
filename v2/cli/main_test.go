package cli

import (
	"os"
	"testing"

	tdns "github.com/johanix/tdns/v2"
)

func TestMain(m *testing.M) {
	// The advice names the tool as tdns-cli, not as the test binary ($0).
	ToolName = "tdns-cli"
	// No default admin socket in /var/run: a test that wants one sets
	// apiserver.socket, or tdns.DefaultApiSocketDir to a directory of its own.
	tdns.DefaultApiSocketDir = ""
	// No test can start a daemon binary installed on this host by
	// default: daemon start and restart run only an entry's command:
	// (Johan, 2026-12-17), and every test's entries name files of their
	// own.
	os.Exit(m.Run())
}
