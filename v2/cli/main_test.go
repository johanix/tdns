package cli

import (
	"os"
	"testing"

	tdns "github.com/johanix/tdns/v2"
)

// initBinaries are the roles' binaries (RoleDaemon.Binary) as init()
// registered them, which TestMain clears: for the test of the defaults.
var initBinaries = map[string]string{}

func TestMain(m *testing.M) {
	// The advice names the tool as tdns-cli, not as the test binary ($0).
	ToolName = "tdns-cli"
	// No default admin socket in /var/run: a test that wants one sets
	// apiserver.socket, or tdns.DefaultApiSocketDir to a directory of its own.
	tdns.DefaultApiSocketDir = ""
	// No test may start a daemon binary installed on this host: daemon
	// start and restart run the role's binary for an entry with no
	// command:, so every role's is cleared. A test that wants one sets it,
	// to a file of its own.
	for r, d := range roleDaemons {
		initBinaries[r] = d.Binary
		d.Binary = ""
		roleDaemons[r] = d
	}
	os.Exit(m.Run())
}
