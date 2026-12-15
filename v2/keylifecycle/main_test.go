package keylifecycle

import (
	"os"
	"testing"

	tdns "github.com/johanix/tdns/v2"
	core "github.com/johanix/tdns/v2/core"
)

// TestMain sets up what tdns's own TestMain does, and registers this package
// as the default key lifecycle, so the signing, keystore and DS paths that
// ask the lifecycle reach it.
func TestMain(m *testing.M) {
	tdns.DefaultPublishCadence = 0
	tdns.DefaultApiSocketDir = ""
	tdns.RegisterKeyLifecycle(tdnsKeyLifecycle{})
	os.Exit(m.Run())
}

func init() {
	tdns.RegisterKeyStateFlags(map[string]tdns.KeyRowFlags{
		ownerStateMpdist:   {Pub: true},
		ownerStateForeign:  {Pub: true},
		ownerStateMpremove: {},
	})
	// HSYNCPARAM is a private RR type that must be registered before
	// dns.NewRR can parse it.
	_ = core.RegisterHsyncparamRR()
}
