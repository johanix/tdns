/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */
package dog

import (
	"os/exec"
	"slices"
	"strings"
	"testing"
)

// The package is for programs that do not want the servers: it must not pull
// in tdns/v2, nor the database and config libraries that come with it.
func TestNoServerDependencies(t *testing.T) {
	out, err := exec.Command("go", "list", "-deps", ".").Output()
	if err != nil {
		t.Fatalf("go list -deps: %v", err)
	}
	deps := strings.Fields(string(out))
	if !slices.Contains(deps, "github.com/johanix/tdns/v2/dog") {
		t.Fatalf("go list -deps does not list the package itself: %v", deps)
	}
	for _, bad := range []string{
		"github.com/johanix/tdns/v2",
		"github.com/mattn/go-sqlite3",
		"github.com/spf13/viper",
	} {
		if slices.Contains(deps, bad) {
			t.Errorf("the package depends on %s", bad)
		}
	}
}
