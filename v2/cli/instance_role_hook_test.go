package cli

import (
	"slices"
	"strings"
	"testing"

	"github.com/spf13/cobra"
)

// downstreamFactory stands in for a downstream CLI's tree factory (tdns-mp's
// NewSignerTree, say). Its tree has a command this package has none of
// (mplist), so a test can tell it from a tdns tree, and it records every call.
type downstreamFactory struct {
	calls [][2]string
}

func (f *downstreamFactory) newTree(use, role string) *cobra.Command {
	f.calls = append(f.calls, [2]string{use, role})
	tree := TagRole(&cobra.Command{Use: use, Short: "a downstream daemon"}, role)
	tree.AddCommand(&cobra.Command{Use: "mplist", Run: func(*cobra.Command, []string) {}})
	return tree
}

// A downstream CLI registers its roles and tree factories from its init(),
// and this package's WireInstanceTrees then wires that CLI's instances: with
// the downstream tree, under the entry's name, with the entry's name as its
// client key, and with a client built for it. That is what lets tdns-mpcli
// drop its own copy of the wiring. An upstream role (agent) takes the
// downstream factory in place of tdns's own.
func TestDownstreamInstanceRoleIsWired(t *testing.T) {
	withCleanRoleRegistry(t)

	// The downstream package's init().
	signer, agent := &downstreamFactory{}, &downstreamFactory{}
	RegisterRole("signer", "signer")
	RegisterInstanceRole("signer", signer.newTree)
	RegisterRole("agent", "agent")
	RegisterInstanceRole("agent", agent.newTree)

	// The downstream root, with each role's own tree; its entry is the one
	// named after the role.
	root := &cobra.Command{Use: "tdns-mpcli"}
	root.AddCommand(TagRole(&cobra.Command{Use: "signer"}, "signer"))
	root.AddCommand(TagRole(&cobra.Command{Use: "agent"}, "agent"))

	entries := []ApiDetails{
		{Name: "signer", ConfigFile: "/etc/tdns/tdns-mpsigner.yaml"},
		{Name: "signer2", Role: "signer", ConfigFile: "/etc/tdns/signer2.yaml"},
		{Name: "agent2", Role: "agent", ConfigFile: "/etc/tdns/agent2.yaml"},
	}
	if w := WireInstanceTrees(root, entries); len(w) != 0 {
		t.Fatalf("downstream instances warned: %v", w)
	}

	for _, tc := range []struct {
		f    *downstreamFactory
		name string
	}{{signer, "signer2"}, {agent, "agent2"}} {
		if want := [][2]string{{tc.name, tc.name}}; !slices.Equal(tc.f.calls, want) {
			t.Errorf("%s: factory calls %v, want %v", tc.name, tc.f.calls, want)
		}
		// The downstream tree is routed to, and its commands reach the
		// instance's own client.
		cmd, _, err := root.Find([]string{tc.name, "mplist"})
		if err != nil {
			t.Fatalf("%s mplist: %v", tc.name, err)
		}
		if cmd.Name() != "mplist" {
			t.Fatalf("%s mplist found %q, want the downstream command", tc.name, cmd.CommandPath())
		}
		if got := RoleForCmd(cmd); got != tc.name {
			t.Errorf("%s mplist targets %q, want %q", tc.name, got, tc.name)
		}
		if got := GetClientKeyFromParent(tc.name); got != tc.name {
			t.Errorf("role %q maps to client key %q, want %q", tc.name, got, tc.name)
		}
	}

	// InitApiClients builds a client for the role's entry and for each wired
	// instance. Before the hook a downstream CLI's instances got none: its
	// own copy of the wiring was not what this package asks.
	var names []string
	for _, e := range clientEntries(entries) {
		names = append(names, e.Name)
	}
	if want := []string{"signer", "signer2", "agent2"}; !slices.Equal(names, want) {
		t.Errorf("client entries %v, want %v", names, want)
	}

	// A role nobody registered is still refused, and the refusal lists the
	// downstream roles among the known ones.
	other := &cobra.Command{Use: "tdns-mpcli"}
	w := WireInstanceTrees(other, []ApiDetails{{Name: "combiner2", Role: "combiner"}})
	if len(w) != 1 || !strings.Contains(w[0], "has no command tree") || !strings.Contains(w[0], "signer") {
		t.Errorf("unregistered role: warnings %v, want one naming signer among the known roles", w)
	}
}

// A role registered with no name or no factory would fail at wiring time, in
// the operator's hands; it fails at init instead, in the developer's.
func TestRegisterInstanceRoleNeedsARoleAndAFactory(t *testing.T) {
	withCleanRoleRegistry(t)
	for _, tc := range []struct {
		name    string
		role    string
		newTree func(use, role string) *cobra.Command
	}{
		{"no role", "", NewAuthTree},
		{"no factory", "signer", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			defer func() {
				if recover() == nil {
					t.Errorf("RegisterInstanceRole(%q, ...) did not panic", tc.role)
				}
			}()
			RegisterInstanceRole(tc.role, tc.newTree)
		})
	}
	if _, ok := knownInstanceRoles["signer"]; ok {
		t.Error("a nil factory was registered")
	}
	if _, ok := knownInstanceRoles[""]; ok {
		t.Error("an empty role was registered")
	}
}
