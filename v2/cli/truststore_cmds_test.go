/*
 * Copyright (c) 2026 Johan Stenstam, johani@johani.org
 */
package cli

import (
	"testing"

	"github.com/spf13/cobra"
)

// "truststore sig0 revalidate --keyid 0" names a key: 0 is a key tag like any
// other, which PrepArgs("keyid") reads as "not given". Absent, or outside the
// range of a key tag, is an error.
func TestRequireKeyidFlag(t *testing.T) {
	for _, tc := range []struct {
		name string
		args []string
		ok   bool
	}{
		{"zero given", []string{"--keyid", "0"}, true},
		{"one given", []string{"--keyid", "1"}, true},
		{"highest tag", []string{"--keyid", "65535"}, true},
		{"not given", nil, false},
		{"one too many", []string{"--keyid", "65536"}, false},
		{"negative", []string{"--keyid", "-1"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cmd := &cobra.Command{Use: "revalidate"}
			cmd.Flags().IntVarP(&keyid, "keyid", "", 0, "")
			if err := cmd.ParseFlags(tc.args); err != nil {
				t.Fatal(err)
			}
			if err := requireKeyidFlag(cmd); (err == nil) != tc.ok {
				t.Errorf("%v: got %v, want ok=%v", tc.args, err, tc.ok)
			}
		})
	}
}
