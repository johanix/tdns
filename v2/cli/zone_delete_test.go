/*
 * Copyright (c) Johan Stenstam, johani@johani.org
 */

package cli

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	tdns "github.com/johanix/tdns/v2"
	"github.com/spf13/cobra"
)

// zone delete has --keep-keys, off unless given, in the auth tree and in the
// agent's.
func TestZoneDeleteKeepKeysFlag(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want bool
	}{
		{args: []string{"-z", "example."}, want: false},
		{args: []string{"-z", "example.", "--keep-keys"}, want: true},
	} {
		// Fresh trees per case: a parsed command keeps its flag values.
		for tree, zoneCmd := range map[string]*cobra.Command{
			"auth":  NewZoneCmd("auth"),
			"agent": NewAgentZoneCmd("agent"),
		} {
			del := findSub(t, zoneCmd, "delete")
			// Parse only: Run would talk to a daemon.
			if err := del.ParseFlags(tc.args); err != nil {
				t.Fatalf("%s zone delete %v: %v", tree, tc.args, err)
			}
			if got, err := del.Flags().GetBool("keep-keys"); err != nil || got != tc.want {
				t.Errorf("%s zone delete %v: --keep-keys = %v (error %v), want %v", tree, tc.args, got, err, tc.want)
			}
		}
	}
}

func zoneDeleteOutput(r tdns.ZoneRemoval) []string {
	return zoneDeleteLines(tdns.ZoneResponse{Msg: r.Msg(), Warnings: r.Warnings(), Removal: &r})
}

// What the operator reads: verdict first, then the warning.
func TestZoneDeleteLines(t *testing.T) {
	for _, tc := range []struct {
		name string
		r    tdns.ZoneRemoval
		want []string
	}{
		{
			name: "keys deleted, DS not known",
			r:    tdns.ZoneRemoval{Zone: "example.com.", DnssecKeys: 3, Sig0Keys: 1},
			want: []string{
				"zone example.com. deleted, with its keys: 3 DNSSEC, 1 SIG(0)",
				"WARNING: if the parent has a DS for example.com., it matches no key here",
				"  now: validating resolvers treat the zone as bogus until the DS is",
				"  removed or replaced",
			},
		},
		{
			name: "keys deleted, DS seen",
			r: tdns.ZoneRemoval{Zone: "example.com.", DnssecKeys: 2,
				ParentDS: tdns.ParentDSSeen, ParentDSAt: "2026-11-24T10:00:00Z"},
			want: []string{
				"zone example.com. deleted, with its keys: 2 DNSSEC, 0 SIG(0)",
				"WARNING: the parent had a DS for example.com. at the last poll",
				"  (2026-11-24T10:00:00Z); it matches no key here now: validating",
				"  resolvers treat the zone as bogus until the DS is removed or replaced",
			},
		},
		{
			name: "keys deleted, no DS at the last poll",
			r: tdns.ZoneRemoval{Zone: "example.com.", DnssecKeys: 2,
				ParentDS: tdns.ParentDSNone, ParentDSAt: "2026-11-24T10:00:00Z"},
			want: []string{
				"zone example.com. deleted, with its keys: 2 DNSSEC, 0 SIG(0)",
				"the parent had no DS for example.com. at the last poll",
				"  (2026-11-24T10:00:00Z)",
				"WARNING: if the parent has a DS for example.com., it matches no key here",
				"  now: validating resolvers treat the zone as bogus until the DS is",
				"  removed or replaced",
			},
		},
		{
			name: "keys kept",
			r:    tdns.ZoneRemoval{Zone: "example.com.", KeepKeys: true, DnssecKeys: 3, Sig0Keys: 1},
			want: []string{
				"zone example.com. deleted; its keys were kept: 3 DNSSEC, 1 SIG(0)",
				"the kept keys belong to no zone now; a re-add takes them back",
			},
		},
		{
			name: "keys not deleted",
			r:    tdns.ZoneRemoval{Zone: "example.com.", KeysError: "KeyDB.Begin timed out waiting"},
			want: []string{
				"zone example.com. deleted, but its keys were not: KeyDB.Begin timed out",
				"  waiting",
				"delete them by hand; \"keystore sig0 list\" shows the SIG(0) key IDs:",
				"  keystore dnssec clear --zone example.com. --force",
				"  keystore sig0 delete --zone example.com. --keyid <keyid>",
			},
		},
		{
			name: "no keys",
			r:    tdns.ZoneRemoval{Zone: "example.com."},
			want: []string{"zone example.com. deleted; it had no DNSSEC or SIG(0) keys"},
		},
		{
			name: "no keys, zone file removal not on disk",
			r: tdns.ZoneRemoval{Zone: "example.com.",
				ZoneFilesNotSynced: []string{"/var/tdns/zones/example.com.zone"}},
			want: []string{
				"zone example.com. deleted; it had no DNSSEC or SIG(0) keys",
				"zone file removal not on disk; a crash can bring it back",
				"a later add then loads it; if it is back, remove it:",
				"  rm -- /var/tdns/zones/example.com.zone",
			},
		},
		{
			name: "keys deleted, zone file removals not on disk",
			r: tdns.ZoneRemoval{Zone: "example.com.", DnssecKeys: 3, Sig0Keys: 1,
				ZoneFilesNotSynced: []string{"/var/tdns/zones/example.com.zone", "/etc/tdns/primaries/example.com"}},
			want: []string{
				"zone example.com. deleted, with its keys: 3 DNSSEC, 1 SIG(0)",
				"zone file removals not on disk; a crash can bring them back",
				"a later add then loads them; if they are back, remove them:",
				"  rm -- /var/tdns/zones/example.com.zone",
				"  rm -- /etc/tdns/primaries/example.com",
				"WARNING: if the parent has a DS for example.com., it matches no key here",
				"  now: validating resolvers treat the zone as bogus until the DS is",
				"  removed or replaced",
			},
		},
		{
			name: "removal not on disk",
			r: tdns.ZoneRemoval{Zone: "example.com.",
				NotSynced: "the new dynamic config file is in place, but could not be synced to disk: input/output error"},
			want: []string{
				"zone example.com. deleted, but a crash could bring it back: the new",
				"  dynamic config file is in place, but could not be synced to disk:",
				"  input/output error",
				"its keys were kept, and must stay until the removal is on disk",
				"it is on disk once the daemon logs \"wrote dynamic config file\" for a",
				"  later zone add, modify or delete; a rewrite it could not sync logs an",
				"  error instead, even when the command succeeds",
				"then, unless zone example.com. has been added again (a re-add takes the",
				"  keys back), delete them; \"keystore sig0 list\" shows the SIG(0) key",
				"  IDs:",
				"  keystore dnssec clear --zone example.com. --force",
				"  keystore sig0 delete --zone example.com. --keyid <keyid>",
			},
		},
		{
			name: "removal not on disk, keys kept",
			r: tdns.ZoneRemoval{Zone: "example.com.", KeepKeys: true,
				NotSynced: "the new dynamic config file is in place, but could not be synced to disk: input/output error"},
			want: []string{
				"zone example.com. deleted, but a crash could bring it back: the new",
				"  dynamic config file is in place, but could not be synced to disk:",
				"  input/output error",
				"its keys were kept, as asked; a re-add takes them back",
			},
		},
		{
			name: "removal not on disk, zone file kept",
			r: tdns.ZoneRemoval{Zone: "example.com.", ZoneFiles: []string{"/var/tdns/zones/example.com.zone"},
				NotSynced: "the new dynamic config file is in place, but could not be synced to disk: input/output error"},
			want: []string{
				"zone example.com. deleted, but a crash could bring it back: the new",
				"  dynamic config file is in place, but could not be synced to disk:",
				"  input/output error",
				"its keys and its zone file were kept, and must stay until the removal is",
				"  on disk",
				"it is on disk once the daemon logs \"wrote dynamic config file\" for a",
				"  later zone add, modify or delete; a rewrite it could not sync logs an",
				"  error instead, even when the command succeeds",
				"then, unless zone example.com. has been added again (a re-add takes them",
				"  back), delete the keys, and remove its zone file on the server;",
				"  \"keystore sig0 list\" shows the SIG(0) key IDs:",
				"  keystore dnssec clear --zone example.com. --force",
				"  keystore sig0 delete --zone example.com. --keyid <keyid>",
				"  rm -- /var/tdns/zones/example.com.zone",
			},
		},
		{
			name: "removal not on disk, keys and zone files kept",
			r: tdns.ZoneRemoval{Zone: "example.com.", KeepKeys: true,
				ZoneFiles: []string{"/var/tdns/zones/example.com.zone", "/etc/tdns/primaries/example.com"},
				NotSynced: "the new dynamic config file is in place, but could not be synced to disk: input/output error"},
			want: []string{
				"zone example.com. deleted, but a crash could bring it back: the new",
				"  dynamic config file is in place, but could not be synced to disk:",
				"  input/output error",
				"its keys were kept, as asked; a re-add takes them back",
				"its zone files stay until the removal is on disk",
				"it is on disk once the daemon logs \"wrote dynamic config file\" for a",
				"  later zone add, modify or delete; a rewrite it could not sync logs an",
				"  error instead, even when the command succeeds",
				"then, unless zone example.com. has been added again (a re-add takes them",
				"  back), remove them on the server:",
				"  rm -- /var/tdns/zones/example.com.zone",
				"  rm -- /etc/tdns/primaries/example.com",
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := zoneDeleteOutput(tc.r)
			if strings.Join(got, "\n") != strings.Join(tc.want, "\n") {
				t.Errorf("got:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(tc.want, "\n"))
			}
		})
	}
}

// No line is wider than 72 characters, whatever the zone's name, and the
// first one is the verdict.
func TestZoneDeleteLinesWidth(t *testing.T) {
	zone := "a-rather-long-label.customer-zones.provisioning.example.com."
	for _, r := range []tdns.ZoneRemoval{
		{Zone: zone, DnssecKeys: 3, Sig0Keys: 1},
		{Zone: zone, DnssecKeys: 3, ParentDS: tdns.ParentDSSeen, ParentDSAt: "2026-11-24T10:00:00Z"},
		{Zone: zone, DnssecKeys: 3, ParentDS: tdns.ParentDSNone, ParentDSAt: "2026-11-24T10:00:00Z"},
		{Zone: zone, KeepKeys: true, DnssecKeys: 3, Sig0Keys: 1},
		{Zone: zone, KeysError: "KeyDB.Begin timed out waiting"},
		{Zone: zone, KeepKeys: true, KeysError: "count DNSSEC keys: disk I/O error"},
		{Zone: zone, DnssecKeys: 3, NotSynced: "the new dynamic config file is in place, but could not be synced to disk: input/output error"},
		{Zone: zone, ZoneFiles: []string{"/var/tdns/zones/" + zone + "zone"}, NotSynced: "the new dynamic config file is in place, but could not be synced to disk: input/output error"},
		{Zone: zone, KeepKeys: true, ZoneFiles: []string{"/var/tdns/zones/" + zone + "zone"}, NotSynced: "the new dynamic config file is in place, but could not be synced to disk: input/output error"},
		{Zone: zone},
		{Zone: zone, ZoneFilesNotSynced: []string{"/var/tdns/zones/" + zone + "zone"}},
		{Zone: zone, KeepKeys: true, ZoneFilesNotSynced: []string{"/var/tdns/zones/" + zone + "zone", "/etc/tdns/primaries/" + zone}},
	} {
		lines := zoneDeleteOutput(r)
		// A name this long can push "deleted" onto the continuation line.
		if text := strings.Join(strings.Fields(strings.Join(lines, " ")), " "); !strings.HasPrefix(text, "zone "+zone+" deleted") {
			t.Errorf("%+v: the first line is not the verdict:\n%s", r, strings.Join(lines, "\n"))
		}
		for _, l := range lines {
			// A command to copy stays whole (TestZoneDeleteCommandsStayWhole).
			if len(l) > zoneDeleteLineWidth && !strings.HasPrefix(l, "  keystore ") && !strings.HasPrefix(l, "  rm -- ") {
				t.Errorf("%+v: line of %d characters: %q", r, len(l), l)
			}
		}
	}
}

// The commands that finish a key delete by hand, after a failed one or
// after an unsynced removal, are printed whole, however long the zone's
// name: a wrapped one would run without its zone.
func TestZoneDeleteCommandsStayWhole(t *testing.T) {
	zone := "a-rather-long-label.customer-zones.provisioning.example.com."
	for _, r := range []tdns.ZoneRemoval{
		{Zone: zone, KeysError: "KeyDB.Begin timed out waiting"},
		{Zone: zone, DnssecKeys: 3, NotSynced: "the new dynamic config file is in place, but could not be synced to disk: input/output error"},
	} {
		lines := zoneDeleteOutput(r)
		for _, want := range []string{
			"  keystore dnssec clear --zone " + zone + " --force",
			"  keystore sig0 delete --zone " + zone + " --keyid <keyid>",
		} {
			found := false
			for _, l := range lines {
				if l == want {
					found = true
				}
			}
			if !found {
				t.Errorf("%+v: no line %q in:\n%s", r, want, strings.Join(lines, "\n"))
			}
		}
	}
}

// A zone name a shell would change is quoted in those commands, so that a
// pasted one acts on the zone deleted: "*.example." could expand to a file
// named for another zone. An ordinary name prints as it stands
// (TestZoneDeleteCommandsStayWhole).
func TestZoneDeleteCommandsQuoteTheZone(t *testing.T) {
	for zone, quoted := range map[string]string{
		"*.example.":    `'*.example.'`,
		"it's.example.": `'it'\''s.example.'`,
	} {
		for _, r := range []tdns.ZoneRemoval{
			{Zone: zone, KeysError: "KeyDB.Begin timed out waiting"},
			{Zone: zone, NotSynced: "the new dynamic config file is in place, but could not be synced to disk: input/output error"},
		} {
			lines := zoneDeleteOutput(r)
			for _, want := range []string{
				"  keystore dnssec clear --zone " + quoted + " --force",
				"  keystore sig0 delete --zone " + quoted + " --keyid <keyid>",
			} {
				if !slices.Contains(lines, want) {
					t.Errorf("%+v: no line %q in:\n%s", r, want, strings.Join(lines, "\n"))
				}
			}
		}
	}
}

// A delete refused while a SIG(0) key rollover of the zone runs is printed
// wrapped to 72 characters, saying why and to try again.
func TestZoneDeleteRefusalWidth(t *testing.T) {
	zone := "a-rather-long-label.customer-zones.provisioning.example.com."
	err := fmt.Errorf("zone %s not deleted: a SIG(0) key rollover is in progress; try again when it finishes", zone)
	// Printed by the shared daemon-error printer (part B), as a JSON
	// reply's ErrorMsg.
	lines := strings.Split(daemonErrorText("tdns-auth", &daemonError{msg: err.Error()}), "\n")
	for _, l := range lines {
		if len(l) > zoneDeleteLineWidth {
			t.Errorf("line of %d characters: %q", len(l), l)
		}
	}
	text := strings.Join(strings.Fields(strings.Join(lines, " ")), " ")
	if want := "zone " + zone + " not deleted: a SIG(0) key rollover is in progress; try again when it finishes"; !strings.Contains(text, want) {
		t.Errorf("the refusal reads:\n%s", strings.Join(lines, "\n"))
	}
}

// A reply whose removal report does not decode in full is no report: the
// delete prints the decode error, as it did before there were reports,
// rather than what decoded of the report and an exit with no reason.
func TestZoneDeleteUndecodedReportIsNoReport(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"AppName":"tdns-auth","Error":true,"ErrorMsg":"keys not deleted",` +
			`"Removal":{"zone":"example.com.","dnsseckeys":"three"}}`))
	}))
	t.Cleanup(srv.Close)
	api := tdns.NewClientWithOptions("auth", srv.URL+"/api/v1",
		tdns.ClientOptions{Pins: []string{tdns.SPKISHA256(srv.Certificate())}})
	cr, err := SendZoneCommand(api, tdns.ZonePost{Command: "delete", Zone: "example.com."})
	if err == nil || !strings.Contains(err.Error(), "json.Unmarshal") {
		t.Fatalf("the error is %v, want the decode error", err)
	}
	// RunZoneDelete prints the report instead of the error when there is one.
	if cr.Removal != nil {
		t.Errorf("a report decoded in part came back: %+v", *cr.Removal)
	}
}
