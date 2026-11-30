/*
 * Copyright (c) 2026 Johan Stenstam, johani@johani.org
 *
 * bulk-export / bulk-import for the three keystore classes.
 *
 * The keystore lives in a SQLite file, which is a bad home for material that
 * has to outlive the machine: it cannot be reviewed, diffed or committed, and
 * losing it loses every key for every zone the server signs. These two commands
 * move a selected subset out to a reviewable directory and back again — see
 * v2/keystore_manifest.go for the on-disk shape and v2/keystore_bulk.go for the
 * import's create-if-absent rule.
 */

package cli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/spf13/cobra"

	tdns "github.com/johanix/tdns/v2"
)

// bulkFlags holds one command tree's flag targets. addBulkCommands runs once
// per class in the same process, so package-level targets would be shared by
// all three registrations: correct today only because every registration writes
// the same zero default and one command runs per invocation, and silently
// wrong the moment any class wants a different default. The surrounding
// commands in keystore_cmds.go already scope their targets this way.
type bulkFlags struct {
	dest      string
	format    string
	src       string
	dir       string
	state     string
	noBackup  bool
	force     bool
	skipUnsup bool
	selExact  []string
	selSubtre []string

	// bulk-convert --from cascade
	from        string
	stateFiles  []string
	keysDir     string
	allowRoll   bool
	multiSigner bool
}

// addBulkCommands hangs bulk-export/bulk-import off a class's command tree.
// class is "dnssec", "sig0" or "tsig"; the flag names differ for tsig because
// its keys are named, not zone-scoped.
func addBulkCommands(parent *cobra.Command, role, class string) {
	f := &bulkFlags{}
	exactHelp, subtreeHelp := "Zone to include (repeatable)",
		"Include this zone and everything below it (repeatable)"
	exactFlag, subtreeFlag := "zone", "zones"
	// Shadow the inherited -z/--zone with our repeatable form, shorthand and
	// all: leaving the shorthand behind makes `-z x` an error on exactly the
	// commands where it reads most naturally.
	exactShorthand := "z"
	if class == "tsig" {
		exactHelp, subtreeHelp = "TSIG key name to include (repeatable)",
			"Include this name and everything below it (repeatable)"
		exactFlag, subtreeFlag = "key", "keys"
		exactShorthand = "" // TSIG keys are named, not zone-scoped; -z would be a lie
	}

	bulkExport := &cobra.Command{
		Use:   "bulk-export",
		Short: fmt.Sprintf("Export %s keys from the keystore to a directory", classLabel(class)),
		Long: fmt.Sprintf(`Export %s keys to --dest as BIND-convention key files plus a manifest
that carries what those files cannot (key state, rollover timestamps).

Selection is additive: --%s takes one exact name, --%s takes a name and
everything below it, and both may be repeated. Subtree matching is on label
boundaries, so --%s pq.dnslab does not match notpq.dnslab. With no selector at
all, the whole class is exported.

Re-exporting into a directory MERGES: entries for keys not covered by this
run are left in place, so several exports can populate one directory.

With --format jwk (DNSSEC and SIG(0)) each private key is written as a JWK
in K<name>+<alg>+<keyid>.jwk instead of a .private file. A key that has no
JWK form -- an algorithm without one, or an ML-DSA key stored without its
seed (by a tdns release before the seed form) -- fails the run; such a key
can still be exported with --format pem or --format bind, or replaced through
a rollover. --skip-unsupported leaves such keys out instead: it prints one
WARNING line per key on stderr (zone, keyid, algorithm, reason) and a closing
line with the number of keys NOT written by this run, and still exits 0; files
already in the directory from an earlier export are left as they are. A key written as
a JWK with algorithm 200 or 201 (ML-DSA-65/-87, the dnssec-algorithms
registry's numbers, not IANA's) gets a WARNING on stderr; the export
succeeds.`,
			classLabel(class), exactFlag, subtreeFlag, subtreeFlag),
		Run: func(cmd *cobra.Command, args []string) {
			bulkExportRun(role, class, f)
		},
	}
	bulkExport.Flags().StringVar(&f.dest, "dest", "", "Directory to write keys and manifest to")
	// Not for TSIG: a TSIG secret is not a private key and has no bind
	// private-key file, so the flag would be accepted and then ignored.
	if class != "tsig" {
		bulkExport.Flags().StringVar(&f.format, "format", tdns.KeyFormatPEM, keyFormatHelp)
		bulkExport.Flags().BoolVar(&f.skipUnsup, "skip-unsupported", false,
			"With --format jwk: leave out keys that have no JWK form instead of failing, with a WARNING per key on stderr")
	}
	bulkExport.Flags().StringArrayVarP(&f.selExact, exactFlag, exactShorthand, nil, exactHelp)
	bulkExport.Flags().StringArrayVar(&f.selSubtre, subtreeFlag, nil, subtreeHelp)
	bulkExport.MarkFlagRequired("dest")

	bulkImport := &cobra.Command{
		Use:   "bulk-import",
		Short: fmt.Sprintf("Import %s keys from a directory into the keystore", classLabel(class)),
		Long: fmt.Sprintf(`Import every %s key described by --src/manifest.yaml.

A key that is not in the keystore is inserted. A key that is already there
with identical content is left alone. A key that is already there with
DIFFERENT content is reported and SKIPPED: the running keystore outranks a
file that may be arbitrarily stale, and silently overwriting it is how a stale
export un-rolls a rolled key.

--force flips that last case to overwrite, which is what you want when
recovering a keystore you know to be wrong.`, classLabel(class)) + bulkImportCaveatFor(class),
		Run: func(cmd *cobra.Command, args []string) {
			bulkImportRun(role, class, f)
		},
	}
	bulkImport.Flags().StringVar(&f.src, "src", "", "Directory to read keys and manifest from")
	bulkImport.Flags().BoolVar(&f.force, "force", false,
		"Overwrite keystore entries that differ (default: report and skip them)")
	bulkImport.MarkFlagRequired("src")

	parent.AddCommand(bulkExport, bulkImport)

	// TSIG keys have no key files -- the secret travels in the manifest -- so
	// there is nothing for a file converter to do.
	if class == "tsig" {
		return
	}

	// SIG(0) has neither a .state file to read nor a --from flag, so the parts
	// of the help that describe those are DNSSEC's alone.
	stateDoc := `Key state comes from bind's .state file (9.16+, dnssec-policy zones), mapped
onto tdns's states. A key with no .state file has no state to read, and it is
not guessed -- pass --state to say which one applies. Guessing wrong is how a
retired key gets published again.`
	cascadeDoc := `

--from cascade (DNSSEC only) converts the keys of zones signed by NLnet Labs'
Cascade, so a zone moves to tdns with the same keys and the parent's DS is left
as it is. Give each zone's dnst state file with --state-file (in Cascade's
keys-dir, <zone>.state) and a NEW directory with --dest: Cascade's files are
only read, never rewritten. The state file decides each key's tdns state, and
the conversion is refused unless the result reproduces the DNSKEY RRset and DS
set Cascade serves. A key roll in progress is refused unless
--allow-roll-in-progress; another signer's key in the DNSKEY RRset is refused
unless --multi-signer (the target is tdns-mpsigner, which takes such keys from
its incoming zone). See docs/2026-09-16-cascade-key-migration.md.`
	stateHelp := "Key state for keys with no .state file (required only for those; --from bind)"
	fromBind := " (--from bind)"
	if class == "sig0" {
		stateDoc = `SIG(0) keys are not managed by dnssec-policy, so there is no key state to
read: a .state file beside a key is ignored. --state names the state that
every key the run converts gets: created, published, active or retired. It is
required whenever there is a key to convert, because it is not guessed:
guessing wrong is how a retired key gets published again.`
		cascadeDoc = ""
		stateHelp = "Key state for every key converted: created, published, active or retired (required)"
		fromBind = ""
	}

	bulkConvert := &cobra.Command{
		Use:   "bulk-convert",
		Short: fmt.Sprintf("Convert a directory of bind9 %s keys into one tdns can pre-load", classLabel(class)),
		Long: fmt.Sprintf(`Convert bind9-generated %s keys in --dir into the form keystore.preload reads.

Two things stand between dnssec-keygen output and a pre-loadable directory: the
private half is in bind's own format rather than PKCS#8 PEM, and there is no
manifest, without which pre-load refuses the directory outright.

This rewrites each .private in place as PEM, keeping the original alongside as
.private.orig, and writes the manifest. The .key files are NOT touched: they
already hold the public RR in exactly the form tdns exports.

%s

Runs entirely locally: no daemon, no API, no keystore. That is the point --
these directories are built and committed before the server that serves them
exists. Re-running is safe; already-converted keys are left alone.%s`, classLabel(class), stateDoc, cascadeDoc),
		Run: func(cmd *cobra.Command, args []string) {
			bulkConvertRun(class, f)
		},
	}
	bulkConvert.Flags().StringVar(&f.dir, "dir", "", "Directory of bind9 key files to convert in place"+fromBind)
	bulkConvert.Flags().StringVar(&f.state, "state", "", stateHelp)
	bulkConvert.Flags().BoolVar(&f.noBackup, "no-backup", false,
		"Do not keep the original bind-format key as .private.orig"+fromBind)
	if class == "dnssec" {
		bulkConvert.Short = "Convert DNSSEC keys written by bind9 or Cascade into a directory tdns can pre-load"
		bulkConvert.Flags().StringVar(&f.from, "from", "bind", "Signer that wrote the keys: bind or cascade")
		bulkConvert.Flags().StringArrayVar(&f.stateFiles, "state-file", nil,
			"Cascade: a zone's dnst state file, <keys-dir>/<zone>.state (repeatable)")
		bulkConvert.Flags().StringVar(&f.dest, "dest", "", "Cascade: new directory to write the converted keys and manifest to")
		bulkConvert.Flags().StringVar(&f.keysDir, "keys-dir", "",
			"Cascade: where the key files are, when not beside the state file")
		bulkConvert.Flags().BoolVar(&f.allowRoll, "allow-roll-in-progress", false,
			"Cascade: convert a zone with a key roll in progress (tdns does not continue the roll)")
		bulkConvert.Flags().BoolVar(&f.multiSigner, "multi-signer", false,
			"Cascade: accept other signers' keys in the DNSKEY RRset; the target is tdns-mpsigner")
	}

	parent.AddCommand(bulkConvert)
}

// bulkConvertFlagsError checks that the flags given fit the --from chosen,
// before anything is read.
func bulkConvertFlagsError(class string, f *bulkFlags) error {
	switch f.from {
	case "", "bind":
		if f.dir == "" {
			return fmt.Errorf("--dir is required")
		}
		if len(f.stateFiles) > 0 || f.dest != "" || f.keysDir != "" || f.allowRoll || f.multiSigner {
			return fmt.Errorf("--state-file, --dest, --keys-dir, --allow-roll-in-progress and --multi-signer apply only to --from cascade")
		}
	case "cascade":
		if class != "dnssec" {
			return fmt.Errorf("--from cascade converts DNSSEC keys only")
		}
		if len(f.stateFiles) == 0 {
			return fmt.Errorf("--from cascade needs at least one --state-file")
		}
		if f.dest == "" {
			return fmt.Errorf("--from cascade needs --dest: Cascade's own files are never rewritten")
		}
		if f.dir != "" || f.state != "" || f.noBackup {
			return fmt.Errorf("--dir, --state and --no-backup apply only to --from bind")
		}
	default:
		return fmt.Errorf("unknown --from %q (want bind or cascade)", f.from)
	}
	return nil
}

func bulkConvertRun(class string, f *bulkFlags) {
	if err := bulkConvertFlagsError(class, f); err != nil {
		fmt.Printf("Error: %v\n", err)
		os.Exit(1)
	}
	if f.from == "cascade" {
		cascadeConvertRun(f)
		return
	}

	// The destination holds private keys and is about to hold more of them in a
	// second form. Same check the export path makes, and for the same reason:
	// MkdirAll's mode is not involved here at all, so an existing 0755 course
	// directory would otherwise go unremarked.
	if mode, leaks, err := tdns.DirLeaksBeyondOwner(f.dir); err != nil {
		fmt.Printf("Error: cannot check permissions on %s: %v\n", f.dir, err)
		os.Exit(1)
	} else if leaks {
		fmt.Printf("WARNING: %s is mode %04o, i.e. readable beyond its owner, and holds\n"+
			"         private key material. Run 'chmod 700 %s'\n"+
			"         unless that exposure is intended.\n", f.dir, mode, f.dir)
	}

	ds, err := tdns.ConvertBindKeyDir(f.dir, tdns.BindConvertOptions{
		Class:        class,
		DefaultState: f.state,
		Backup:       !f.noBackup,
	})
	if err != nil {
		fmt.Printf("Error: %v\n", err)
		// Only claim the directory is untouched when it actually is. Validation
		// failures happen before anything is written, and saying so tells the
		// operator to fix the cause and re-run. But a phase-2 failure means
		// earlier keys were already rewritten, and reporting THAT as "unchanged"
		// would be a confident lie about the one state that cannot be diagnosed
		// by looking at the directory.
		var partial *tdns.PartialConvertError
		if errors.As(err, &partial) {
			// MAY have changed, not HAS. The failure happened after writing
			// began, but which keys got as far as being rewritten depends on
			// where in the loop it stopped, and claiming more than that is how
			// the previous version of this message came to be wrong in the
			// other direction.
			fmt.Printf("\nThe failure happened after writing began, so this directory MAY be\n" +
				"partially converted: some keys may now hold PEM while others are\n" +
				"still in bind format.\n")
			if len(ds) > 0 {
				fmt.Printf("Keys this run planned to convert:\n")
				printConvertDispositions(ds)
			}
			fmt.Printf("Check the .private files against any .private.orig beside them before\n" +
				"re-running. Re-running is safe in itself: an already-converted key is\n" +
				"left alone, and an existing .private.orig is never overwritten.\n")
		} else {
			fmt.Printf("Nothing was converted; the directory is unchanged.\n")
		}
		os.Exit(1)
	}

	converted, skipped := printConvertDispositions(ds)
	fmt.Printf("Converted %d %s key(s) in %s; %d left alone.\n",
		converted, classLabel(class), f.dir, skipped)
	if converted > 0 {
		if f.noBackup {
			fmt.Printf("The bind-format originals were NOT kept (--no-backup).\n")
		} else {
			fmt.Printf("The bind-format originals are kept as *.private.orig -- still private keys.\n")
		}
		fmt.Printf("Point keystore.preload.%s at this directory to load them at startup.\n", class)
	}
}

func cascadeConvertRun(f *bulkFlags) {
	ds, err := tdns.ConvertCascadeKeys(tdns.CascadeConvertOptions{
		StateFiles:          f.stateFiles,
		KeysDir:             f.keysDir,
		Dest:                f.dest,
		AllowRollInProgress: f.allowRoll,
		MultiSigner:         f.multiSigner,
	})
	if err != nil {
		fmt.Printf("Error: %v\n", err)
		// A refusal comes before anything is written, and the dispositions it
		// returns say "converted" for keys that were only planned; printing
		// them above "Nothing was written" would contradict it. The error names
		// the key that stopped the run.
		var partial *tdns.PartialConvertError
		if errors.As(err, &partial) {
			fmt.Printf("\nThe failure happened after writing began, so %s MAY hold some of the\n"+
				"keys and an out-of-date manifest. Cascade's own files were not touched.\n"+
				"Re-running into the same directory is safe.\n", f.dest)
			if len(ds) > 0 {
				fmt.Printf("Keys this run planned to convert:\n")
				printCascadeDispositions(ds)
			}
		} else {
			fmt.Printf("Nothing was written. Cascade's own files were not touched.\n")
		}
		os.Exit(1)
	}

	converted, skipped := printCascadeDispositions(ds)
	fmt.Printf("Converted %d DNSSEC key(s) into %s; %d not converted.\n", converted, f.dest, skipped)
	if converted > 0 {
		// The keys are written by now, so a failed check is a warning, not an
		// exit: the operator still needs to know the mode was not checked.
		if mode, leaks, err := tdns.DirLeaksBeyondOwner(f.dest); err != nil {
			fmt.Printf("WARNING: cannot check permissions on %s: %v. It holds private key\n"+
				"         material; make sure it is not readable beyond its owner.\n", f.dest, err)
		} else if leaks {
			fmt.Printf("WARNING: %s is mode %04o, i.e. readable beyond its owner, and holds\n"+
				"         private key material. Run 'chmod 700 %s'\n"+
				"         unless that exposure is intended.\n", f.dest, mode, f.dest)
		}
		fmt.Printf("Point keystore.preload.dnssec at this directory, and match the zone's DNSSEC\n" +
			"policy (mode and algorithms) to the keys, before the first start.\n")
	}
}

func printCascadeDispositions(ds []tdns.CascadeConvertDisposition) (converted, skipped int) {
	for _, d := range ds {
		result := d.State
		if d.Status == tdns.CascadeConvertConverted {
			converted++
		} else {
			skipped++
			result = d.Detail
		}
		fmt.Printf("  %-9s %s keyid %d %s %s, Cascade: %s -> %s\n",
			d.Status, d.Zone, d.Keyid, d.Algorithm, d.Role, d.Cascade, result)
	}
	return converted, skipped
}

func classLabel(class string) string {
	switch class {
	case "dnssec":
		return "DNSSEC"
	case "sig0":
		return "SIG(0)"
	case "tsig":
		return "TSIG"
	}
	return class
}

func classCommand(class string) string {
	switch class {
	case "dnssec":
		return "dnssec-mgmt"
	case "sig0":
		return "sig0-mgmt"
	case "tsig":
		return "tsig-mgmt"
	}
	return class
}

// --- export ------------------------------------------------------------

func bulkExportRun(role, class string, f *bulkFlags) {
	// Before anything is contacted, selected or printed: a typo here would
	// otherwise surface after the "exporting every key" notice, reading as if
	// the export had already begun.
	if err := tdns.ValidateKeyFormat(f.format); err != nil {
		fmt.Printf("Error: %v\n", err)
		os.Exit(1)
	}
	if f.skipUnsup && f.format != tdns.KeyFormatJWK {
		fmt.Printf("Error: --skip-unsupported applies only to --format jwk\n")
		os.Exit(1)
	}

	api, err := GetApiClient(role, true)
	if err != nil {
		fmt.Printf("Error creating API client: %v\n", err)
		os.Exit(1)
	}

	// A blank value is refused rather than ignored. Ignoring it would leave the
	// selector empty, and empty means "everything" — so `--zones "$SUBTREE"`
	// with an unset variable would dump every private key in the keystore.
	// (The server refuses it too; this is just the better error.)
	for _, v := range append(append([]string{}, f.selExact...), f.selSubtre...) {
		if strings.TrimSpace(v) == "" {
			fmt.Printf("Error: empty selector value. To export everything, pass no selector at all.\n")
			os.Exit(1)
		}
	}

	if len(f.selExact) == 0 && len(f.selSubtre) == 0 {
		// An application client gets its own keys only, so "every key in
		// the keystore" is not what it gets.
		fmt.Printf("No selector given: exporting every %s key this client may export.\n", classLabel(class))
	}

	tr, err := SendKeystoreCmd(api, tdns.KeystorePost{
		Command:         classCommand(class),
		SubCommand:      "bulk-export",
		KeyFormat:       f.format,
		SkipUnsupported: f.skipUnsup,
		SelectExact:     f.selExact,
		SelectSubtree:   f.selSubtre,
	})
	if err != nil {
		dieKeystore(err)
	}

	// 0700: this directory is about to hold private keys.
	if err := os.MkdirAll(f.dest, 0700); err != nil {
		fmt.Printf("Error creating %s: %v\n", f.dest, err)
		os.Exit(1)
	}
	// MkdirAll applies that 0700 only when it CREATES the directory. Exporting
	// into one that already exists — a checked-out labconfig repo, a shared
	// scratch dir, anything at the usual 0755 — leaves the mode untouched and
	// drops .private files (and, for TSIG, a manifest full of secrets) into a
	// world-listable path with nothing said about it.
	//
	// Checked here, BEFORE the first key is written, so the warning arrives
	// while the operator can still stop and fix the mode rather than after the
	// material is already on disk. Warning rather than refusal, matching the
	// pre-load side: a lab where these keys are public on purpose is a real
	// case, and this is the operator's own explicitly-named destination.
	if mode, leaks, err := tdns.DirLeaksBeyondOwner(f.dest); err != nil {
		fmt.Printf("Error: cannot check permissions on %s: %v\n", f.dest, err)
		os.Exit(1)
	} else if leaks {
		fmt.Printf("WARNING: %s is mode %04o, i.e. readable beyond its owner, and is about\n"+
			"         to receive private key material. Run 'chmod 700 %s'\n"+
			"         unless that exposure is intended.\n", f.dest, mode, f.dest)
	}
	manifest, err := tdns.LoadOrNewKeystoreManifest(f.dest)
	if err != nil {
		fmt.Printf("Error: %v\n", err)
		os.Exit(1)
	}

	// Listed before anything else is said, so a run that wrote nothing
	// still names what it left out and why. The summary is deferred so it
	// is the last line also when no key matched; os.Exit on an error skips
	// it, and the error is what matters then.
	printBulkSkipped(os.Stderr, tr.BulkSkipped)
	defer printBulkSkippedSummary(os.Stderr, tr.BulkSkipped)

	var written int
	switch class {
	case "dnssec":
		if len(tr.BulkDnssecKeys) == 0 {
			fmt.Printf("No DNSSEC keys matched.\n")
			return
		}
		for _, k := range tr.BulkDnssecKeys {
			base, err := bulkKeyBasename(k.Zone, k.Algorithm, k.Keyid)
			if err != nil {
				fmt.Printf("Error: %s keyid %d: %v\n", k.Zone, k.Keyid, err)
				os.Exit(1)
			}
			if err := writeKeyPair(f.dest, base, k.PrivateKey, k.JWK, k.KeyRR); err != nil {
				fmt.Printf("Error: %v\n", err)
				os.Exit(1)
			}
			if k.JWK != "" {
				warnRegistryOnlyAlgorithm(os.Stderr, k.Zone, k.Keyid, k.KeyRR)
			}
			// A bind export without a .state file is only half a round trip:
			// bulk-convert reads the state from there, and with none present
			// it refuses the key or falls back to --state. The text is pure
			// state and timestamps, so the CLI can render it -- unlike the
			// private key, which needs the algorithm registry.
			if f.format == tdns.KeyFormatBind {
				st, err := tdns.BindKeyStateText(k.State, k.Flags&0x0001 != 0,
					k.PublishedAt, k.ActiveAt, k.RetiredAt)
				if err != nil {
					fmt.Printf("Error: %s keyid %d: %v\n", k.Zone, k.Keyid, err)
					os.Exit(1)
				}
				if err := writeOrVerifyFile(filepath.Join(f.dest, base+".state"), st, 0600); err != nil {
					fmt.Printf("Error: %v\n", err)
					os.Exit(1)
				}
			}
			manifest.UpsertDnssec(tdns.ManifestEntryForDnssec(k, base))
			written++
		}

	case "sig0":
		if len(tr.BulkSig0Keys) == 0 {
			fmt.Printf("No SIG(0) keys matched.\n")
			return
		}
		for _, k := range tr.BulkSig0Keys {
			base, err := bulkKeyBasename(k.Zone, k.Algorithm, k.Keyid)
			if err != nil {
				fmt.Printf("Error: %s keyid %d: %v\n", k.Zone, k.Keyid, err)
				os.Exit(1)
			}
			if err := writeKeyPair(f.dest, base, k.PrivateKey, k.JWK, k.KeyRR); err != nil {
				fmt.Printf("Error: %v\n", err)
				os.Exit(1)
			}
			if k.JWK != "" {
				warnRegistryOnlyAlgorithm(os.Stderr, k.Zone, k.Keyid, k.KeyRR)
			}
			manifest.UpsertSig0(tdns.ManifestEntryForSig0(k, base))
			written++
		}

	case "tsig":
		if len(tr.BulkTsigKeys) == 0 {
			fmt.Printf("No TSIG keys matched.\n")
			return
		}
		// TSIG has no key files: the secret is the key, and it travels in the
		// manifest.
		for _, k := range tr.BulkTsigKeys {
			manifest.UpsertTsig(tdns.ManifestEntryForTsig(k))
			written++
		}
	}

	if err := manifest.Save(f.dest); err != nil {
		fmt.Printf("Error writing manifest: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("Exported %d %s key(s) to %s\n", written, classLabel(class), f.dest)
	fmt.Printf("These files contain private key material. Keep the directory at mode 0700.\n")
}

// bulkKeyBasename derives the BIND-convention basename for a key. The manifest
// records the resulting file names, so this derivation happens only here, on
// the way out — the import side never has to redo it, and therefore never needs
// to resolve an algorithm name it may not link.
func bulkKeyBasename(owner, algorithm string, keyid uint16) (string, error) {
	algNum, ok := AlgorithmNumber(strings.ToUpper(algorithm))
	if !ok {
		return "", fmt.Errorf("unknown algorithm %q", algorithm)
	}
	return tdns.KeyFileBasename(owner, algNum, keyid), nil
}

// writeKeyPair writes the .private/.key pair (.jwk/.key for a JWK export),
// tolerating a re-export of a key that is already there: identical content is
// a no-op, different content is an error rather than a silent overwrite (the
// manifest and the files must agree, and the operator should know which one
// moved).
func writeKeyPair(dir, base, privPEM, jwk, keyRR string) error {
	if !strings.HasSuffix(keyRR, "\n") {
		keyRR += "\n"
	}
	privName, priv := base+".private", privPEM
	if jwk != "" {
		privName, priv = base+".jwk", jwk
	}
	if err := writeOrVerifyFile(filepath.Join(dir, privName), priv, 0600); err != nil {
		return err
	}
	return writeOrVerifyFile(filepath.Join(dir, base+".key"), keyRR, 0644)
}

func writeOrVerifyFile(path, content string, perm os.FileMode) error {
	existing, err := os.ReadFile(path)
	switch {
	case err == nil:
		if string(existing) == content {
			return nil // already exported, unchanged
		}
		return fmt.Errorf("%s already exists with different content; move it aside if you mean to replace it", path)
	case !os.IsNotExist(err):
		return fmt.Errorf("reading %s: %v", path, err)
	}
	if err := os.WriteFile(path, []byte(content), perm); err != nil {
		return fmt.Errorf("writing %s: %v", path, err)
	}
	return nil
}

// printBulkSkipped warns, one line per key, about the keys a
// --skip-unsupported export left out. Loud on purpose: the operator asked
// for the skip, but a key missing from an archive they expected complete
// must not pass unnoticed, so this goes to stderr like any other warning.
func printBulkSkipped(w io.Writer, skipped []tdns.BulkSkippedKey) {
	for _, k := range skipped {
		fmt.Fprintf(w, "WARNING: %s keyid %d (%s) NOT written, no JWK form: %s\n", k.Zone, k.Keyid, k.Algorithm, k.Reason)
	}
}

// printBulkSkippedSummary closes a --skip-unsupported run with the count of
// keys NOT written, after everything else the run said.
func printBulkSkippedSummary(w io.Writer, skipped []tdns.BulkSkippedKey) {
	if len(skipped) == 0 {
		return
	}
	// "By this run": the directory can already hold a PEM or BIND export of
	// such a key from an earlier run, and a merge leaves it alone.
	fmt.Fprintf(w, "WARNING: %d key(s) NOT written by this run (--skip-unsupported); "+
		"files already in the export directory are left as they are\n", len(skipped))
}

// bulkImportCaveat says what "identical" means for bulk-import until #1100
// compares decoded keys. DNSSEC and SIG(0) only; TSIG has no PEM.
const bulkImportCaveat = `Until decoded-key comparison lands (#1100): "identical" compares the private key as
PEM text, and the creator as well, so the same key in another tool's PEM
encoding (or with another creator) is reported as a conflict and skipped;
--force replaces it. The next PR in the stack (#1100) compares the decoded
keys.`

func bulkImportCaveatFor(class string) string {
	if class == "tsig" {
		return ""
	}
	return "\n\n" + bulkImportCaveat
}

// --- import ------------------------------------------------------------

func bulkImportRun(role, class string, f *bulkFlags) {
	api, err := GetApiClient(role, true)
	if err != nil {
		fmt.Printf("Error creating API client: %v\n", err)
		os.Exit(1)
	}

	manifest, err := tdns.LoadKeystoreManifest(f.src)
	if err != nil {
		fmt.Printf("Error: %v\n", err)
		os.Exit(1)
	}

	data := tdns.KeystorePost{
		Command:    classCommand(class),
		SubCommand: "bulk-import",
		Force:      f.force,
	}
	var offered int

	switch class {
	case "dnssec":
		keys, err := manifest.LoadDnssecKeys(f.src)
		if err != nil {
			fmt.Printf("Error: %v\n", err)
			os.Exit(1)
		}
		data.BulkDnssecKeys, offered = keys, len(keys)

	case "sig0":
		keys, err := manifest.LoadSig0Keys(f.src)
		if err != nil {
			fmt.Printf("Error: %v\n", err)
			os.Exit(1)
		}
		data.BulkSig0Keys, offered = keys, len(keys)

	case "tsig":
		keys := manifest.TsigKeys()
		data.BulkTsigKeys, offered = keys, len(keys)
	}

	if offered == 0 {
		fmt.Printf("Manifest in %s lists no %s keys; nothing to do.\n", f.src, classLabel(class))
		return
	}

	tr, err := SendKeystoreCmd(api, data)
	if err != nil {
		dieKeystore(err)
	}

	if out := formatBulkDispositions(tr.BulkDispositions); out != "" {
		fmt.Println(out)
	}
	if tr.Msg != "" {
		fmt.Printf("%s\n", tr.Msg)
	}
	// A conflict means the operator's file is not what the server is running,
	// and a refused key (an application client's key of a zone it does not
	// own) was not imported either. Both are worth a non-zero exit: the case
	// a script must not treat as a successful restore.
	for _, d := range tr.BulkDispositions {
		if d.Status == tdns.BulkStatusConflict || d.Status == tdns.BulkStatusRefused {
			os.Exit(2)
		}
	}
}

// formatBulkDispositions renders a bulk import's dispositions, one key per
// line, verdict first, sorted: unchanged keys are left out (the boring
// majority of any re-import; listing them buries the lines that matter).
// A refused key's reason goes on the lines below it, indented under the
// name, so that no line passes 72 characters.
func formatBulkDispositions(ds []tdns.BulkKeyDisposition) string {
	type entry struct{ line, reason string }
	var entries []entry
	for _, d := range ds {
		if d.Status == tdns.BulkStatusUnchanged {
			continue
		}
		name := d.Name
		if d.Keyid != 0 {
			name = fmt.Sprintf("%s keyid %d", d.Name, d.Keyid)
		}
		e := entry{line: fmt.Sprintf("  %-9s %s", d.Status, name)}
		switch {
		case d.Detail == "":
		case d.Status == tdns.BulkStatusRefused:
			e.reason = indentedLines(d.Detail, 12, 72)
		default:
			e.line += fmt.Sprintf("  (differs: %s)", d.Detail)
		}
		entries = append(entries, e)
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].line < entries[j].line })
	var lines []string
	for _, e := range entries {
		lines = append(lines, e.line)
		if e.reason != "" {
			lines = append(lines, e.reason)
		}
	}
	return strings.Join(lines, "\n")
}

// printConvertDispositions renders one line per key and returns the converted
// and left-alone counts.
func printConvertDispositions(ds []tdns.BindConvertDisposition) (converted, skipped int) {
	var lines []string
	for _, d := range ds {
		switch d.Status {
		case tdns.BindConvertConverted:
			converted++
			lines = append(lines, fmt.Sprintf("  %-11s %s keyid %d (%s)",
				d.Status, d.Zone, d.Keyid, d.Detail))
		default:
			skipped++
			lines = append(lines, fmt.Sprintf("  %-11s %s  (%s)", d.Status, d.Basename, d.Detail))
		}
	}
	sort.Strings(lines)
	if len(lines) > 0 {
		fmt.Printf("%s\n", strings.Join(lines, "\n"))
	}
	return converted, skipped
}
