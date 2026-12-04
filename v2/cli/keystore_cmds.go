/*
 */
package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/johanix/tdns/v2"
	core "github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
	"github.com/ryanuber/columnize"
	"github.com/spf13/cobra"
)

// var filename string
var keyid int
var NewState, filename, keytype, outdir string
var keyExportFormat string

const keyFormatHelp = "Private key format to write: pem (PKCS#8, as stored), bind (Private-key-format v1.3) or jwk (DNSSEC JWK, .jwk file)"

// NewKeystoreCmd returns a fresh "keystore" command tree bound to the
// given role. The subtree (sig0 + dnssec branches with their children
// and flags) is built inline so every attachment point gets unique
// *cobra.Command instances.
func NewKeystoreCmd(role string) *cobra.Command {
	c := &cobra.Command{
		Use:   "keystore",
		Short: "Prefix command to access different features of the keystore",
		Long: `The keystore holds SIG(0), DNSSEC, and global TSIG keys.
The CLI contains functions for listing, adding, deleting, and
changing the state of keys.`,
		Run: func(cmd *cobra.Command, args []string) {
			fmt.Println("keystore called. This is likely a mistake, sub command needed")
		},
	}

	c.AddCommand(newKeystoreSig0Cmd(role), newKeystoreDnssecCmd(role), newKeystoreTsigCmd(role))
	return c
}

func newKeystoreTsigCmd(role string) *cobra.Command {
	var tsigName, tsigAlgo, tsigSecret, tsigSecretFile, tsigOwner, tsigImportFile, tsigImportFormat string
	var tsigForce, tsigYes, tsigInteractive, tsigVerbose, tsigExportBind, tsigExportNsd bool

	c := &cobra.Command{
		Use:   "tsig",
		Short: "Manage global TSIG keys in the keystore",
		Long: `Global TSIG keystore (no --zone). Keys are DB-backed with origin=api
for keys created here; config keys are managed via keys.tsig.`,
	}

	list := &cobra.Command{
		Use:   "list",
		Short: "List TSIG keys (no secrets)",
		Run: func(cmd *cobra.Command, args []string) {
			tsigKeyMgmt(role, "list", tsigName, tsigAlgo, tsigSecret, tsigOwner, tsigForce)
		},
	}

	add := &cobra.Command{
		Use:   "add",
		Short: "Add a TSIG key with a known secret",
		Run: func(cmd *cobra.Command, args []string) {
			secret, err := resolveTsigSecret(tsigSecret, tsigSecretFile)
			if err != nil {
				fmt.Printf("Error: %v\n", err)
				os.Exit(1)
			}
			if secret == "" {
				fmt.Println("Error: set exactly one of --secret or --secret-file")
				os.Exit(1)
			}
			tsigKeyMgmt(role, "add", tsigName, tsigAlgo, secret, tsigOwner, tsigForce)
		},
	}
	add.Flags().StringVar(&tsigName, "name", "", "TSIG key name")
	add.Flags().StringVar(&tsigAlgo, "algorithm", "hmac-sha256", "HMAC algorithm")
	add.Flags().StringVar(&tsigSecretFile, "secret-file", "", "File containing the base64 TSIG secret; preferred over --secret")
	add.Flags().StringVar(&tsigSecret, "secret", "", "Inline TSIG secret (base64). WARNING: visible in shell history / process list; prefer --secret-file")
	// No default sent: the daemon records the caller. Naming an owner needs
	// admin (the local socket), so a read-write certificate leaves it out.
	add.Flags().StringVar(&tsigOwner, "owner", "", "API owner of the key (default: yours; api over the socket; naming one needs admin)")
	add.Flags().BoolVar(&tsigForce, "force", false, "Overwrite on secret/algorithm conflict")
	add.MarkFlagRequired("name")

	generate := &cobra.Command{
		Use:   "generate",
		Short: "Generate a new TSIG key and add it to the keystore",
		Run: func(cmd *cobra.Command, args []string) {
			tsigKeyMgmt(role, "generate", tsigName, tsigAlgo, tsigSecret, tsigOwner, tsigForce)
		},
	}
	generate.Flags().StringVar(&tsigName, "name", "", "TSIG key name")
	generate.Flags().StringVar(&tsigAlgo, "algorithm", "hmac-sha256", "HMAC algorithm")
	generate.Flags().StringVar(&tsigOwner, "owner", "", "API owner of the key (default: yours; api over the socket)")
	generate.MarkFlagRequired("name")

	importCmd := &cobra.Command{
		Use:   "import",
		Short: "Import TSIG keys from a BIND or NSD config snippet",
		Long: `Scan a config file for TSIG key blocks (not a full config parser).
Default: import new keys and skip conflicts. --force overwrites all conflicts;
--interactive prompts per conflict (two-phase round-trip).`,
		Run: func(cmd *cobra.Command, args []string) {
			tsigKeyImport(role, tsigImportFile, tsigImportFormat, tsigOwner, tsigForce, tsigInteractive, tsigVerbose)
		},
	}
	importCmd.Flags().StringVarP(&tsigImportFile, "file", "f", "", "File containing TSIG key declarations")
	importCmd.Flags().StringVar(&tsigImportFormat, "format", "bind", "Key syntax: bind or nsd")
	importCmd.Flags().StringVar(&tsigOwner, "owner", "", "API owner of the new keys (default: yours; api over the socket)")
	importCmd.Flags().BoolVar(&tsigForce, "force", false, "Overwrite all secret/algorithm conflicts")
	importCmd.Flags().BoolVar(&tsigInteractive, "interactive", false, "Prompt per conflict before overwriting")
	importCmd.Flags().BoolVarP(&tsigVerbose, "verbose", "v", false, "List per-key disposition")
	importCmd.MarkFlagRequired("file")

	purgeCmd := &cobra.Command{
		Use:   "purge",
		Short: "Delete unreferenced api-origin TSIG keys owned by api",
		Long: `Dry-run by default: lists purge candidates (origin=api, owner=api,
zero zone references) and deletes nothing. Pass --force to delete all
candidates, or --interactive to prompt per key.`,
		Run: func(cmd *cobra.Command, args []string) {
			tsigKeyPurge(role, tsigForce, tsigInteractive, tsigYes)
		},
	}
	purgeCmd.Flags().BoolVar(&tsigForce, "force", false, "Actually delete; otherwise dry-run")
	purgeCmd.Flags().BoolVar(&tsigInteractive, "interactive", false, "Prompt per purge candidate")
	purgeCmd.Flags().BoolVarP(&tsigYes, "yes", "y", false, "Skip confirmation when used with --force")

	setowner := &cobra.Command{
		Use:   "setowner",
		Short: "Change the API owner of an api-origin TSIG key",
		Run: func(cmd *cobra.Command, args []string) {
			tsigKeyMgmt(role, "setowner", tsigName, tsigAlgo, tsigSecret, tsigOwner, tsigForce)
		},
	}
	setowner.Flags().StringVar(&tsigName, "name", "", "TSIG key name")
	setowner.Flags().StringVar(&tsigOwner, "owner", "", "New API owner")
	setowner.MarkFlagRequired("name")
	setowner.MarkFlagRequired("owner")

	deleteCmd := &cobra.Command{
		Use:   "delete",
		Short: "Delete an api-origin TSIG key",
		Run: func(cmd *cobra.Command, args []string) {
			if !tsigYes {
				fmt.Printf("Delete TSIG key %q? [y/N] ", tsigName)
				var ans string
				fmt.Scanln(&ans)
				if ans != "y" && ans != "Y" && ans != "yes" {
					fmt.Println("Aborted.")
					return
				}
			}
			tsigKeyMgmt(role, "delete", tsigName, tsigAlgo, tsigSecret, tsigOwner, tsigForce)
		},
	}
	deleteCmd.Flags().StringVar(&tsigName, "name", "", "TSIG key name")
	deleteCmd.Flags().BoolVarP(&tsigYes, "yes", "y", false, "Skip confirmation prompt")
	deleteCmd.MarkFlagRequired("name")

	exportCmd := &cobra.Command{
		Use:   "export <keyname>",
		Short: "Print a TSIG key's secret (default) or a full BIND/NSD key block, to stdout",
		Long: "Print a TSIG key's base64 secret to stdout with NO trailing newline and\n" +
			"nothing else, so it can be captured inline in another command (e.g. via\n" +
			"shell backticks or $(...)) to TSIG-sign a dog query or transfer:\n" +
			"\n" +
			"    dog @srv -y name.:$(tdns-cli auth keystore tsig export name) zone. axfr\n" +
			"\n" +
			"With --bind or --nsd, print a complete BIND9 or NSD key block instead\n" +
			"(still on stdout). Errors go to stderr so stdout stays clean for capture.",
		Args: cobra.ExactArgs(1),
		Run: func(cmd *cobra.Command, args []string) {
			tsigKeyExport(role, args[0], tsigExportBind, tsigExportNsd)
		},
	}
	exportCmd.Flags().BoolVar(&tsigExportBind, "bind", false, "Output a complete BIND9 key { ... } block")
	exportCmd.Flags().BoolVar(&tsigExportNsd, "nsd", false, "Output a complete NSD key: block")

	c.AddCommand(list, add, generate, importCmd, exportCmd, setowner, deleteCmd, purgeCmd)
	addBulkCommands(c, role, "tsig")
	return c
}

func tsigKeyMgmt(role, subcmd, name, algo, secret, owner string, force bool) {
	data := tdns.KeystorePost{
		Command:       "tsig-mgmt",
		SubCommand:    subcmd,
		TsigKeyname:   name,
		TsigAlgorithm: algo,
		TsigSecret:    secret,
		Owner:         owner,
		Force:         force,
		Creator:       "tdns-cli",
	}

	api, err := GetApiClient(role, true)
	if err != nil {
		fmt.Printf("Error creating API client: %v\n", err)
		os.Exit(1)
	}

	tr, err := SendKeystoreCmd(api, data)
	if err != nil {
		fmt.Printf("Error: %v\n", err)
		os.Exit(1)
	}
	if tr.Error {
		fmt.Printf("Error from server: %s\n", tr.ErrorMsg)
		os.Exit(1)
	}

	switch subcmd {
	case "list":
		fmt.Println(formatTsigKeyList(tr.TsigKeys, tdns.Globals.ShowHeaders))

	default:
		if tr.Msg != "" {
			fmt.Println(tr.Msg)
		}
	}
}

// formatTsigKeyList renders "keystore tsig list": a row per key, sorted,
// with the key's API owner as it is.
func formatTsigKeyList(keys []tdns.TsigKeyInfo, showHeaders bool) string {
	var out, rows [][]string
	if showHeaders {
		out = append(out, []string{"Name", "Algorithm", "Origin", "API owner", "Refs", "Created"})
	}
	for _, k := range keys {
		rows = append(rows, []string{k.Name, k.Algorithm, k.Origin, k.Owner, strconv.Itoa(k.RefCount), k.Created})
	}
	sortCellRows(rows)
	return formatCells(append(out, rows...))
}

// tsigKeyExport prints a TSIG key to stdout for use inline in other commands.
// Default: the base64 secret only, with NO trailing newline and nothing else, so
// it can be captured in `backticks` / $() to TSIG-sign a dog query or transfer.
// --bind / --nsd print a full BIND9 / NSD key block instead. All diagnostics go
// to stderr, so stdout carries only the intended payload.
func tsigKeyExport(role, name string, asBind, asNsd bool) {
	if asBind && asNsd {
		fmt.Fprintln(os.Stderr, "Error: --bind and --nsd are mutually exclusive")
		os.Exit(1)
	}
	api, err := GetApiClient(role, true)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error creating API client: %v\n", err)
		os.Exit(1)
	}
	tr, err := SendKeystoreCmd(api, tdns.KeystorePost{
		Command:     "tsig-mgmt",
		SubCommand:  "export",
		TsigKeyname: name,
		Creator:     "tdns-cli",
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}
	if tr.Error {
		fmt.Fprintf(os.Stderr, "Error from server: %s\n", tr.ErrorMsg)
		os.Exit(1)
	}
	if tr.TsigExport == nil {
		fmt.Fprintf(os.Stderr, "Error: server returned no key for %q\n", name)
		os.Exit(1)
	}
	ex := tr.TsigExport
	kn := strings.TrimSuffix(ex.Name, ".")
	algo := strings.TrimSuffix(ex.Algorithm, ".")
	switch {
	case asBind:
		fmt.Printf("key \"%s\" {\n\talgorithm %s;\n\tsecret \"%s\";\n};\n", kn, algo, ex.Secret)
	case asNsd:
		fmt.Printf("key:\n\tname: \"%s\"\n\talgorithm: %s\n\tsecret: \"%s\"\n", kn, algo, ex.Secret)
	default:
		fmt.Print(ex.Secret) // bare secret, no newline, nothing else
	}
}

func tsigKeyImport(role, file, format, owner string, force, interactive, verbose bool) {
	if tsigForceInteractiveConflict(force, interactive) {
		fmt.Println("Error: --force and --interactive are mutually exclusive")
		os.Exit(1)
	}
	data, err := os.ReadFile(file)
	if err != nil {
		fmt.Printf("Error reading %s: %v\n", file, err)
		os.Exit(1)
	}
	post := tdns.KeystorePost{
		Command:          "tsig-mgmt",
		SubCommand:       "import",
		TsigImportData:   string(data),
		TsigImportFormat: format,
		Owner:            owner,
		Force:            force,
		TsigVerbose:      verbose,
		Creator:          "tdns-cli",
	}
	if interactive {
		requireInteractiveTTY()
		probe, err := tsigKeystorePost(role, post)
		if err == nil {
			printTsigImportResult(probe, verbose)
			return
		}
		if tsigImportConflictCount(probe.TsigImport) == 0 {
			if probe.ErrorMsg != "" {
				fmt.Printf("Error: %s\n", probe.ErrorMsg)
			} else {
				fmt.Printf("Error: %v\n", err)
			}
			os.Exit(1)
		}
		var overwrite []string
		for _, d := range probe.TsigImport {
			if d.Status != "conflict" {
				continue
			}
			fmt.Printf("Overwrite TSIG key %q? [y/N] ", d.Name)
			var ans string
			fmt.Scanln(&ans)
			if ans == "y" || ans == "Y" || ans == "yes" {
				overwrite = append(overwrite, d.Name)
			}
		}
		if len(overwrite) == 0 {
			fmt.Println("No keys overwritten.")
			os.Exit(1)
		}
		post.TsigOverwrite = overwrite
	}
	tr, err := tsigKeystorePost(role, post)
	if err != nil {
		if tr.Error || len(tr.TsigImport) > 0 || tr.Msg != "" {
			printTsigImportResult(tr, verbose)
		}
		fmt.Printf("Error: %v\n", err)
		os.Exit(1)
	}
	printTsigImportResult(tr, verbose)
}

func tsigImportConflictCount(dispositions []tdns.TsigKeyDisposition) int {
	n := 0
	for _, d := range dispositions {
		if d.Status == "conflict" {
			n++
		}
	}
	return n
}

func tsigForceInteractiveConflict(force, interactive bool) bool {
	return force && interactive
}

func printTsigImportResult(tr tdns.KeystoreResponse, verbose bool) {
	if tr.Error {
		fmt.Printf("Error from server: %s\n", tr.ErrorMsg)
	}
	if verbose {
		for _, d := range tr.TsigImport {
			fmt.Printf("%s: %s\n", d.Name, d.Status)
		}
	}
	if tr.Msg != "" {
		fmt.Println(tr.Msg)
	}
	if tr.Error {
		os.Exit(1)
	}
}

func tsigKeyPurge(role string, force, interactive, yes bool) {
	if tsigForceInteractiveConflict(force, interactive) {
		fmt.Println("Error: --force and --interactive are mutually exclusive")
		os.Exit(1)
	}
	if yes && !force && !interactive {
		fmt.Println("Error: purge -y requires --force (default is dry-run)")
		os.Exit(1)
	}
	post := tdns.KeystorePost{Command: "tsig-mgmt", SubCommand: "purge", Force: force, Creator: "tdns-cli"}
	if interactive {
		requireInteractiveTTY()
		probe, err := tsigKeystorePost(role, post)
		if err != nil {
			fmt.Printf("Error: %v\n", err)
			os.Exit(1)
		}
		if len(probe.TsigKeys) == 0 {
			fmt.Println(probe.Msg)
			return
		}
		var overwrite []string
		for _, k := range probe.TsigKeys {
			fmt.Printf("Purge TSIG key %q (api, 0 refs)? [y/N] ", k.Name)
			var ans string
			fmt.Scanln(&ans)
			if ans == "y" || ans == "Y" || ans == "yes" {
				overwrite = append(overwrite, k.Name)
			}
		}
		if len(overwrite) == 0 {
			fmt.Println("No keys purged.")
			return
		}
		post.TsigOverwrite = overwrite
		post.Force = false
	} else if force && !yes {
		requireTTYOrYes(false, "purge --force")
		fmt.Print("Purge all matching TSIG keys? [y/N] ")
		var ans string
		fmt.Scanln(&ans)
		if ans != "y" && ans != "Y" && ans != "yes" {
			fmt.Println("Aborted.")
			return
		}
	}
	tr, err := tsigKeystorePost(role, post)
	if err != nil {
		fmt.Printf("Error: %v\n", err)
		os.Exit(1)
	}
	if tr.Error {
		fmt.Printf("Error from server: %s\n", tr.ErrorMsg)
		os.Exit(1)
	}
	if len(tr.TsigKeys) > 0 && !force && len(post.TsigOverwrite) == 0 {
		var out, rows [][]string
		if tdns.Globals.ShowHeaders {
			out = append(out, []string{"Name", "Algorithm", "Origin", "API owner", "Created"})
		}
		for _, k := range tr.TsigKeys {
			rows = append(rows, []string{k.Name, k.Algorithm, k.Origin, k.Owner, k.Created})
		}
		sortCellRows(rows)
		out = append(out, rows...)
		fmt.Println(formatCells(out))
	}
	if tr.Msg != "" {
		fmt.Println(tr.Msg)
	}
}

func tsigKeystorePost(role string, post tdns.KeystorePost) (tdns.KeystoreResponse, error) {
	api, err := GetApiClient(role, true)
	if err != nil {
		return tdns.KeystoreResponse{}, err
	}
	return SendKeystoreCmd(api, post)
}

func newKeystoreSig0Cmd(role string) *cobra.Command {
	c := &cobra.Command{
		Use:   "sig0",
		Short: "Prefix command, only usable via sub-commands",
		Run: func(cmd *cobra.Command, args []string) {
			fmt.Println("keystore sig0 called (but NYI)")
		},
	}

	add := &cobra.Command{
		Use:   "add",
		Short: "Add a new SIG(0) key pair to the keystore",
		Long: `Add a new SIG(0) key pair to the keystore. Required arguments are the name of the file
containing either the private or the public SIG(0) key and the name of the zone.
A file ending in .jwk is read as a SIG(0) JWK ("sig0key" parameter); the daemon
checks it and refuses a DNSSEC JWK ("dnskey").`,
		Run: func(cmd *cobra.Command, args []string) {
			PrepArgs("filename", "childzone")
			singleKeyForce = takeSingleKeyForce(cmd)
			sig0KeyMgmt(role, "add")
		},
	}
	add.Flags().StringVarP(&filename, "file", "f", "", "Key file: the .key or .private of a pair, or a .jwk JWK")
	add.Flags().StringVarP(&tdns.Globals.Zonename, "zone", "z", "", "Zone to add SIG(0) key for")
	add.Flags().Bool("force", false, singleKeyForceHelp)
	add.MarkFlagRequired("file")
	add.MarkFlagRequired("zone")

	importCmd := &cobra.Command{
		Use:   "import",
		Short: "Add a new SIG(0) key pair to the keystore",
		Run: func(cmd *cobra.Command, args []string) {
			PrepArgs("filename", "childzone")
			singleKeyForce = takeSingleKeyForce(cmd)
			sig0KeyMgmt(role, "import")
		},
	}
	importCmd.Flags().StringVarP(&filename, "file", "f", "", "Key file: the .key or .private of a pair, or a .jwk JWK")
	importCmd.Flags().StringVarP(&tdns.Globals.Zonename, "zone", "z", "", "Zone to import SIG(0) key for")
	importCmd.Flags().Bool("force", false, singleKeyForceHelp)
	importCmd.MarkFlagRequired("file")
	importCmd.MarkFlagRequired("zone")

	generate := &cobra.Command{
		Use:   "generate",
		Short: "Generate a new SIG(0) key pair and add it to the keystore",
		Run: func(cmd *cobra.Command, args []string) {
			PrepArgs("zonename", "state")
			sig0KeyMgmt(role, "generate")
		},
	}
	generate.Flags().StringVarP(&NewState, "state", "", "", "Inital key state (created|published|active|retired)")
	generate.Flags().StringVarP(&tdns.Globals.Algorithm, "algorithm", "a", "",
		sig0AlgorithmsHelp("Algorithm to use for SIG(0) key generation"))
	generate.MarkFlagRequired("state")

	algorithms := &cobra.Command{
		Use:   "algorithms",
		Short: "List the SIG(0) algorithms the server supports",
		Run: func(cmd *cobra.Command, args []string) {
			if err := printServerAlgorithms(role, useSIG0); err != nil {
				fmt.Printf("Error: %v\n", err)
				os.Exit(1)
			}
		},
	}

	list := &cobra.Command{
		Use:   "list",
		Short: "List all SIG(0) key pairs in the keystore",
		Run: func(cmd *cobra.Command, args []string) {
			sig0KeyMgmt(role, "list")
		},
	}

	export := &cobra.Command{
		Use:   "export",
		Short: "Export a SIG(0) key pair from the keystore as BIND-style .private/.key files",
		Long: `Write the SIG(0) key pair for (zone, keyid) to two files in BIND filename
convention: K<zone>+<alg-num>+<keyid>.private and .key (zone-file KEY RR).
The private half is written as PKCS#8 PEM, or as bind's Private-key-format
v1.3 with --format bind. The resulting pair is directly consumable by commands
accepting --key <basename.private>. With --format jwk the private half is a
SIG(0) JWK ("sig0key" parameter) in K<zone>+<alg-num>+<keyid>.jwk instead of
the .private file. The "sig0key" parameter is tdns's own proposal and is not
in the DNSSEC JWK draft; if the draft names it differently, files written now
will need converting.
An algorithm with no JWK form, and an ML-DSA key stored without its seed (by a
tdns release before the seed form), are refused with --format jwk; export them
with --format pem or --format bind, or replace the key through a rollover. A
key with algorithm 200 or 201 (ML-DSA-65/-87, the dnssec-algorithms
registry's numbers, not IANA's) is written with a WARNING on stderr.`,
		Run: func(cmd *cobra.Command, args []string) {
			PrepArgs("zonename", "keyid")
			if err := tdns.ValidateKeyFormat(keyExportFormat); err != nil {
				log.Fatalf("Error: %v", err)
			}
			sig0KeyMgmt(role, "export")
		},
	}
	export.Flags().StringVarP(&tdns.Globals.Zonename, "zone", "z", "", "Zone the key belongs to")
	export.Flags().IntVarP(&keyid, "keyid", "", 0, "Key ID of key to export")
	export.Flags().StringVar(&keyExportFormat, "format", tdns.KeyFormatPEM, keyFormatHelp)
	export.Flags().StringVarP(&outdir, "outdir", "o", ".", "Directory to write .private (or .jwk) and .key files to")
	export.MarkFlagRequired("zone")
	export.MarkFlagRequired("keyid")

	delete := &cobra.Command{
		Use:   "delete",
		Short: "Delete SIG(0) key pair from the keystore",
		Run: func(cmd *cobra.Command, args []string) {
			PrepArgs("keyid", "childzone")
			sig0KeyMgmt(role, "delete")
		},
	}
	delete.Flags().IntVarP(&keyid, "keyid", "", 0, "Key ID of key to delete")

	setstate := &cobra.Command{
		Use:   "setstate",
		Short: "Set the state of and existing SIG(0) key pair in the keystore",
		Run: func(cmd *cobra.Command, args []string) {
			PrepArgs("keyid", "zonename", "state")
			sig0KeyMgmt(role, "setstate")
		},
	}
	setstate.Flags().IntVarP(&keyid, "keyid", "", 0, "Key ID of key to delete")
	setstate.Flags().StringVarP(&NewState, "state", "", "", "New state of key (created|published|active|retired)")

	c.AddCommand(add, importCmd, generate, algorithms, list, export, delete, setstate)
	addBulkCommands(c, role, "sig0")
	return c
}

func newKeystoreDnssecCmd(role string) *cobra.Command {
	c := &cobra.Command{
		Use:   "dnssec",
		Short: "Prefix command, only usable via sub-commands",
		Run: func(cmd *cobra.Command, args []string) {
			fmt.Println("keystore dnssec called (this is an empty prefix command)")
		},
	}

	add := &cobra.Command{
		Use:   "add",
		Short: "Add a new DNSSEC key pair to the keystore",
		Long: `Add a new DNSSEC key pair to the keystore. Required arguments are the name of the file
containing either the private or the public DNSSEC key and the name of the zone.
A file ending in .jwk is read as a DNSSEC JWK ("dnskey" parameter); the daemon
checks it and refuses a SIG(0) JWK ("sig0key").`,
		Run: func(cmd *cobra.Command, args []string) {
			PrepArgs("filename", "zonename")
			singleKeyForce = takeSingleKeyForce(cmd)
			dnssecKeyMgmt(role, "add")
		},
	}
	add.Flags().StringVarP(&filename, "file", "f", "", "Key file: the .key or .private of a pair, or a .jwk JWK")
	add.Flags().StringVarP(&tdns.Globals.Zonename, "zone", "z", "", "Zone to add DNSSEC key for")
	add.Flags().Bool("force", false, singleKeyForceHelp)
	add.MarkFlagRequired("file")
	add.MarkFlagRequired("zone")

	importCmd := &cobra.Command{
		Use:   "import",
		Short: "Add a new DNSSEC key pair to the keystore",
		Run: func(cmd *cobra.Command, args []string) {
			PrepArgs("filename", "zonename")
			singleKeyForce = takeSingleKeyForce(cmd)
			dnssecKeyMgmt(role, "import")
		},
	}
	importCmd.Flags().StringVarP(&filename, "file", "f", "", "Key file: the .key or .private of a pair, or a .jwk JWK")
	importCmd.Flags().StringVarP(&tdns.Globals.Zonename, "zone", "z", "", "Zone to import DNSSEC key for")
	importCmd.Flags().Bool("force", false, singleKeyForceHelp)
	importCmd.MarkFlagRequired("file")
	importCmd.MarkFlagRequired("zone")

	generate := &cobra.Command{
		Use:   "generate",
		Short: "Generate a new DNSSEC key pair and add it to the keystore",
		Run: func(cmd *cobra.Command, args []string) {
			PrepArgs("zonename", "keytype", "state")
			dnssecKeyMgmt(role, "generate")
		},
	}
	generate.Flags().StringVarP(&keytype, "keytype", "", "", "Key type to generate (KSK|ZSK|CSK)")
	generate.Flags().StringVarP(&NewState, "state", "", "", "Inital key state (created|published|active|retired)")
	generate.Flags().StringVarP(&tdns.Globals.Algorithm, "algorithm", "a", "",
		dnssecAlgorithmsHelp("Algorithm to use for DNSSEC key generation"))
	generate.MarkFlagRequired("keytype")
	generate.MarkFlagRequired("state")

	algorithms := &cobra.Command{
		Use:   "algorithms",
		Short: "List the DNSSEC algorithms the server supports",
		Run: func(cmd *cobra.Command, args []string) {
			if err := printServerAlgorithms(role, useDNSSEC); err != nil {
				fmt.Printf("Error: %v\n", err)
				os.Exit(1)
			}
		},
	}

	policies := &cobra.Command{
		Use:   "policies",
		Short: "List the DNSSEC policies the server loaded (including any in error)",
		Run: func(cmd *cobra.Command, args []string) {
			if err := printServerPolicies(role); err != nil {
				fmt.Printf("Error: %v\n", err)
				os.Exit(1)
			}
		},
	}

	list := &cobra.Command{
		Use:   "list",
		Short: "List all DNSSEC key pairs in the keystore",
		Run: func(cmd *cobra.Command, args []string) {
			dnssecKeyMgmt(role, "list")
		},
	}

	check := &cobra.Command{
		Use:   "check",
		Short: "Check the key invariants (pub, sign, ds against the state and the served zone)",
		Long: `Check the invariants of the keystore's key rows and of the served zone:
sign implies pub and a private key, ds only on SEP keys, one signing key per
role and algorithm, the served DNSKEY RRset equals the pub rows, the RRSIGs
are by the sign keys, the served CDS follows the ds rows, no row lacks its
flags, and the flags match the state. One zone with --zone, or every zone in
the keystore. Exits non-zero when a violation is found.`,
		Run: func(cmd *cobra.Command, args []string) {
			dnssecKeyMgmt(role, "check")
		},
	}
	check.Flags().StringVarP(&tdns.Globals.Zonename, "zone", "z", "", "Zone to check (default: every zone in the keystore)")

	export := &cobra.Command{
		Use:   "export",
		Short: "Export a DNSSEC key pair from the keystore as BIND-style .private/.key files",
		Long: `Write the DNSSEC key pair for (zone, keyid) to two files in BIND filename
convention: K<zone>+<alg-num>+<keyid>.private and .key (zone-file DNSKEY RR).
The private half is written as PKCS#8 PEM, or as bind's Private-key-format
v1.3 with --format bind. The resulting pair is directly consumable by
'keystore dnssec import'. With --format jwk the private half is a DNSSEC JWK
("dnskey" parameter) in K<zone>+<alg-num>+<keyid>.jwk instead of the .private
file.
An algorithm with no JWK form, and an ML-DSA key stored without its seed (by a
tdns release before the seed form), are refused with --format jwk; export them
with --format pem or --format bind, or replace the key through a rollover. A
key with algorithm 200 or 201 (ML-DSA-65/-87, the dnssec-algorithms
registry's numbers, not IANA's) is written with a WARNING on stderr.`,
		Run: func(cmd *cobra.Command, args []string) {
			PrepArgs("zonename", "keyid")
			if err := tdns.ValidateKeyFormat(keyExportFormat); err != nil {
				log.Fatalf("Error: %v", err)
			}
			dnssecKeyMgmt(role, "export")
		},
	}
	export.Flags().StringVarP(&tdns.Globals.Zonename, "zone", "z", "", "Zone the key belongs to")
	export.Flags().IntVarP(&keyid, "keyid", "", 0, "Key ID of key to export")
	export.Flags().StringVar(&keyExportFormat, "format", tdns.KeyFormatPEM, keyFormatHelp)
	export.Flags().StringVarP(&outdir, "outdir", "o", ".", "Directory to write .private (or .jwk) and .key files to")
	export.MarkFlagRequired("zone")
	export.MarkFlagRequired("keyid")

	delete := &cobra.Command{
		Use:   "delete",
		Short: "Delete DNSSEC key pair from the keystore",
		Run: func(cmd *cobra.Command, args []string) {
			PrepArgs("keyid", "zonename")
			dnssecKeyMgmt(role, "delete")
		},
	}
	delete.Flags().IntVarP(&keyid, "keyid", "", 0, "Key ID of key to delete")

	setstate := &cobra.Command{
		Use:   "setstate",
		Short: "Set the state of and existing DNSSEC key pair in the keystore",
		Run: func(cmd *cobra.Command, args []string) {
			PrepArgs("keyid", "zonename", "state")
			dnssecKeyMgmt(role, "setstate")
		},
	}
	setstate.Flags().IntVarP(&keyid, "keyid", "", 0, "Key ID of key to delete")
	setstate.Flags().StringVarP(&NewState, "state", "", "", "New statei of key")

	genDS := &cobra.Command{
		Use:   "gen-ds",
		Short: "Generate DS records for a zone's KSK(s) from the keystore",
		Long:  `Generate DS (Delegation Signer) records for a zone's KSK (Key Signing Key) DNSKEY records stored in the keystore. The command queries the keystore for DNSKEY records for the specified zone, filters for KSKs (keys with the SEP bit set), and generates DS records using SHA-256 and SHA-384 digest algorithms. If --keyid is not specified, DS records are generated for all KSKs in the zone.`,
		Run: func(cmd *cobra.Command, args []string) {
			PrepArgs("zonename")
			if keyid < 0 || keyid > 65535 {
				fmt.Printf("Error: keyid must be between 0 and 65535, got %d\n", keyid)
				os.Exit(1)
			}
			dnssecGenDS(role)
		},
	}
	genDS.Flags().StringVarP(&tdns.Globals.Zonename, "zone", "z", "", "Zone to generate DS records for")
	genDS.Flags().IntVarP(&keyid, "keyid", "", 0, "Key ID of specific KSK to generate DS for (optional, if not specified, generates for all KSKs)")
	genDS.MarkFlagRequired("zone")

	rollover := &cobra.Command{
		Use:   "rollover",
		Short: "Perform a manual DNSSEC key rollover (standby→active, active→retired)",
		Run: func(cmd *cobra.Command, args []string) {
			PrepArgs("zonename")
			dnssecKeyMgmt(role, "rollover")
		},
	}
	rollover.Flags().StringVarP(&tdns.Globals.Zonename, "zone", "z", "", "Zone to perform rollover for")
	rollover.Flags().StringVarP(&keytype, "keytype", "", "ZSK", "Key type to roll over (ZSK|KSK)")
	rollover.MarkFlagRequired("zone")

	clear := &cobra.Command{
		Use:   "clear",
		Short: "Permanently delete all DNSSEC keys for a zone (KeyStateWorker will regenerate as needed)",
		Run: func(cmd *cobra.Command, args []string) {
			PrepArgs("zonename")
			zone := tdns.Globals.Zonename
			force, _ := cmd.Flags().GetBool("force")

			if !force {
				fmt.Printf("This will immediately permanently delete all DNSSEC keys for zone %s. Proceed? [y/N]: ", zone)
				var response string
				fmt.Scanln(&response)
				response = strings.ToLower(strings.TrimSpace(response))
				if response != "y" && response != "yes" {
					fmt.Println("Cancelled.")
					return
				}
			}

			dnssecKeyMgmt(role, "clear")
		},
	}
	clear.Flags().StringVarP(&tdns.Globals.Zonename, "zone", "z", "", "Zone to clear all DNSSEC keys for")
	clear.Flags().Bool("force", false, "Skip confirmation prompt")
	clear.MarkFlagRequired("zone")

	policyCleanup := &cobra.Command{
		Use:   "policy-cleanup",
		Short: "Remove a zone's retired keys (and their RRSIGs) now, keeping active keys",
		Long: `After a DNSSEC policy change, the old keys are retired but kept (with their
signatures) so the zone stays validatable while the new keys take over —
leaving the zone briefly double-signed. policy-cleanup collapses that window
early: it removes the retired keys and strips their RRSIGs immediately,
keeping the active keys. Unlike 'clear' (which deletes ALL keys and
regenerates), this only touches retired keys.

Accelerating removal means a resolver still caching only an old (now-removed)
DNSKEY briefly cannot validate until it re-queries; the active keys already
serve. Normally you can just wait for the KeyStateWorker to age the retired
keys out after propagation-delay.`,
		Run: func(cmd *cobra.Command, args []string) {
			PrepArgs("zonename")
			zone := tdns.Globals.Zonename
			force, _ := cmd.Flags().GetBool("force")
			if !force {
				fmt.Printf("This will immediately remove retired DNSSEC keys (and their signatures) for zone %s. Proceed? [y/N]: ", zone)
				var response string
				fmt.Scanln(&response)
				response = strings.ToLower(strings.TrimSpace(response))
				if response != "y" && response != "yes" {
					fmt.Println("Cancelled.")
					return
				}
			}
			dnssecKeyMgmt(role, "policy-cleanup")
		},
	}
	policyCleanup.Flags().StringVarP(&tdns.Globals.Zonename, "zone", "z", "", "Zone to clean up retired keys for")
	policyCleanup.Flags().Bool("force", false, "Skip confirmation prompt")
	policyCleanup.MarkFlagRequired("zone")

	purge := &cobra.Command{
		Use:   "purge",
		Short: "Delete keys in 'removed' state, keeping the 3 most recent per zone",
		Long: `Delete keys in 'removed' state from the keystore, keeping the 3
most recent per zone (by insert order). Use --zone all to apply to
every zone with removed keys at once.

Dry-run by default: prints the keys that would be deleted and exits
without modifying anything. Pass --force to actually delete.`,
		Run: func(cmd *cobra.Command, args []string) {
			dnssecKeyPurgeCmd(role, cmd)
		},
	}
	purge.Flags().StringVarP(&tdns.Globals.Zonename, "zone", "z", "", "Zone to purge ('all' for every zone)")
	purge.Flags().Bool("force", false, "Actually delete; otherwise dry-run")
	purge.MarkFlagRequired("zone")

	// auto-rollover moved to `zone dnssec auto-rollover` (auth only; agents never
	// sign, so it was vestigial under `agent keystore dnssec`).
	c.AddCommand(add, importCmd, generate, algorithms, policies, list, check, export, delete, setstate, genDS, rollover, clear, policyCleanup, purge, newKeystoreDnssecPolicyCmd(role), newKeystoreDnssecDsPushCmd(role), newKeystoreDnssecQueryParentCmd(role))
	addBulkCommands(c, role, "dnssec")
	return c
}

func sig0KeyMgmt(role, cmd string) {
	data := tdns.KeystorePost{
		Command:    "sig0-mgmt",
		SubCommand: cmd,
		KeyFormat:  keyExportFormat,
	}

	api, err := GetApiClient(role, true)
	if err != nil {
		log.Fatalf("Error creating API client: %v", err)
	}
	switch cmd {
	case "list":
		// no action

	case "add", "import":
		if isJWKFile(filename) {
			data = jwkAddPost("sig0-mgmt", filename)
			break
		}
		pkc, err := tdns.ReadPrivateKey(filename)
		if err != nil {
			log.Fatalf("Error reading key '%s': %v", filename, err)
		}
		if pkc == nil {
			log.Fatalf("Error: no SIG(0) key found in keyfile '%s'", filename)
		}

		fmt.Printf("KeyRR: %s\n", pkc.KeyRR.String())

		if pkc.KeyType == dns.TypeKEY {
			if !core.EqualNames(pkc.KeyRR.Header().Name, tdns.Globals.Zonename) {
				log.Fatalf("Error: name of zone (%s) and name of key (%s) do not match",
					pkc.KeyRR.Header().Name, tdns.Globals.Zonename)
			}

			// Do not log pkc.PrivateKey or pkc.K — they are raw private
			// key material. Log only non-sensitive metadata.
			log.Printf("[tdns-cli] SIG(0) key loaded: name=%s keyid=%d alg=%d",
				pkc.KeyRR.Header().Name, pkc.KeyRR.KeyTag(), pkc.KeyRR.Algorithm)

			data = tdns.KeystorePost{
				Command:         "sig0-mgmt",
				SubCommand:      "add",
				Zone:            tdns.Globals.Zonename,
				PrivateKeyCache: pkc,
				State:           "created",
			}
		}

	case "generate":
		data.Zone = tdns.Globals.Zonename
		data.Keyname = tdns.Globals.Zonename // It should be possible to generate SIG(0) keys for other names than zone names.
		// Bare "-a" lists the server's SIG(0) algorithms and exits;
		// otherwise resolve the name to a codepoint via the server.
		data.Algorithm = ResolveAlgorithm(role, useSIG0)
		data.State = NewState

	case "delete", "setstate", "export":
		data.Keyid = uint16(keyid)
		data.Zone = tdns.Globals.Zonename
		data.Keyname = tdns.Globals.Zonename

	default:
		fmt.Printf("Unknown keystore command: \"%s\"\n", cmd)
		os.Exit(1)
	}

	if cmd == "setstate" {
		data.State = NewState
	}
	if cmd == "add" || cmd == "import" {
		data.Force = singleKeyForce
	}

	logKeystoreRequest("sig0KeyMgmt", data)

	tr, err := SendKeystoreCmd(api, data)
	if err != nil {
		fmt.Printf("Error: %v\n", err)
		os.Exit(1)
	}

	if tr.Error {
		fmt.Printf("Error from the daemon: %s\n", tr.ErrorMsg)
		os.Exit(1)
	}

	switch cmd {
	case "list":
		fmt.Print(formatSig0KeyList(tr.Sig0keys, tdns.Globals.ShowHeaders))

	case "add", "import", "delete", "setstate", "generate":
		if tr.Msg != "" {
			fmt.Printf("%s\n", tr.Msg)
		}

	case "export":
		if len(tr.Sig0keys) == 0 {
			fmt.Printf("No key returned for zone %s keyid %d\n",
				tdns.Globals.Zonename, keyid)
			os.Exit(1)
		}
		for _, v := range tr.Sig0keys {
			if err := writeSig0ExportFiles(v, outdir); err != nil {
				fmt.Printf("Error writing key files: %v\n", err)
				os.Exit(1)
			}
		}
		if tr.Msg != "" {
			fmt.Printf("%s\n", tr.Msg)
		}
	}
}

// writeSig0ExportFiles writes a SIG(0) key pair to two BIND-style files
// in outdir: K<zone>+<alg>+<keyid>.private and .key (zone-file KEY RR
// text). The private half is whatever the daemon rendered for the
// requested format -- PKCS#8 PEM as stored by default, or bind's
// Private-key-format under --format bind. The resulting basename is
// directly consumable by tdns.ReadPrivateKey.
// writeNewFile writes data to path, failing if path already exists.
// The O_CREATE|O_EXCL open makes the "don't overwrite" guarantee atomic
// at the OS level (no check-then-write race), which matters because the
// .private file holds an unredacted private key.
func writeNewFile(path string, data []byte, perm os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
	if err != nil {
		if os.IsExist(err) {
			return fmt.Errorf("refusing to overwrite existing file %s (move or delete it first)", path)
		}
		return fmt.Errorf("open %s: %v", path, err)
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return fmt.Errorf("write %s: %v", path, err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close %s: %v", path, err)
	}
	fmt.Printf("Wrote %s\n", path)
	return nil
}

func writeSig0ExportFiles(sk tdns.Sig0Key, outdir string) error {
	algNum, ok := AlgorithmNumber(strings.ToUpper(sk.Algorithm))
	if !ok {
		return fmt.Errorf("unknown algorithm %q in exported key", sk.Algorithm)
	}
	base := fmt.Sprintf("K%s+%03d+%05d", sk.Name, algNum, sk.Keyid)
	if err := writePrivateHalf(outdir, base, sk.PrivateKey, sk.JWK); err != nil {
		return err
	}
	if sk.JWK != "" {
		warnRegistryOnlyAlgorithm(os.Stderr, sk.Name, sk.Keyid, sk.Keystr)
	}
	keyRR := sk.Keystr
	if !strings.HasSuffix(keyRR, "\n") {
		keyRR += "\n"
	}
	return writeNewFile(filepath.Join(outdir, base+".key"), []byte(keyRR), 0644)
}

// singleKeyForce is --force of the single-key add/import that is running:
// replace a key that is already in the keystore, as bulk-import --force
// does. It is no flag's storage. Each add and import command owns its own
// "force" flag, and its Run copies the value here through
// takeSingleKeyForce, so no other command's --force reaches the request.
var singleKeyForce bool

// takeSingleKeyForce returns --force of the add or import command that is
// running, and clears the flag, so a command tree that is run again does
// not carry the --force of the earlier run into a replacement it did not
// ask for.
func takeSingleKeyForce(cmd *cobra.Command) bool {
	force, _ := cmd.Flags().GetBool("force")
	_ = cmd.Flags().Set("force", "false")
	return force
}

const singleKeyForceHelp = "Replace the key if it is already in the keystore (same zone and keyid); " +
	"the replacement resets its state to created. Without it an identical key is reported unchanged " +
	"and a differing one is refused"

// isJWKFile: the single-key import tells a JWK by its .jwk name, as it
// tells the halves of a bind pair by .key and .private.
func isJWKFile(name string) bool { return strings.HasSuffix(name, ".jwk") }

// jwkAddPost builds the "add" for a JWK file. The CLI does not parse the
// JWK: the daemon applies the draft's import rules, which need the
// algorithm, and checks the key's owner against --zone. The .key file
// beside the JWK, when there is one, goes along so the stored RR keeps its
// TTL; the daemon checks it is the JWK's key.
func jwkAddPost(command, file string) tdns.KeystorePost {
	jwk, err := os.ReadFile(file)
	if err != nil {
		log.Fatalf("Error reading JWK file '%s': %v", file, err)
	}
	var keyRR string
	if pub, err := os.ReadFile(strings.TrimSuffix(file, ".jwk") + ".key"); err == nil {
		keyRR = string(pub)
	} else if !os.IsNotExist(err) {
		log.Fatalf("Error reading the public key beside '%s': %v", file, err)
	}
	return tdns.KeystorePost{
		Command:    command,
		SubCommand: "add",
		Zone:       tdns.Globals.Zonename,
		JWK:        string(jwk),
		KeyRR:      keyRR,
		State:      "created",
	}
}

// warnRegistryOnlyAlgorithm prints core.RegistryOnlyAlgorithmNote as a
// warning for a key just written as a JWK. The export has succeeded; the
// warning is for whoever hands the file to a peer that may number the
// algorithm differently. The number is read from the exported key RR, not
// looked up by name, so the warning does not depend on which algorithms
// this CLI binary links.
func warnRegistryOnlyAlgorithm(w io.Writer, zone string, keyid uint16, keyRR string) {
	rr, err := dns.NewRR(strings.TrimSpace(keyRR))
	if err != nil || rr == nil {
		return
	}
	var alg uint8
	switch k := rr.(type) {
	case *dns.DNSKEY:
		alg = k.Algorithm
	case *dns.KEY:
		alg = k.Algorithm
	default:
		return
	}
	if note := core.RegistryOnlyAlgorithmNote(alg); note != "" {
		fmt.Fprintf(w, "WARNING: %s keyid %d: %s\n", zone, keyid, note)
	}
}

// writePrivateHalf writes the daemon's rendering of the private key: a JWK
// to base.jwk when there is one, otherwise base.private. 0600 either way;
// a JWK export is a private key too.
func writePrivateHalf(outdir, base, priv, jwk string) error {
	if jwk != "" {
		return writeNewFile(filepath.Join(outdir, base+".jwk"), []byte(jwk), 0600)
	}
	return writeNewFile(filepath.Join(outdir, base+".private"), []byte(priv), 0600)
}

func writeDnssecExportFiles(dk tdns.DnssecKey, outdir string) error {
	algNum, ok := AlgorithmNumber(strings.ToUpper(dk.Algorithm))
	if !ok {
		return fmt.Errorf("unknown algorithm %q in exported key", dk.Algorithm)
	}
	base := fmt.Sprintf("K%s+%03d+%05d", dk.Name, algNum, dk.Keyid)
	if err := writePrivateHalf(outdir, base, dk.PrivateKey, dk.JWK); err != nil {
		return err
	}
	if dk.JWK != "" {
		warnRegistryOnlyAlgorithm(os.Stderr, dk.Name, dk.Keyid, dk.Keystr)
	}
	keyRR := dk.Keystr
	if !strings.HasSuffix(keyRR, "\n") {
		keyRR += "\n"
	}
	return writeNewFile(filepath.Join(outdir, base+".key"), []byte(keyRR), 0644)
}

func dnssecKeyMgmt(role, cmd string) {
	data := tdns.KeystorePost{
		Command:    "dnssec-mgmt",
		SubCommand: cmd,
		KeyFormat:  keyExportFormat,
	}

	api, err := GetApiClient(role, true)
	if err != nil {
		log.Fatalf("Error creating API client: %v", err)
	}

	switch cmd {
	case "list":
		// no action

	case "add", "import":
		fmt.Printf("Adding DNSSEC key pair to keystore\n")
		if isJWKFile(filename) {
			data = jwkAddPost("dnssec-mgmt", filename)
			break
		}
		pkc, err := tdns.ReadPrivateKey(filename)
		if err != nil {
			log.Fatalf("Error reading key '%s': %v", filename, err)
		}

		if pkc == nil {
			log.Fatalf("Error: no DNSKEY found in keyfile '%s'", filename)
		}

		fmt.Printf("DNSKEY RR: %s\n", pkc.DnskeyRR.String())

		if pkc.KeyType == dns.TypeDNSKEY {
			if !core.EqualNames(pkc.DnskeyRR.Header().Name, tdns.Globals.Zonename) {
				log.Fatalf("Error: name of zone (%s) and name of key (%s) do not match",
					tdns.Globals.Zonename, pkc.DnskeyRR.Header().Name)
			}

			data = tdns.KeystorePost{
				Command:         "dnssec-mgmt",
				SubCommand:      "add",
				Zone:            tdns.Globals.Zonename,
				PrivateKeyCache: pkc,
				State:           "created",
			}
		}

	case "generate":
		data.Zone = tdns.Globals.Zonename
		// Bare "-a" lists the server's DNSSEC algorithms and exits;
		// otherwise resolve the name to a codepoint via the server.
		data.Algorithm = ResolveAlgorithm(role, useDNSSEC)
		data.KeyType = keytype // "KSK|ZSK|CSK"
		data.State = NewState

	case "rollover":
		data.Zone = tdns.Globals.Zonename
		data.KeyType = keytype

	case "delete", "setstate", "export":
		data.Keyid = uint16(keyid)
		data.Zone = tdns.Globals.Zonename
		data.Keyname = tdns.Globals.Zonename

	case "clear", "policy-cleanup":
		data.Zone = tdns.Globals.Zonename

	case "check":
		if z := strings.TrimSpace(tdns.Globals.Zonename); z != "" {
			data.Zone = dns.Fqdn(z)
		}

	default:
		fmt.Printf("Unknown keystore command: \"%s\"\n", cmd)
		os.Exit(1)
	}

	if cmd == "setstate" {
		data.State = NewState
	}
	if cmd == "add" || cmd == "import" {
		data.Force = singleKeyForce
	}

	tr, err := SendKeystoreCmd(api, data)
	if err != nil {
		fmt.Printf("Error: %v\n", err)
		os.Exit(1)
	}

	if tr.Error {
		fmt.Printf("Error from the daemon: %s\n", tr.ErrorMsg)
		os.Exit(1)
	}

	switch cmd {
	case "list":
		fmt.Print(formatDnssecKeyList(tr.Dnskeys, tdns.Globals.ShowHeaders))

	case "export":
		if len(tr.Dnskeys) == 0 {
			fmt.Printf("No key returned for zone %s keyid %d\n",
				tdns.Globals.Zonename, keyid)
			os.Exit(1)
		}
		for _, v := range tr.Dnskeys {
			if err := writeDnssecExportFiles(v, outdir); err != nil {
				fmt.Printf("Error writing key files: %v\n", err)
				os.Exit(1)
			}
		}
		if tr.Msg != "" {
			fmt.Printf("%s\n", tr.Msg)
		}

	case "add", "import", "generate", "delete", "setstate", "rollover", "clear", "policy-cleanup":
		if tr.Msg != "" {
			fmt.Printf("%s\n", tr.Msg)
		}

	case "check":
		fmt.Print(formatKeyViolations(tr.Msg, tr.KeyViolations))
		if len(tr.KeyViolations) > 0 {
			os.Exit(1)
		}
	}

}

// formatKeyViolations renders "keystore dnssec check": the daemon's summary
// and one line per violation.
func formatKeyViolations(msg string, violations []tdns.KeyInvariantViolation) string {
	var b strings.Builder
	if msg != "" {
		b.WriteString(msg + "\n")
	}
	for _, v := range violations {
		b.WriteString("  " + v.String() + "\n")
	}
	return b.String()
}

// dnssecKeyPurgeCmd handles "keystore dnssec purge". The zone "all"
// passes through verbatim (no Fqdn); anything else is normalized. The
// server returns the set of keys it deleted (or would delete in
// dry-run mode); we print them in the same column format as 'list'.
func dnssecKeyPurgeCmd(role string, cmd *cobra.Command) {
	zoneArg := strings.TrimSpace(tdns.Globals.Zonename)
	if zoneArg == "" {
		fmt.Println("Error: --zone is required (use 'all' to purge every zone)")
		os.Exit(1)
	}
	if strings.EqualFold(zoneArg, "all") {
		zoneArg = "all"
	} else {
		zoneArg = dns.Fqdn(zoneArg)
	}
	force, _ := cmd.Flags().GetBool("force")

	api, err := GetApiClient(role, true)
	if err != nil {
		log.Fatalf("Error creating API client: %v", err)
	}

	tr, err := SendKeystoreCmd(api, tdns.KeystorePost{
		Command:    "dnssec-mgmt",
		SubCommand: "purge",
		Zone:       zoneArg,
		Force:      force,
	})
	if err != nil {
		fmt.Printf("Error: %v\n", err)
		os.Exit(1)
	}
	if tr.Error {
		fmt.Printf("Error from the daemon: %s\n", tr.ErrorMsg)
		os.Exit(1)
	}

	if len(tr.Dnskeys) > 0 {
		if force {
			fmt.Println("Purged DNSSEC key pairs:")
		} else {
			fmt.Println("DNSSEC key pairs that would be purged:")
		}
		type entry struct {
			zone, keyid, alg, keystr string
			flags                    uint16
		}
		var entries []entry
		for k, v := range tr.Dnskeys {
			tmp := strings.SplitN(k, "::", 2)
			if len(tmp) != 2 {
				continue
			}
			entries = append(entries, entry{
				zone:   tmp[0],
				keyid:  tmp[1],
				flags:  v.Flags,
				alg:    v.Algorithm,
				keystr: v.Keystr,
			})
		}
		sort.Slice(entries, func(i, j int) bool {
			if entries[i].zone != entries[j].zone {
				return entries[i].zone < entries[j].zone
			}
			return entries[i].keyid < entries[j].keyid
		})
		var out []string
		for _, e := range entries {
			out = append(out, fmt.Sprintf("%s|%s|%d|%s|%.50s...\n",
				e.zone, e.keyid, e.flags, e.alg, e.keystr))
		}
		if tdns.Globals.ShowHeaders {
			out = append([]string{"Signer|KeyID|Flags|Algorithm|DNSKEY Record"}, out...)
		}
		fmt.Printf("%s\n", columnize.SimpleFormat(out))
	}
	if tr.Msg != "" {
		fmt.Println(tr.Msg)
	}
}

func dnssecGenDS(role string) {
	api, err := GetApiClient(role, true)
	if err != nil {
		log.Fatalf("Error: failed to get API client: %v", err)
	}

	// First, list all DNSSEC keys to find the ones for our zone
	data := tdns.KeystorePost{
		Command:    "dnssec-mgmt",
		SubCommand: "list",
	}

	tr, err := SendKeystoreCmd(api, data)
	if err != nil {
		log.Fatalf("Error listing DNSSEC keys: %v", err)
	}

	if tr.Error {
		log.Fatalf("Error from keystore: %s", tr.ErrorMsg)
	}

	if len(tr.Dnskeys) == 0 {
		fmt.Printf("No DNSSEC keys found in keystore\n")
		return
	}

	zone := dns.Fqdn(tdns.Globals.Zonename)
	trimmed := strings.TrimSuffix(zone, ".")
	if trimmed == "" {
		log.Fatalf("Error: cannot generate DS for root zone")
	}

	// Filter keys for the specified zone and optionally keyid
	ksks := make([]tdns.DnssecKey, 0, len(tr.Dnskeys))
	for k, v := range tr.Dnskeys {
		parts := strings.Split(k, "::")
		if len(parts) != 2 {
			continue
		}
		keyZone := dns.Fqdn(parts[0])
		if !core.EqualNames(keyZone, zone) {
			continue
		}

		// Parse keyid from the map key
		keyidStr := parts[1]
		parsedKeyid, err := strconv.ParseUint(keyidStr, 10, 16)
		if err != nil {
			if tdns.Globals.Verbose {
				fmt.Printf("Warning: skipping key with invalid keyid %s: %v\n", keyidStr, err)
			}
			continue
		}
		v.Keyid = uint16(parsedKeyid)

		// If --keyid was specified, filter by it
		if keyid != 0 && uint16(parsedKeyid) != uint16(keyid) {
			continue
		}

		// Filter for KSKs (keys with SEP flag bit 0 set, flags & 0x0001 != 0)
		// Note: SEP flag is bit 0 (0x0001), ZONE flag is bit 8 (0x0100)
		// ZSK = 256 (0x0100) = only ZONE flag, KSK = 257 (0x0101) = ZONE + SEP flags
		// For DS generation, we want KSKs (SEP bit 0 set)
		if v.Flags&0x0001 == 0 {
			continue
		}

		ksks = append(ksks, v)
	}

	// Sort KSKs by Keyid after collecting all of them
	sort.Slice(ksks, func(i, j int) bool {
		return ksks[i].Keyid < ksks[j].Keyid
	})

	if len(ksks) == 0 {
		if keyid != 0 {
			fmt.Printf("No KSK with keyid %d found for zone %s\n", keyid, zone)
		} else {
			fmt.Printf("No KSK (Key Signing Key) found for zone %s\n", zone)
			fmt.Println("KSKs are identified by having the SEP (Secure Entry Point) bit set (flags & 0x0001 != 0)")
		}
		return
	}

	fmt.Printf("Found %d KSK(s) for zone %s\n\n", len(ksks), zone)
	fmt.Println("DS records (for parent zone):")
	fmt.Println()

	// Generate DS records for each KSK using SHA-256 and SHA-384
	for i, ksk := range ksks {
		// Parse the DNSKEY record from Keystr (the Key field may not be populated)
		rr, err := dns.NewRR(ksk.Keystr)
		if err != nil {
			fmt.Printf("Error parsing DNSKEY record for keyid %d: %v\n", ksk.Keyid, err)
			continue
		}
		dnskey, ok := rr.(*dns.DNSKEY)
		if !ok {
			fmt.Printf("Error: keyid %d is not a DNSKEY record\n", ksk.Keyid)
			continue
		}

		keytag := dnskey.KeyTag()
		algorithm := dnskey.Algorithm
		alg := dns.AlgorithmToString[algorithm]

		// Generate DS with SHA-256 (digest type 2)
		ds256 := dnskey.ToDS(dns.SHA256)
		if ds256 != nil {
			fmt.Printf("%s. IN DS %d %d %d %s ; %s (SHA-256)\n", trimmed, keytag, algorithm, dns.SHA256, ds256.Digest, alg)
		}

		// Generate DS with SHA-384 (digest type 4)
		ds384 := dnskey.ToDS(dns.SHA384)
		if ds384 != nil {
			fmt.Printf("%s. IN DS %d %d %d %s ; %s (SHA-384)\n", trimmed, keytag, algorithm, dns.SHA384, ds384.Digest, alg)
		}

		if i < len(ksks)-1 {
			fmt.Println()
		}
	}

}

func SendKeystoreCmd(api *tdns.ApiClient, data tdns.KeystorePost) (tdns.KeystoreResponse, error) {

	// fmt.Printf("Sending keystore command: %v\n", data)

	var kr tdns.KeystoreResponse

	bytebuf := new(bytes.Buffer)
	json.NewEncoder(bytebuf).Encode(data)

	status, buf, err := api.Post("/keystore", bytebuf.Bytes())
	if err != nil {
		log.Println("Error from Api Post:", err)
		return kr, fmt.Errorf("error from api post: %v", err)
	}
	if tdns.Globals.Verbose {
		fmt.Printf("Status: %d\n", status)
	}

	err = json.Unmarshal(buf, &kr)
	if err != nil {
		return kr, fmt.Errorf("error from unmarshal: %v", err)
	}

	if kr.Error {
		return kr, fmt.Errorf("%s", kr.ErrorMsg)
	}

	return kr, nil
}

// formatDnssecKeyList renders "keystore dnssec list": one line per key,
// sorted by zone, state and keyid, with the zone's API owner ("-" when the
// zone is not served here) and the mechanism columns pub, sign and ds beside
// the state; ds is "-" while unknown. A state is shown as the
// daemon reports it, an owner's states included: the columns say what the
// key does, whatever its state is called.
func formatDnssecKeyList(keys map[string]tdns.DnssecKey, showHeaders bool) string {
	if len(keys) == 0 {
		return "No DNSSEC key pairs found\n"
	}
	type entry struct {
		zone, owner, state, keyid  string
		flags                      uint16
		alg, pub, sign, ds, keystr string
	}
	var entries []entry
	for k, v := range keys {
		tmp := strings.Split(k, "::")
		entries = append(entries, entry{
			zone: tmp[0], owner: dashIfEmpty(v.ApiOwner), state: v.State, keyid: tmp[1],
			flags: v.Flags, alg: v.Algorithm, keystr: v.Keystr,
			pub: flagColumn(v.Pub), sign: flagColumn(v.Sign), ds: dsColumn(v.DS),
		})
	}
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].zone != entries[j].zone {
			return entries[i].zone < entries[j].zone
		}
		if entries[i].state != entries[j].state {
			return entries[i].state < entries[j].state
		}
		// Key ids are decimal: 999 before 10000.
		ki, ei := strconv.ParseUint(entries[i].keyid, 10, 16)
		kj, ej := strconv.ParseUint(entries[j].keyid, 10, 16)
		if ei != nil || ej != nil {
			return entries[i].keyid < entries[j].keyid
		}
		return ki < kj
	})
	var out [][]string
	if showHeaders {
		out = append(out, []string{"Signer", "API owner", "State", "Pub", "Sign", "DS", "KeyID", "Flags", "Algorithm", "DNSKEY Record"})
	}
	for _, e := range entries {
		out = append(out, []string{e.zone, e.owner, e.state, e.pub, e.sign, e.ds, e.keyid,
			strconv.Itoa(int(e.flags)), e.alg, fmt.Sprintf("%.50s...", e.keystr)})
	}
	return "Known DNSSEC key pairs:\n" + formatCells(out) + "\n"
}

// formatSig0KeyList renders "keystore sig0 list": a row per key, sorted,
// with the API owner of the key's zone ("-" when it has none).
func formatSig0KeyList(keys map[string]tdns.Sig0Key, showHeaders bool) string {
	if len(keys) == 0 {
		return "No SIG(0) key pairs found\n"
	}
	var out, rows [][]string
	if showHeaders {
		out = append(out, []string{"Signer", "API owner", "State", "KeyID", "Algorithm", "KEY Record"})
	}
	for k, v := range keys {
		tmp := strings.Split(k, "::")
		rows = append(rows, []string{tmp[0], dashIfEmpty(v.ApiOwner), v.State, tmp[1], v.Algorithm,
			fmt.Sprintf("%.50s...", v.Keystr)})
	}
	sortCellRows(rows)
	return formatCells(append(out, rows...)) + "\n"
}

func flagColumn(b bool) string {
	if b {
		return "1"
	}
	return "0"
}

func dsColumn(b *bool) string {
	if b == nil {
		return "-"
	}
	return flagColumn(*b)
}

// keystoreRequestSummary describes a keystore request for the debug log
// without any key material. The request carries private keys in every form
// (PEM, a cached key, JWK, TSIG secrets, bulk imports), so "%v" of the
// struct must never reach a log; this says what is being asked and whether
// key material is attached, not what it is.
func keystoreRequestSummary(d tdns.KeystorePost) string {
	material := d.PrivateKey != "" || d.JWK != "" || d.PrivateKeyCache != nil ||
		d.TsigSecret != "" || d.TsigImportData != "" ||
		len(d.BulkDnssecKeys) > 0 || len(d.BulkSig0Keys) > 0 || len(d.BulkTsigKeys) > 0
	return fmt.Sprintf("command=%q subcommand=%q zone=%q keyname=%q keyid=%d algorithm=%d state=%q keyformat=%q force=%t key-material=%t",
		d.Command, d.SubCommand, d.Zone, d.Keyname, d.Keyid, d.Algorithm, d.State, d.KeyFormat, d.Force, material)
}

// logKeystoreRequest writes the debug line before a keystore command is
// sent, when --debug is on.
func logKeystoreRequest(label string, d tdns.KeystorePost) {
	if tdns.Globals.Debug {
		log.Printf("%s: calling SendKeystoreCmd with %s", label, keystoreRequestSummary(d))
	}
}
