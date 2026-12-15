/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 *
 * The tdns-auth MWE generator (`tdns-cli config mwe --role auth`, and the
 * per-entry `tdns-cli auth config mwe`): a single self-contained YAML, a
 * self-signed cert/key pair, and two example primary zones (one signed, one
 * unsigned) with generated zone files, plus a commented-out secondary.
 * Everything is generated so the resulting tree passes `tdns-cli auth config
 * check` and the daemon starts.
 */
package cli

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	tdns "github.com/johanix/tdns/v2"
)

// MwePorts are the ports a generated daemon listens on.
type MwePorts struct {
	// API is the port of the TCP management API (apiserver.addresses).
	API int
	// DNS is the port of the DNS listeners (listeners.addresses).
	DNS int
}

// MweFile is one file a generator wrote, or found there and kept.
type MweFile struct {
	// What the file is: "config", "certificate", "key", "zone".
	What string
	Path string
	// Kept: the file was there already and was left as it was.
	Kept bool
}

// MweParams is what a generator writes: the daemon config of Role at Path,
// listening on Ports, and the commands its comments name.
type MweParams struct {
	// Role is the daemon's role, as --role names it.
	Role string
	// Name is the entry's name as --name gave it, "" without --name (the
	// role's own entry). The config's comments name the entry's commands
	// with it.
	Name string
	// Path is the daemon config. Its supporting files are named after its
	// stem (MweFilesFor).
	Path  string
	Ports MwePorts
	// CliConfig is the CLI config of the run, "" for the tool's default.
	// The commands in the config's comments name it with --config when it
	// is not the default (cliFor).
	CliConfig string
	// Command is the command line that generated the MWE, as the config's
	// header names it, with the CLI config and --dir absolute (mweAbs).
	// "" is the top-level config mwe of Role and Name.
	Command string
}

// MweGenerator generates the Minimal Working Example of one role's daemon.
// A tool passes one for each role that has one to NewCliConfigCmd, which
// then has `config mwe`. A tool that passes none has no `config mwe`.
type MweGenerator struct {
	// Role is the role the generator is for, as --role names it. It must
	// be one of the tool's roles.
	Role string
	// Ports are the role's default ports, which --api-port and
	// --dns-port replace.
	Ports MwePorts
	// Zones: Generate writes zone files in the stem's zone directory
	// (MweFiles.ZonesDir), which config mwe then checks can be made.
	Zones bool
	// ZoneFiles are the names of the zone files Generate writes in the
	// stem's zone directory, or keeps when they are there. config mwe
	// refuses one that is a symbolic link to nothing.
	ZoneFiles []string
	// DB: the config names a database, the stem's (MweFiles.DBFile), which
	// config mwe notes when one is there already.
	DB bool
	// Generate writes the daemon config at p.Path and its supporting
	// files, named after the config's stem (MweFilesFor), and returns the
	// files it wrote or kept, the config first. The config is created
	// exclusively: one that is there is an error, not overwritten.
	// Generate checks nothing else: config mwe has checked everything
	// before it is called.
	Generate func(p MweParams) ([]MweFile, error)
}

// MweFiles are the supporting files of the daemon config at a path, all
// named after the config file's stem, so that two MWEs in one directory
// share no file: with one certificate two daemons would have one pin, and
// one zone file would be written by two daemons.
type MweFiles struct {
	// Stem is the config file's name without ".yaml" (and without the
	// ".mwe" that the per-entry `config mwe` adds next to an existing
	// config): tdns-auth-test.
	Stem string
	// Dir is the config file's directory.
	Dir string
	// CertFile and KeyFile are the daemon's certificate and key, for its
	// API and its encrypted DNS transports: <dir>/certs/<stem>.crt, .key.
	CertFile, KeyFile string
	// ZonesDir holds the daemon's zone files: <dir>/zones/<stem>.
	ZonesDir string
	// DBFile and LogFile are <dir>/<stem>.db and <dir>/<stem>.log.
	DBFile, LogFile string
}

// MweFilesFor is the supporting files of the daemon config at path.
func MweFilesFor(path string) MweFiles {
	dir := filepath.Dir(path)
	base := strings.TrimSuffix(filepath.Base(path), ".mwe")
	stem := strings.TrimSuffix(base, filepath.Ext(base))
	certs := filepath.Join(dir, "certs")
	return MweFiles{
		Stem:     stem,
		Dir:      dir,
		CertFile: filepath.Join(certs, stem+".crt"),
		KeyFile:  filepath.Join(certs, stem+".key"),
		ZonesDir: filepath.Join(dir, "zones", stem),
		DBFile:   filepath.Join(dir, stem+".db"),
		LogFile:  filepath.Join(dir, stem+".log"),
	}
}

// mweCommand is the config mwe command of role with name ("" for none),
// run as tool: ToolName, or cliFor of the CLI config it is to use.
func mweCommand(tool, role, name string) string {
	c := tool + " config mwe --role " + role
	if name != "" {
		c += " --name " + name
	}
	return c
}

// newConfigMweCmd builds the per-entry `<entry> config mwe` subcommand for
// role, the entry's name, whose daemon is flavour's (auth for an instance
// of tdns-auth). auth and agent generate different trees (see
// generateAuthMwe and generateAgentMwe) because tdns-agent serves no
// primary zones and never signs, so it has no zone files or dnssec: block
// to generate. The top-level `config mwe --role R` (config_mwe_top.go)
// replaces it.
func newConfigMweCmd(role, flavour string) *cobra.Command {
	var dir string

	// The help names flavour's daemon: an instance (signer, of auth) has
	// no daemon of its own name, and its config mwe is not run.
	daemon := "tdns-" + flavour
	generates := `  - a self-signed cert/key pair, <dir>/certs/` + daemon + `.crt and .key (for
    the API server and the encrypted DNS transports)
  - two example primary zones — one unsigned, one signed — using two different
    zone templates, with generated zone files under <dir>/zones/` + daemon + `/
  - a commented-out secondary zone using a third template`
	if flavour == "agent" {
		generates = `  - a self-signed cert/key pair, <dir>/certs/` + daemon + `.crt and .key (for
    the API server and the encrypted DNS transports)
  - two secondary zone templates and a commented-out secondary zone

tdns-agent is secondary-only and never signs, so the generated config declares
no zones and no dnssec: block; the agent starts clean and you add secondaries
by uncommenting the example.`
	}
	instance := role != flavour && (flavour == "auth" || flavour == "agent")
	ownTree := ToolName + " " + roleEntryName(flavour) + " config mwe"

	long := `Generate a Minimal Working Example configuration for ` + daemon + `.

Writes a single self-contained YAML to <dir>/` + daemon + `.yaml (or, if that
file already exists, to <dir>/` + daemon + `.yaml.mwe so nothing is
clobbered). Also generates, unless already present:

` + generates + `

The DNS engine listens on IPv4 and IPv6 localhost; extra listen addresses are
shown commented out. The generated tree is designed to pass
` + "`" + ToolName + " " + roleEntryName(flavour) + " config check`" + `.`
	if instance {
		long += "\n\n" + textAfter("", fmt.Sprintf("%s is an instance of %s: config mwe is not run under it. Use %q.", role, flavour, ownTree))
	}
	c := &cobra.Command{
		Use:   "mwe",
		Short: "Generate a minimal working example config (+ certs, zones) for " + daemon,
		Run: func(cmd *cobra.Command, args []string) {
			switch {
			case instance:
				fatalf("%s", mweInstanceRefusal(role, flavour, mweInstanceRun(cmd, flavour, dir)))
			case role == "auth" || role == "agent":
				runConfigMwe(role, dir, mweTreeCommand(cmd, dir))
			default:
				cliFatalf("config mwe is not implemented for %s", role)
			}
		},
	}
	onMweTopRoles(func() { c.Long = long + mweTopNote(flavour) })
	c.Flags().StringVar(&dir, "dir", "/etc/tdns", "base directory for the generated config, certs and zones")
	return c
}

// mweInstanceRun is the config mwe that the per-entry cmd under an
// instance of flavour names instead: under flavour's command word, run as
// this run was, with --config when it had one and --dir dir as typed when
// it was given. The help cannot know either, and names ToolName.
func mweInstanceRun(cmd *cobra.Command, flavour, dir string) string {
	run := cliForThisRun() + " " + roleEntryName(flavour) + " config mwe"
	if cmd.Flags().Changed("dir") {
		run += " --dir " + shellQuote(dir)
	}
	return run
}

// mweInstanceRefusal is the refusal of the per-entry config mwe under
// role, an instance of flavour, printed after "Error: " as the other
// refusals are: the sentence wrapped at 72, and run, the command to use,
// on the lines after it.
func mweInstanceRefusal(role, flavour, run string) string {
	return textAfter("Error: ", fmt.Sprintf("%s is an instance of %s: config mwe is not run under it. Use:", role, flavour)) +
		"\n" + commandLines(run, 3)
}

// mweTreeCommand is the per-entry config mwe cmd as it runs, as the
// config's header names it: the tool, with --config when this run reads
// another CLI config than the default, the command's words, and --dir
// dir when it was given. The CLI config and dir are absolute (mweAbs,
// mweDirAbs).
func mweTreeCommand(cmd *cobra.Command, dir string) string {
	c := cliFor(mweAbs(thisRunCliConfig())) + " " + strings.TrimPrefix(cmd.CommandPath(), cmd.Root().Name()+" ")
	if cmd.Flags().Changed("dir") {
		c += " --dir " + shellQuote(mweDirAbs(dir))
	}
	return c
}

// mweDirAbs is the per-entry config mwe's --dir made absolute, for the
// paths and the command its files name: "" is the current directory, as
// it always was for the files, so that an empty --dir writes no relative
// path into them either. mweAbs keeps "" for the CLI config, whose "" is
// the tool's default.
func mweDirAbs(dir string) string {
	if a, err := filepath.Abs(dir); err == nil {
		return a
	}
	return dir
}

// mweAbs is the CLI config p made absolute, for the commands an MWE writes
// into its files: a relative --config, as typed, names another file once
// the command is run from another directory. "" (the tool's default CLI
// config) stays "", and so does p when it cannot be made absolute. What
// is printed on the terminal names it as typed. --dir has mweDirAbs.
func mweAbs(p string) string {
	if p == "" {
		return ""
	}
	if a, err := filepath.Abs(p); err == nil {
		return a
	}
	return p
}

// mweTopNote is the per-entry config mwe's pointer to the top-level one
// for flavour's daemon, "" when the tool's config mwe has no generator
// for it (or the tool has no config mwe).
func mweTopNote(flavour string) string {
	cmd := mweTopCommand(ToolName, flavour)
	if cmd == "" {
		return ""
	}
	return "\n\n\"" + cmd + " [--name N]\" does this too, and adds\nthe entry."
}

// AuthMweGenerator is tdns-auth's MWE: one self-contained config, a
// self-signed certificate, and two example primary zones (one signed, one
// unsigned) with their zone files, plus a commented-out secondary.
func AuthMweGenerator() MweGenerator {
	var zoneFiles []string
	for _, z := range mweAuthZones {
		zoneFiles = append(zoneFiles, z.fileName())
	}
	return MweGenerator{Role: "auth", Ports: MwePorts{API: 8989, DNS: 5354}, Zones: true, ZoneFiles: zoneFiles,
		DB: true, Generate: generateAuthMwe}
}

// mweZone describes one example zone the MWE generates.
type mweZone struct {
	name     string
	template string
	signed   bool
}

// fileName is the name of z's zone file in the MWE's zone directory.
func (z mweZone) fileName() string {
	return strings.TrimSuffix(z.name, ".") + ".zone"
}

// mweAuthZones are tdns-auth's example zones: two primaries (different
// templates). A secondary (a third template) is in the config, commented
// out.
var mweAuthZones = []mweZone{
	{name: "signed.example.", template: "signed-primary", signed: true},
	{name: "unsigned.example.", template: "unsigned-primary", signed: false},
}

// generateAuthMwe writes tdns-auth's MWE at path, with its supporting
// files named after the config's stem (MweFilesFor). A certificate pair
// and zone files that are there already are kept.
func generateAuthMwe(p MweParams) ([]MweFile, error) {
	f := MweFilesFor(p.Path)
	for _, d := range []string{f.Dir, f.ZonesDir, filepath.Dir(f.CertFile)} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			return nil, fmt.Errorf("could not create directory %s: %w", d, err)
		}
	}
	files := []MweFile{{What: "config", Path: p.Path}}
	certFiles, err := mweCert(f)
	if err != nil {
		return nil, err
	}
	files = append(files, certFiles...)

	for _, z := range mweAuthZones {
		zf := filepath.Join(f.ZonesDir, z.fileName())
		if _, err := os.Stat(zf); err == nil {
			files = append(files, MweFile{What: "zone", Path: zf, Kept: true})
			continue
		}
		if err := os.WriteFile(zf, []byte(mweZoneFileContent(z.name)), 0o644); err != nil {
			return nil, fmt.Errorf("could not write zone file %s: %w", zf, err)
		}
		files = append(files, MweFile{What: "zone", Path: zf})
	}

	if err := writeMweConfig(p, mweConfigTemplate); err != nil {
		return nil, err
	}
	return files, nil
}

// writeMweConfig writes the daemon config p.Path from tmpl. It is created
// exclusively (O_EXCL): of two runs at once, the second fails instead of
// writing over the first one's config.
func writeMweConfig(p MweParams, tmpl string) error {
	content := newMweTemplate(p).render(tmpl)
	if err := createNewFile(p.Path, []byte(content), 0o644); err != nil {
		return fmt.Errorf("could not write config %s: %w", p.Path, err)
	}
	return nil
}

// mweCert makes the MWE's self-signed certificate and key, f.CertFile and
// f.KeyFile, or keeps the pair that is there.
func mweCert(f MweFiles) ([]MweFile, error) {
	created, err := ensureSelfSignedCert(f.CertFile, f.KeyFile)
	if err != nil {
		return nil, fmt.Errorf("could not generate certificate: %w", err)
	}
	return []MweFile{{What: "certificate", Path: f.CertFile, Kept: !created},
		{What: "key", Path: f.KeyFile, Kept: !created}}, nil
}

// runConfigMwe is the per-entry `<entry> config mwe` of auth and agent:
// the MWE in dir, at tdns-<role>.yaml, or beside it (.mwe) when that
// exists. ran is the command as it ran, for the config's header.
func runConfigMwe(role, dir, ran string) {
	dir = mweDirAbs(dir) // the config names its files with it
	cfgPath := filepath.Join(dir, "tdns-"+role+".yaml")
	restore, drop := func() {}, func() {}
	if _, err := os.Stat(cfgPath); err == nil {
		cfgPath += ".mwe"
		fmt.Printf("Config %s already exists; writing MWE to %s instead.\n",
			filepath.Join(dir, "tdns-"+role+".yaml"), cfgPath)
		if restore, drop, err = setAsideOldMwe(cfgPath); err != nil {
			cliFatalf("%v", err)
		}
	}
	gen := AuthMweGenerator()
	if role == "agent" {
		gen = AgentMweGenerator()
	}
	files, err := gen.Generate(MweParams{Role: role, Path: cfgPath, Ports: gen.Ports,
		CliConfig: thisRunCliConfig(), Command: ran})
	if err != nil {
		restore()
		cliFatalf("%v", err)
	}
	drop()
	printMweFiles(files)
	printMweNextSteps(role, role, cfgPath)
	fmt.Println(commandLines(cliForThisRun()+" "+role+" config check --serverconfig "+shellQuote(cfgPath), 3))
}

// setAsideOldMwe moves aside (to <path>.old) the .mwe that an earlier
// per-entry config mwe left at path, which this one replaces: the
// generators create the config exclusively. restore puts it back, for a
// run whose generator failed; drop removes it once the new one is
// written. With none at path, both do nothing.
func setAsideOldMwe(path string) (restore, drop func(), err error) {
	old := path + ".old"
	nothing := func() {}
	if err := os.Rename(path, old); errors.Is(err, fs.ErrNotExist) {
		return nothing, nothing, nil
	} else if err != nil {
		return nil, nil, fmt.Errorf("could not replace the earlier MWE %s: %w", path, err)
	}
	return func() { os.Rename(old, path) }, func() { os.Remove(old) }, nil
}

// printMweFiles is the per-entry `config mwe`'s summary of what it wrote.
func printMweFiles(files []MweFile) {
	fmt.Println()
	for _, f := range files {
		verb := "Wrote"
		if f.Kept {
			verb = "Kept"
		}
		fmt.Printf("%-18s %s\n", verb+" "+f.What+":", f.Path)
	}
}

// printMweNextSteps says how to start the MWE daemon of the given type
// whose config is cfgPath, let it take TLS clients, and give tdns-cli
// an entry for it named name.
func printMweNextSteps(daemonType, name, cfgPath string) {
	access := tdns.ApiAccessFilePath("", cfgPath)
	tool := cliForThisRun() // with --config, when this run read another CLI config
	add := tool + " config add " + shellQuote(cfgPath)
	if name != daemonType {
		add = tool + " config add --name " + shellQuote(name) + " " + shellQuote(cfgPath)
	}
	fmt.Printf("\nNext steps: start the daemon,\n%s\n", commandLines("tdns-"+daemonType+" --config "+shellQuote(cfgPath), 3))
	fmt.Printf("create its access file, so that it takes TLS clients,\n%s\n", commandLines("touch "+shellQuote(access), 3))
	fmt.Printf("and, as root, give %s an entry for it:\n%s\n", ToolName, commandLines(add, 3))
	fmt.Printf("Validate the config any time with:\n")
}

// ---------------------------------------------------------------------------
// Config rendering
// ---------------------------------------------------------------------------

// mweTemplate is what the MWE templates' {{...}} placeholders stand for.
type mweTemplate struct {
	role      string // {{ROLE}}
	generated string // {{GENERATED}}: the command that generates it
	check     string // {{CHECK}}: the command that checks it
	files     MweFiles
	ports     MwePorts
}

// newMweTemplate is the placeholders of the MWE p. The commands name the
// CLI config by its absolute path (mweAbs).
func newMweTemplate(p MweParams) mweTemplate {
	entry := p.Name
	if entry == "" {
		entry = p.Role
	}
	tool := cliFor(mweAbs(p.CliConfig))
	generated := p.Command
	if generated == "" {
		generated = mweCommand(tool, p.Role, p.Name)
	}
	return mweTemplate{
		role:      p.Role,
		generated: generated,
		check:     tool + " " + entry + " config check --serverconfig <this file>",
		files:     MweFilesFor(p.Path),
		ports:     p.Ports,
	}
}

// render substitutes the placeholders in tmpl, all in one pass, so that
// no value substituted (a path with "{{ROLE}}" in it, say) is read again
// as a placeholder. Placeholders in {{...}} form avoid fmt verb collisions
// with the %s zone pattern shown in a comment. The paths in YAML values
// ({{CERT}}, {{KEY}}, {{DB}}, {{LOG}}, and {{ZONEFILE:<name>}}, the zone
// file <name> in the zone directory) are YAML scalars, quoted when YAML
// would misread them plain (yamlScalar): a --dir with ": " or " #" in it
// would otherwise make the config invalid, or cut the path at a comment.
// {{ZONESDIR}} is the zone directory as is, for the comments. A
// placeholder render does not know is left as it is.
func (t mweTemplate) render(tmpl string) string {
	vals := map[string]string{
		"ROLE":      t.role,
		"GENERATED": t.generated,
		"CHECK":     t.check,
		"DIR":       t.files.Dir,
		"ZONESDIR":  t.files.ZonesDir,
		"CERT":      yamlScalar(t.files.CertFile),
		"KEY":       yamlScalar(t.files.KeyFile),
		"DB":        yamlScalar(t.files.DBFile),
		"LOG":       yamlScalar(t.files.LogFile),
		"APIPORT":   strconv.Itoa(t.ports.API),
		"DNSPORT":   strconv.Itoa(t.ports.DNS),
	}
	return mwePlaceholder.ReplaceAllStringFunc(tmpl, func(m string) string {
		sm := mwePlaceholder.FindStringSubmatch(m)
		switch v, ok := vals[sm[1]]; {
		case sm[1] == "ZONEFILE" && sm[2] != "":
			return yamlScalar(filepath.Join(t.files.ZonesDir, sm[2][1:]))
		case ok && sm[2] == "":
			return v
		}
		return m
	})
}

// mwePlaceholder is a placeholder of the MWE templates: {{NAME}}, or
// {{ZONEFILE:<name>}}.
var mwePlaceholder = regexp.MustCompile(`\{\{([A-Z]+)(:[^}]+)?\}\}`)

// mweConfigTemplate is the single-file MWE. Placeholders in {{...}} form are
// substituted by mweTemplate.render.
const mweConfigTemplate = `# Minimal Working Example — tdns-{{ROLE}}
#
# Generated by ` + "`{{GENERATED}}`" + `. Self-contained: one file, a
# self-signed cert, and two example primary zones with generated zone files.
# Validate it any time with:
#   {{CHECK}}

service:
   name:  TDNS-AUTH

listeners:
   # Listen on IPv4 and IPv6 localhost. Port {{DNSPORT}} is used so the server
   # runs unprivileged; use 53 for a real deployment (needs root/capabilities).
   addresses:   [ 127.0.0.1:{{DNSPORT}}, '[::1]:{{DNSPORT}}' ]
   # Add more listen addresses by uncommenting/extending, e.g.:
   #   addresses: [ 127.0.0.1:{{DNSPORT}}, '[::1]:{{DNSPORT}}', 192.0.2.53:53, '[2001:db8::53]:53' ]
   transports:  [ do53 ]
   # For encrypted transports, add them here and the cert/key are already set:
   #   transports: [ do53, dot, doh, doq ]
   #   ports:
   #      dot: [ 853 ]
   #      doh: [ 443 ]
   #      doq: [ 853 ]
   #   doh-path: /dns-query   # the one path DoH answers on; this is the default
   certfile:  {{CERT}}
   keyfile:   {{KEY}}

apiserver:
   addresses:  [ 127.0.0.1:{{APIPORT}} ]
   certfile:   {{CERT}}
   keyfile:    {{KEY}}

db:
   file:  {{DB}}

log:
   file:   {{LOG}}
   level:  info

# One DNSSEC policy, referenced by the signed zone below. ED25519 for both
# roles (same algorithm needs no split-algorithms entry), static keys.
dnssec:
   policies:
      default:
         algorithm:  ED25519
         ksk: { lifetime: forever }
         zsk: { lifetime: forever }
         csk: { lifetime: none }
         sigvalidity:
            default:  14d
            dnskey:   30d
            ds:       14d

# childsync: what a childsync zone offers its children. Defined but not yet
# switched on: no zone below carries the childsync option, so nothing is
# published. Policies are inert until a zone binds one, which makes this safe
# to ship and gives you something to reference when you do enable it.
#
# To make a zone a childsync zone: add childsync to its options: and
# (optionally) delegationpolicy: <name> to pick a policy.
# Omitting delegationpolicy: binds "default"; naming a policy that does not
# exist QUARANTINES the zone, so config check verifies the reference.
childsync:
   policies:
      # How a child's SIG(0) key becomes trusted. Two orthogonal axes:
      # mechanisms = WHERE to look for the key, require-dnssec = HOW strongly
      # to trust what is found. manual: is a separate flag, not a mechanism.
      default:
         bootstrap:
            mechanisms:      [ at-apex, at-ns ]
            require-dnssec:  true
            manual:          false
            allow-unvalidated-upload: false
            retry:
               max-attempts: 5
               interval:     10s
      # Automatic lookup still happens, but an operator confirms before the
      # key is trusted. This is what the shipped parent zone templates use.
      manual:
         bootstrap:
            mechanisms:      [ at-apex, at-ns ]
            require-dnssec:  true
            manual:          true
            allow-unvalidated-upload: false
      # Nothing automatic at all: advertises "manual" only. A child running
      # the default methods will refuse to bootstrap against this.
      locked-down:
         bootstrap:
            mechanisms:      [ ]
            manual:          true
            allow-unvalidated-upload: false
   # Which DSYNC schemes this parent advertises at _dsync.<zone>. There is
   # deliberately no bootstrap.methods: here — the SVCB advertisement is
   # DERIVED from each zone's bound policy, so a parent cannot advertise
   # something it will not do.
   schemes: [ notify, update ]
   notify:
      types:     [ CDS, CSYNC ]
      target:    notifications.{ZONENAME}
      port:      {{DNSPORT}}
      addresses: [ 127.0.0.1, '::1' ]
   update:
      types:     [ ANY ]
      target:    updates.{ZONENAME}
      port:      {{DNSPORT}}
      addresses: [ 127.0.0.1, '::1' ]
      keygen:
         algorithm: ED25519

# Zone templates. The two primaries below use two DIFFERENT templates; the
# commented-out secondary uses a third.
templates:
   - name:   unsigned-primary
     type:   primary
     store:  map

   - name:          signed-primary
     type:          primary
     store:         map
     options:       [ online-signing ]
     dnssecpolicy:  default

   - name:   basic-secondary
     type:   secondary
     store:  map

zones:
   # Unsigned primary (template: unsigned-primary).
   - name:      unsigned.example.
     zonefile:  {{ZONEFILE:unsigned.example.zone}}
     template:  unsigned-primary
     downstreams:
        - { prefix: "127.0.0.0/8", key: NOKEY }
        - { prefix: "::1/128",     key: NOKEY }

   # Signed primary (template: signed-primary -> online-signing + dnssecpolicy).
   - name:      signed.example.
     zonefile:  {{ZONEFILE:signed.example.zone}}
     template:  signed-primary
     downstreams:
        - { prefix: "127.0.0.0/8", key: NOKEY }
        - { prefix: "::1/128",     key: NOKEY }

   # Example SECONDARY zone (template: basic-secondary). Uncomment and point
   # upstreams: at your real primary to enable. A template may instead carry a
   # zonefile pattern like  zonefile: {{ZONESDIR}}/%szone  to derive the path.
   # - name:      secondary.example.
   #   template:  basic-secondary
   #   upstreams:
   #      - { addr: "192.0.2.1:53", key: NOKEY }
   #   allow-notify:
   #      - { prefix: "192.0.2.1", key: NOKEY }
`

// mweZoneFileContent returns a minimal, valid zone file (SOA + NS + address
// records) for the named zone. The name includes its trailing dot.
func mweZoneFileContent(zone string) string {
	return "" +
		"$ORIGIN " + zone + "\n" +
		"$TTL 3600\n" +
		"@     IN SOA  ns1." + zone + " hostmaster." + zone + " ( 1 3600 1800 1209600 3600 )\n" +
		"@     IN NS   ns1." + zone + "\n" +
		"ns1   IN A    127.0.0.1\n" +
		"ns1   IN AAAA ::1\n" +
		"www   IN A    127.0.0.1\n" +
		"www   IN AAAA ::1\n"
}

// ---------------------------------------------------------------------------
// Cert + key generation
// ---------------------------------------------------------------------------

// ensureSelfSignedCert writes a self-signed ECDSA P-256 cert/key pair for
// localhost to certFile/keyFile unless BOTH already exist, writing over
// neither. Returns whether a new pair was created.
func ensureSelfSignedCert(certFile, keyFile string) (bool, error) {
	_, cerr := os.Stat(certFile)
	_, kerr := os.Stat(keyFile)
	if cerr == nil && kerr == nil {
		return false, nil // reuse existing pair
	}
	// Only one of the pair exists: do NOT regenerate, which would silently
	// overwrite the pre-existing file. Fail so the operator resolves it.
	if cerr == nil || kerr == nil {
		return false, fmt.Errorf("partial cert/key pair found (cert exists: %v, key exists: %v) — remove both or supply both, will not overwrite", cerr == nil, kerr == nil)
	}

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return false, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return false, err
	}
	now := time.Now()
	tmpl := x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "localhost"},
		NotBefore:             now.Add(-1 * time.Hour),
		NotAfter:              now.AddDate(10, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		DNSNames:              []string{"localhost"},
		IPAddresses:           []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		return false, err
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return false, err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	// Both are created exclusively (O_EXCL), the key first: of two runs
	// that make the pair at once, only the one that created the key goes
	// on to the certificate, so no pair is one run's certificate and the
	// other's key. A certificate that cannot be created takes this run's
	// key with it.
	if err := createNewFile(keyFile, keyPEM, 0o600); err != nil {
		return false, err
	}
	if err := createNewFile(certFile, certPEM, 0o644); err != nil {
		os.Remove(keyFile)
		return false, err
	}
	return true, nil
}
