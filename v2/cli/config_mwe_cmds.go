/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 *
 * The tdns-auth MWE generator (`tdns-cli config mwe --role auth`): a single self-contained YAML, a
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
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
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
	// Generate writes the daemon config at path and its supporting files,
	// named after the config's stem (MweFilesFor), and returns the files
	// it wrote or kept, the config first. binary is --command, the absolute path of the
	// program that runs the daemon, which the config gets as
	// service.binary (Johan, 2026-12-17): config add writes that as the
	// entry's command:. Generate checks nothing: config mwe has checked
	// everything before it is called (mweBinaryProblem).
	Generate func(role, path, binary string, ports MwePorts) ([]MweFile, error)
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

// mweGeneratedBy is the command line that generates the MWE of role, run
// by binary, as the config's comments name it: --command too, which
// config mwe requires.
func mweGeneratedBy(role, binary string) string {
	return toolCmd() + " config mwe --role " + role + " --command " + shellQuote(binary)
}

// mweBinaryProblem is why command, config mwe's --command, cannot be the
// service.binary of role's MWE, or "": it is missing, or it is not an
// absolute path to an executable regular file (binaryProblem). No path is
// guessed or defaulted for it, not even where make install puts the
// daemon (Johan, 2026-12-17: "Stuff should be explicit"). config mwe asks
// it before anything is written.
func mweBinaryProblem(role, command string) string {
	switch {
	case command == "":
		return "--command is required: the path of the binary that runs the " + role + " daemon"
	case !filepath.IsAbs(command):
		return fmt.Sprintf("--command %s is not an absolute path: give the path of the binary that runs the %s daemon", command, role)
	}
	if p := binaryProblem(command); p != "" {
		return fmt.Sprintf("--command %s %s: give the path of the binary that runs the %s daemon", command, p, role)
	}
	return ""
}

// mweBinaryRefusal is config mwe's refusal of its --command, command
// ("" when none was given), for why (mweBinaryProblem), printed after
// "Error: ", with retry, the same run with --command <path to the
// binary>, to run instead.
func mweBinaryRefusal(command, why, retry string) string {
	again := "Run it with --command:"
	if command != "" {
		again = "Run it again with the right --command:"
	}
	return textAfter("Error: ", why+". Nothing was written. "+again) + "\n" +
		commandLines(retry+" --command "+mweBinaryPlaceholder, 3)
}

// mweBinaryPlaceholder stands for the binary in a refusal's command: the
// operator's to say.
const mweBinaryPlaceholder = "<path to the binary>"

// AuthMweGenerator is tdns-auth's MWE: one self-contained config, a
// self-signed certificate, and two example primary zones (one signed, one
// unsigned) with their zone files, plus a commented-out secondary.
func AuthMweGenerator() MweGenerator {
	return MweGenerator{Role: "auth", Ports: MwePorts{API: 8989, DNS: 5354}, Generate: generateAuthMwe}
}

// mweZone describes one example zone the MWE generates.
type mweZone struct {
	name     string
	template string
	signed   bool
}

// generateAuthMwe writes tdns-auth's MWE at path, with its supporting
// files named after the config's stem (MweFilesFor). A certificate pair
// and zone files that are there already are kept.
func generateAuthMwe(role, path, binary string, ports MwePorts) ([]MweFile, error) {
	f := MweFilesFor(path)
	for _, d := range []string{f.Dir, f.ZonesDir, filepath.Dir(f.CertFile)} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			return nil, fmt.Errorf("could not create directory %s: %w", d, err)
		}
	}
	files := []MweFile{{What: "config", Path: path}}
	certFiles, err := mweCert(f)
	if err != nil {
		return nil, err
	}
	files = append(files, certFiles...)

	// Example zones: two primaries (different templates), one secondary
	// (third template, emitted commented-out below).
	zones := []mweZone{
		{name: "signed.example.", template: "signed-primary", signed: true},
		{name: "unsigned.example.", template: "unsigned-primary", signed: false},
	}
	for _, z := range zones {
		zf := filepath.Join(f.ZonesDir, strings.TrimSuffix(z.name, ".")+".zone")
		if _, err := os.Stat(zf); err == nil {
			files = append(files, MweFile{What: "zone", Path: zf, Kept: true})
			continue
		}
		if err := os.WriteFile(zf, []byte(mweZoneFileContent(z.name)), 0o644); err != nil {
			return nil, fmt.Errorf("could not write zone file %s: %w", zf, err)
		}
		files = append(files, MweFile{What: "zone", Path: zf})
	}

	content := newMweTemplate(role, path, binary, ports).render(mweConfigTemplate)
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		return nil, fmt.Errorf("could not write config %s: %w", path, err)
	}
	return files, nil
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

// mweAbs is the path p made absolute, for the paths and commands an MWE
// writes into its files: a relative --config or --dir, as typed, names
// another file once the daemon or the command runs from another
// directory. "" (the tool's default CLI config) stays "", and so does p
// when it cannot be made absolute. What is printed on the terminal names
// them as typed.
func mweAbs(p string) string {
	if p == "" {
		return ""
	}
	if a, err := filepath.Abs(p); err == nil {
		return a
	}
	return p
}

// ---------------------------------------------------------------------------
// Config rendering
// ---------------------------------------------------------------------------

// mweTemplate is what the MWE templates' {{...}} placeholders stand for.
type mweTemplate struct {
	role      string // {{ROLE}}
	binary    string // {{BINARY}}: service.binary, as a YAML scalar (yamlScalar)
	generated string // {{GENERATED}}: the command that generates it
	check     string // {{CHECK}}: the command that checks it
	files     MweFiles
	ports     MwePorts
}

// newMweTemplate is the placeholders of role's MWE at path, run by
// binary. Its entry is named after the role.
func newMweTemplate(role, path, binary string, ports MwePorts) mweTemplate {
	return mweTemplate{
		role:      role,
		binary:    yamlScalar(binary),
		generated: mweGeneratedBy(role, binary),
		check:     toolCmd() + " " + role + " config check --serverconfig <this file>",
		files:     MweFilesFor(path),
		ports:     ports,
	}
}

// render substitutes the placeholders in tmpl. Placeholders in {{...}}
// form avoid fmt verb collisions with the %s zone pattern shown in a
// comment.
func (t mweTemplate) render(tmpl string) string {
	return strings.NewReplacer(
		"{{ROLE}}", t.role,
		"{{BINARY}}", t.binary,
		"{{GENERATED}}", t.generated,
		"{{CHECK}}", t.check,
		"{{DIR}}", t.files.Dir,
		"{{ZONESDIR}}", t.files.ZonesDir,
		"{{CERT}}", t.files.CertFile,
		"{{KEY}}", t.files.KeyFile,
		"{{DB}}", t.files.DBFile,
		"{{LOG}}", t.files.LogFile,
		"{{APIPORT}}", strconv.Itoa(t.ports.API),
		"{{DNSPORT}}", strconv.Itoa(t.ports.DNS),
	).Replace(tmpl)
}

// mweConfigTemplate is the single-file MWE. Placeholders in {{...}} form are
// substituted by mweTemplate.render.
const mweConfigTemplate = `# Minimal Working Example — tdns-{{ROLE}}
#
# Generated by ` + "`{{GENERATED}}`" + `. Self-contained: one file, a
# self-signed cert, and two example primary zones with generated zone files.
# Validate it any time with:
#   {{CHECK}}

service:
   name:    TDNS-AUTH
   # The program that runs this config: config add writes it as the
   # entry's command:, which daemon start runs, and the daemon warns at
   # start when it is not the program running.
   binary:  {{BINARY}}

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
     zonefile:  {{ZONESDIR}}/unsigned.example.zone
     template:  unsigned-primary
     downstreams:
        - { prefix: "127.0.0.0/8", key: NOKEY }
        - { prefix: "::1/128",     key: NOKEY }

   # Signed primary (template: signed-primary -> online-signing + dnssecpolicy).
   - name:      signed.example.
     zonefile:  {{ZONESDIR}}/signed.example.zone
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
// localhost to certFile/keyFile unless BOTH already exist. Returns whether a
// new pair was created.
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

	if err := os.WriteFile(certFile, certPEM, 0o644); err != nil {
		return false, err
	}
	if err := os.WriteFile(keyFile, keyPEM, 0o600); err != nil {
		return false, err
	}
	return true, nil
}
