/*
 * Copyright (c) Johan Stenstam, johani@johani.org
 *
 * The daemon behind each role, and the roles the running tool drives: what
 * the CLI-file commands (config add|list|check|update) and their advice need
 * to know about a daemon, registered as data, so that a downstream CLI gets
 * the same commands by registering its own roles.
 */
package cli

import (
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	tdns "github.com/johanix/tdns/v2"
)

// RoleDaemon is the daemon a role drives, as the CLI-file commands need it.
type RoleDaemon struct {
	// DefaultConfig is the daemon's config file when no entry names one
	// (config-file:): /etc/tdns/tdns-auth.yaml for auth. config add names
	// a missing entry's fix after it, config list shows it as the default,
	// config check and the client commands read it, and detection takes
	// it as the role's whatever it is called.
	DefaultConfig string
	// Words name the daemon in its config: whole words of service.name
	// and of the file name, in lower case, trailing digits ignored. "auth"
	// matches TDNS-AUTH, TDNS-AUTH2 and tdns-auth2.yaml; "mpsigner"
	// matches TDNS-MPSIGNER, TDNS-MP-SIGNER and tdns-mpsigner.yaml (a
	// lone "mp" is read glued to the tdns-mp daemon word after it:
	// daemonWords). A daemon config whose file name (less "tdns-") is
	// one of them, read the same way (mp-signer is mpsigner), or that
	// is DefaultConfig, becomes the role's own entry in config add.
	// Empty: the role's name.
	Words []string
	// Binary is the daemon's binary, an absolute path, where its package
	// and make install put it: /usr/local/libexec/tdns-auth for auth.
	// daemon start and restart run it for an entry with no command:, an
	// instance too (with its own --config); command: names another.
	// Empty: the role has none, and such an entry falls back to
	// common.command.
	Binary string
	// AltBinaries are the other programs that run the role's daemon, by
	// base name, installed next to Binary: tdns-signer for auth, which is
	// tdns-auth built as a second binary. An entry of the role with no
	// command: whose config file is named as one's default config is
	// (tdns-signer.yaml, tdns-signer2.yaml) runs it from Binary's
	// directory. Any other name runs Binary, but a config named for
	// another role's program (tdns-imr.yaml under auth) is refused
	// (roleLaunch). Needs Binary.
	AltBinaries []string
}

// roleDaemons holds each role's daemon record, and roleDaemonOrder the
// roles in the order they were first registered: the order in which the
// tool's roles are named when ToolRoles is unset.
var roleDaemons = map[string]RoleDaemon{}
var roleDaemonOrder []string

// RegisterRoleDaemon records the daemon behind role: its default config
// file, the words that identify it, and its binary. Next to RegisterRole and
// RegisterInstanceRole, it is the third thing a downstream CLI registers
// for each of its roles; tdns registers auth, agent, imr and scanner. A
// later call for the same role replaces the earlier record (tdns-mp's
// agent for tdns's), keeping the role's place in the order; detection then
// refuses the replaced daemon by name (replacedWords), and a replaced imr
// by its config's shape too (imrReplaced).
//
// A role the tool drives with no record is an error wherever its default
// config or its words are needed: nothing falls back to another daemon's
// config. As RegisterRole, call it only from init() or before Execute. An
// empty role, an empty DefaultConfig, a word that is not lower-case
// letters and digits, a Binary that is not an absolute path, or an
// AltBinaries name that is not a base name, or with no Binary, is a
// programming error, and panics.
func RegisterRoleDaemon(role string, d RoleDaemon) {
	if role == "" || d.DefaultConfig == "" {
		panic(fmt.Sprintf("RegisterRoleDaemon(%q): needs a role and a default config", role))
	}
	if d.Binary != "" && !filepath.IsAbs(d.Binary) {
		panic(fmt.Sprintf("RegisterRoleDaemon(%q): binary %q is not an absolute path", role, d.Binary))
	}
	for _, a := range d.AltBinaries {
		if d.Binary == "" || a == "" || a != filepath.Base(a) || a == "." || a == ".." {
			panic(fmt.Sprintf("RegisterRoleDaemon(%q): other binary %q needs a binary and must be a base name", role, a))
		}
	}
	d.AltBinaries = slices.Clone(d.AltBinaries)
	words := slices.Clone(d.Words)
	if len(words) == 0 {
		words = []string{role}
	}
	for _, w := range words {
		if !validDaemonWord(w) {
			panic(fmt.Sprintf("RegisterRoleDaemon(%q): word %q is not lower-case letters and digits", role, w))
		}
	}
	d.Words = words
	if old, ok := roleDaemons[role]; ok {
		for _, w := range old.Words {
			if !slices.Contains(words, w) {
				replacedWords[w] = replacedDaemon{role: role, name: daemonName(old.DefaultConfig)}
			}
		}
		if role == "imr" && imrReplaced == nil && daemonName(d.DefaultConfig) != daemonName(old.DefaultConfig) {
			imrReplaced = &replacedDaemon{role: role, name: daemonName(old.DefaultConfig)}
		}
	} else {
		roleDaemonOrder = append(roleDaemonOrder, role)
	}
	for _, w := range words {
		delete(replacedWords, w)
	}
	roleDaemons[role] = d
}

// replacedDaemon is a daemon whose record a later RegisterRoleDaemon for
// its role replaced: the role, and the daemon's name (daemonName).
type replacedDaemon struct{ role, name string }

// replacedWords are the words of replaced records that the records now in
// place do not have: "agent", tdns's agent, once tdns-mp registers its own.
// Detection refuses such a daemon by name: a tdns-agent is not tdns-mp's
// agent, and a guess or a --role suggestion would file it under that role.
// An explicit --role is the operator's word, and replaces the detection
// with its refusals (ReadDaemonApi).
var replacedWords = map[string]replacedDaemon{}

// imrReplaced is tdns-imr once a later record for imr replaced tdns's own
// with another daemon's, else nil (replacedImr). A record that names the
// same daemon (another default path for tdns-imr) does not set it. Kept
// apart from replacedWords, which loses "imr" when the replacement keeps
// that word, or when another role claims it.
var imrReplaced *replacedDaemon

// daemonName is a daemon as messages name it: the base name of its config
// file without the extension (tdns-agent for /etc/tdns/tdns-agent.yaml).
func daemonName(cfg string) string {
	return strings.TrimSuffix(filepath.Base(cfg), filepath.Ext(cfg))
}

// validDaemonWord says whether w can match a word of a daemon config: the
// words are split at everything but letters and digits, lower-cased, and
// stripped of trailing digits (splitWords, matchWord).
func validDaemonWord(w string) bool {
	if w == "" || strings.TrimRight(w, "0123456789") != w {
		return false
	}
	for _, r := range w {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9') {
			return false
		}
	}
	return true
}

// ToolRoles are the roles the running tool drives, in the order its advice
// and help name them: the first is the one a missing CLI config's advice
// names. Unset means every registered role (registeredRoles). config add
// takes only these roles, detection recognises only their daemons, config
// list, config check and config update treat the entries of other
// registered roles as not this tool's, and refusals list only these.
// Building API clients is not filtered. A downstream CLI sets it in its
// init().
var ToolRoles []string

// registeredRoles are the roles registered here, in any of the three ways:
// those with a daemon record (RegisterRoleDaemon) first, in the order they
// were registered, then those with only an entry (RegisterRole) or an
// instance tree (RegisterInstanceRole), sorted. The instances the wiring
// registers are not roles.
func registeredRoles() []string {
	roles := slices.Clone(roleDaemonOrder)
	var more []string
	add := func(r string) {
		if !slices.Contains(roles, r) && !slices.Contains(more, r) {
			more = append(more, r)
		}
	}
	for r := range builtinRoles() {
		add(r)
	}
	for r := range knownInstanceRoles {
		add(r)
	}
	slices.Sort(more)
	return append(roles, more...)
}

// toolRoles is ToolRoles, or when it is unset every registered role. A
// role in it with no daemon record is an error wherever its daemon is
// needed.
func toolRoles() []string {
	if len(ToolRoles) > 0 {
		return slices.Clone(ToolRoles)
	}
	return registeredRoles()
}

// drives says whether the running tool drives role (toolRoles).
func drives(role string) bool {
	return slices.Contains(toolRoles(), role)
}

// notDriven says whether role is a registered role the running tool does
// not drive: an entry of it is not this tool's. A role registered nowhere
// is not one: an entry of it is a mistake, and refused as such.
func notDriven(role string) bool {
	return role != "" && !drives(role) && slices.Contains(registeredRoles(), role)
}

// roleDaemon is role's daemon record, or the error that it has none.
func roleDaemon(role string) (RoleDaemon, error) {
	if d, ok := roleDaemons[role]; ok {
		return d, nil
	}
	return RoleDaemon{}, noDaemonRecord(role)
}

// noDaemonRecord is the error for a role whose daemon is needed but not
// registered (RegisterRoleDaemon): a bug in the tool, said as such.
func noDaemonRecord(role string) error {
	return fmt.Errorf("%s has no daemon record for role %q", ToolName, role)
}

// roleBinary is the binary of role's daemon (RoleDaemon.Binary): "" when
// role has no daemon record, or one that names no binary.
func roleBinary(role string) string {
	return roleDaemons[role].Binary
}

// defaultDaemonConfig is role's daemon's default config file, or the error
// that role has no daemon record.
func defaultDaemonConfig(role string) (string, error) {
	d, err := roleDaemon(role)
	if err != nil {
		return "", err
	}
	return d.DefaultConfig, nil
}

// daemonConfigPlaceholder stands for a daemon config file in advice to
// run config add: which file is the operator's to say, and no path is
// guessed for it, not even a role's default (Johan, 2026-12-16 and
// 2026-12-17). Never for a role with no daemon record: that is an error.
const daemonConfigPlaceholder = "<daemon-config.yaml>"

// adviceDaemonConfig is the daemon config that advice to run config add
// names: the placeholder, always. A role with no daemon record (role, or
// with role "" the tool's first) is an error: a bug in the tool, which no
// config add mends.
func adviceDaemonConfig(role string) (string, error) {
	if role == "" {
		roles := toolRoles()
		if len(roles) == 0 {
			return daemonConfigPlaceholder, nil
		}
		role = roles[0]
	}
	if _, err := defaultDaemonConfig(role); err != nil {
		return "", err
	}
	return daemonConfigPlaceholder, nil
}

// toolRoleList is the tool's roles as a refusal or a usage line lists
// them: "auth, agent, imr".
func toolRoleList() string {
	return strings.Join(toolRoles(), ", ")
}

// orList joins words as prose: "a", "a or b", "a, b or c".
func orList(words []string) string {
	switch len(words) {
	case 0:
		return ""
	case 1:
		return words[0]
	}
	return strings.Join(words[:len(words)-1], ", ") + " or " + words[len(words)-1]
}

// roleEntryName is the name of role's own entry (its client key, the role
// itself unless a package registered another), for the help text.
func roleEntryName(role string) string {
	if k := roleToClientKey[role]; k != "" {
		return k
	}
	return role
}

// instanceExample is the second daemon of the tool's first role, as help
// text shows it: its config file (the role's default with a 2 added) and
// the instance name config add derives from it. ok is false when the
// first role has no daemon record.
func instanceExample() (role, file, name string, ok bool) {
	roles := toolRoles()
	if len(roles) == 0 {
		return "", "", "", false
	}
	def, err := defaultDaemonConfig(roles[0])
	if err != nil {
		return "", "", "", false
	}
	ext := filepath.Ext(def)
	file = strings.TrimSuffix(def, ext) + "2" + ext
	name = deriveInstanceName(file)
	return roles[0], file, name, name != ""
}

// oldNamesOf are the old entry names (RegisterOldEntryName) that become the
// entry of one of roles, in the order of roles, and for each the name it
// becomes.
func oldNamesOf(roles []string) (old, now []string) {
	for _, role := range roles {
		key := roleEntryName(role)
		var olds []string
		for o, n := range oldEntryNames {
			if n == key {
				olds = append(olds, o)
			}
		}
		slices.Sort(olds)
		for _, o := range olds {
			old, now = append(old, o), append(now, key)
		}
	}
	return old, now
}

func init() {
	// tdns's own daemons. A downstream CLI registers its own, and may
	// replace one of these (tdns-mp's agent). Each binary is where its
	// make install and its package put it (cmdv2/<app>/Makefile,
	// utils/Makefile.common): the daemons in libexec, tdns-imr in bin.
	// tdns-signer is tdns-auth built as a second binary, installed next
	// to it (cmdv2/signer/Makefile); its instance is an auth entry.
	RegisterRoleDaemon("auth", RoleDaemon{DefaultConfig: tdns.DefaultAuthCfgFile, Words: []string{"auth"},
		Binary: "/usr/local/libexec/tdns-auth", AltBinaries: []string{"tdns-signer"}})
	RegisterRoleDaemon("agent", RoleDaemon{DefaultConfig: tdns.DefaultAgentCfgFile, Words: []string{"agent"},
		Binary: "/usr/local/libexec/tdns-agent"})
	RegisterRoleDaemon("imr", RoleDaemon{DefaultConfig: tdns.DefaultImrCfgFile, Words: []string{"imr"},
		Binary: "/usr/local/bin/tdns-imr"})
	// tdns-scanner, built in tdns-apps: service.name TDNS-SCANNER, and
	// /etc/tdns/tdns-scanner.yaml, the default its binary derives from
	// its name; tdns-apps installs it in libexec. Last, so that advice
	// still names auth first.
	RegisterRoleDaemon("scanner", RoleDaemon{DefaultConfig: tdns.DefaultScannerCfgFile, Words: []string{"scanner"},
		Binary: "/usr/local/libexec/tdns-scanner"})
}
