/*
 * Copyright (c) Johan Stenstam, johani@johani.org
 *
 * Reading a DAEMON's config to learn how to reach its management API, for
 * `tdns-cli config add`.
 */
package cli

import (
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"

	tdns "github.com/johanix/tdns/v2"
)

// DaemonApi is what a daemon's own config says about how to reach it.
type DaemonApi struct {
	// ConfigFile is the absolute path of the daemon config that was read.
	ConfigFile string
	// Role is the daemon type: a role the running tool drives (auth,
	// agent or imr in tdns-cli).
	Role string
	// Addresses are apiserver.addresses, verbatim.
	Addresses []string
	// Socket is apiserver.socket, the daemon's local admin socket, or "".
	Socket string
	// SocketError says why Socket is "" although apiserver.socket names a
	// path: one the daemon refuses to serve.
	SocketError string
	// AccessFile is the daemon's access file: apiserver.access-file, or
	// the default next to its config (tdns.ApiAccessFilePath), as the
	// daemon reads it.
	AccessFile string
	// CertFile is apiserver.certfile, the certificate the TCP API serves,
	// verbatim, or "".
	CertFile string
	// ServiceBinary is service.binary, the program that runs the daemon,
	// verbatim, or "": config add writes it as the entry's command:
	// (entryCommand, Johan 2026-12-17).
	ServiceBinary string
	// Warnings are things worth telling the operator that did not stop the
	// read.
	Warnings []string
	// MainOnly is why the config did not read with its include: files,
	// when it did not: the rest was read from the main file alone, whose
	// values an include may replace. "" when it read whole.
	MainOnly string
}

// ReadDaemonApi reads the apiserver: block, and works out which kind of daemon
// the config belongs to, from a daemon config file.
//
// It reads the file typed, with the daemon's own loader and decoder
// (tdns.ReadDaemonConfigView, no viper), so an apiserver: block that lives in an included file is found, however deep
// the include: chain that brings it in. If the includes cannot be processed
// the main file alone is used and a warning says so: the daemon would refuse
// to start with that include, but that is the daemon's complaint to make, and
// the apiserver: block is very rarely in an include.
//
// roleOverride, when non-empty, replaces the detection, and with it every
// refusal the detection makes: of a tdns-mp daemon, of a daemon the tool
// does not drive, and of one whose record another replaced. It is the
// operator's word (config add --role), and a config's words are evidence,
// not proof: a tdns-mpagent config can say service.name TDNS-AGENT.
func ReadDaemonApi(path, roleOverride string) (*DaemonApi, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	out := &DaemonApi{ConfigFile: abs}

	// fail returns err with the warnings collected so far attached. After a
	// failed include they are the likeliest reason a key reads as unset (the
	// addresses may live only in the include that did not load), and on an
	// error return they would otherwise be lost with the result.
	fail := func(err error) (*DaemonApi, error) {
		if len(out.Warnings) == 0 {
			return nil, err
		}
		return nil, fmt.Errorf("%w (%s)", err, strings.Join(out.Warnings, "; "))
	}

	// The config as the daemon reads it, with its include: files, first:
	// an include may replace a main-file value the daemon never decodes.
	// When that does not read, the main file alone; a main file that does
	// not read either is reported as itself, not as an include problem.
	v, err := tdns.ReadDaemonConfigView(abs, false)
	if err != nil {
		main, merr := tdns.ReadDaemonConfigView(abs, true)
		if merr != nil {
			return nil, merr
		}
		v, out.MainOnly = main, err.Error()
		out.Warnings = append(out.Warnings, fmt.Sprintf(
			"include: processing failed (%v); read the apiserver: block from the main file only", err))
	}

	out.Addresses = v.ApiServer.Addresses
	// The socket the daemon serves: apiserver.socket, or by default one
	// named after its config file, and its access file: as the daemon
	// works them out (ReadDaemonConfigView).
	out.Socket = v.ApiServer.Socket
	out.AccessFile = v.ApiServer.AccessFile
	out.CertFile = v.ApiServer.CertFile
	out.ServiceBinary = v.Service.Binary
	if out.Socket != "" {
		// The daemon serves no socket on a path it refuses, so there is
		// nothing there to address.
		if err := tdns.CheckApiSocketPath(out.Socket); err != nil {
			out.Warnings = append(out.Warnings, fmt.Sprintf(
				"%v: the daemon does not serve it, so it is not used here", err))
			out.Socket, out.SocketError = "", err.Error()
		}
	}
	if len(out.Addresses) == 0 && out.Socket == "" {
		return fail(fmt.Errorf("%s: neither apiserver.addresses nor apiserver.socket is set, so this daemon has no management API to address", abs))
	}

	if roleOverride != "" {
		out.Role = roleOverride
		return out, nil
	}
	role, warn, err := detectDaemonRole(v.Service.Name, v.HasImrEngine, abs)
	if err != nil {
		return fail(err)
	}
	if warn != "" {
		out.Warnings = append(out.Warnings, warn)
	}
	out.Role = role
	return out, nil
}

// apiCertPin is the pin of the certificate the TCP API of the daemon of
// info serves, read from its file and not asked of the daemon, which need
// not run: apiserver.certfile, or the default pair (tdns.ApiCertPaths)
// that a daemon with none writes when it first starts. The first
// certificate in the file is the one it serves. A daemon that has not
// started yet has no default pair, and so no pin: refused. So is one file
// of the default pair without the other, which the daemon refuses: it
// neither serves that certificate nor writes one for that key.
func apiCertPin(info *DaemonApi) (string, error) {
	file := info.CertFile
	if file == "" {
		var key string
		file, key = tdns.ApiCertPaths(info.ConfigFile)
		_, cerr := os.Stat(file)
		_, kerr := os.Stat(key)
		if half := (cerr == nil) != (kerr == nil); half && (errors.Is(cerr, fs.ErrNotExist) || errors.Is(kerr, fs.ErrNotExist)) {
			return "", fmt.Errorf("%v.\nRemove it, and the daemon writes a new pair when it first starts; nothing was written", tdns.HalfApiCertPairError(file, key, cerr == nil))
		}
		if errors.Is(cerr, fs.ErrNotExist) {
			return "", fmt.Errorf("the daemon of %s has no API certificate yet: it writes one,\n%s,\nwhen it first starts. Start it, then run this again; nothing was written", info.ConfigFile, file)
		}
	}
	data, err := os.ReadFile(file)
	if err != nil {
		return "", fmt.Errorf("reading the API certificate of %s: %w", info.ConfigFile, err)
	}
	// The first certificate in the file, as the daemon loads it, also
	// after a key block.
	pin, err := pemCertPin(data)
	if err != nil {
		return "", fmt.Errorf("%s, the API certificate of %s: %w", file, info.ConfigFile, err)
	}
	return pin, nil
}

// readDaemonView is the daemon config abs as tdns-cli reads it
// (tdns.ReadDaemonConfigView): with its include: files, or, when those
// cannot be read, the main file alone, where the apiserver: block very
// rarely is not. err is the main file's.
func readDaemonView(abs string) (*tdns.DaemonConfigView, error) {
	if v, err := tdns.ReadDaemonConfigView(abs, false); err == nil {
		return v, nil
	}
	return tdns.ReadDaemonConfigView(abs, true)
}

// daemonSocket is the local admin socket the daemon on config file cfg
// serves (tdns.ApiSocketPath, as the daemon works it out), or "" when it
// serves none or the file cannot be read -- by anyone but root, typically,
// who could not open the socket anyway. listen is its apiserver.addresses,
// verbatim: listedAddress and servesAddress match an entry's address
// against them.
func daemonSocket(cfg string) (sock string, listen []string) {
	abs, err := filepath.Abs(cfg)
	if err != nil {
		return "", nil
	}
	v, err := readDaemonView(abs)
	if err != nil {
		return "", nil
	}
	sock = v.ApiServer.Socket
	if sock == "" || tdns.CheckApiSocketPath(sock) != nil {
		return "", nil
	}
	return sock, v.ApiServer.Addresses
}

// listedAddress says whether hp, an entry's host:port, is one of the
// daemon's listen addresses as an entry names it (apiBaseURL): a wildcard
// listener's as loopback.
func listedAddress(listen []string, hp string) bool {
	for _, a := range listen {
		if u, err := apiBaseURL(a); err == nil && hostPort(u) == hp {
			return true
		}
	}
	return false
}

// servesAddress says whether a daemon that listens on listen takes
// connections at hp: an address it lists (listedAddress), or any address on
// the port of a wildcard listener (0.0.0.0, ::, or no host), which takes
// them on every address of its host, or behind a name or a NAT. Whether hp
// is this host is the caller's to ask: a wildcard listener on another host
// has the same port.
func servesAddress(listen []string, hp string) bool {
	if listedAddress(listen, hp) {
		return true
	}
	_, port, err := net.SplitHostPort(hp)
	if err != nil {
		return false
	}
	for _, a := range listen {
		if h, p, err := net.SplitHostPort(a); err == nil && p == port && (h == "" || h == "0.0.0.0" || h == "::") {
			return true
		}
	}
	return false
}

// detectDaemonRole decides which daemon a config is for, among the roles
// the running tool drives (toolRoles), by their daemon records' words.
//
// Nothing in a daemon config states its type outright (the binary decides),
// so this goes by evidence, strongest first:
//
//  1. service.name, which every sample config sets (TDNS-AUTH, TDNS-AGENT;
//     a tdns-mp daemon's TDNS-MPSIGNER). The digits some operators append,
//     TDNS-AUTH2, are ignored.
//  2. No service.name but an imrengine: block: that is tdns-imr, whose
//     config needs no service.name. Its service: block, if it has one,
//     holds service.binary only (config mwe writes that). The imr role's
//     only while its record is tdns's (replacedImr).
//  3. The file name (tdns-auth2.yaml, sec-tdns-auth.yaml), or the file
//     being a driven role's default config, whatever it is called. Once
//     the imr record is replaced, a config of tdns-imr's shape counts as
//     the imr role's only, never another role's.
//
// Words are matched whole, so TDNS-MPAGENT is not an agent unless a role's
// words say so. A daemon the tool does not drive is refused by name: a
// wrong guess here would file its API under the wrong command tree. That
// covers a role registered here that the tool does not drive (ToolRoles),
// a daemon whose record another replaced (tdns's agent in a tool that
// registers its own agent: replacedWords), and the tdns-mp daemons the
// tool does not drive, which it knows by a static list of words since it
// does not import tdns-mp: the glued names (TDNS-MPAGENT, the samples'
// form) and the word "mp" on its own (mpWord). A name is read as one list
// of words (daemonWords), which glues a lone "mp" to the daemon word after
// it: TDNS-MP-AGENT and tdns-mp-agent.yaml read as mpagent, not as an
// agent, and TDNS-MP-SIGNER-AGENT names signer and agent both. The tdns-mp
// check, the roles a name names and their ambiguity all read that list.
// A deciding name that names a driven role and a replaced daemon both
// (TDNS-MP-SIGNER-AGENT where the agent is tdns-mp's: signer and
// tdns-agent) names two daemon types too, and is refused; where
// service.name decides, a file name that names a replaced daemon gets
// the warning a file name that names another role gets.
//
// The refusals follow the same order as the evidence. A tdns-mp service.name
// is refused whatever the file is called, but a file name only counts when
// it is what decides: service.name TDNS-AUTH in west-mp-auth.yaml is
// tdns-auth (with a warning), not a tdns-mp daemon.
//
// When the evidence does not settle it the answer is an error asking for
// --role, never a guess: a daemon filed under the wrong role gets the wrong
// command tree pointed at it. A role the tool drives with no daemon record
// is an error too.
func detectDaemonRole(serviceName string, hasImrEngine bool, path string) (role, warning string, err error) {
	base := strings.TrimSuffix(filepath.Base(path), filepath.Ext(path))
	driven := toolRoles()
	for _, r := range driven {
		if _, err := roleDaemon(r); err != nil {
			return "", "", err
		}
	}
	var others []string // registered, not driven
	for _, r := range roleDaemonOrder {
		if !slices.Contains(driven, r) {
			others = append(others, r)
		}
	}
	list, choice := strings.Join(driven, ", "), strings.Join(driven, "|")
	refuseMp := func(w string) (string, string, error) {
		return "", "", fmt.Errorf("%s\nlooks like a tdns-mp daemon (%q);\n%s drives %s only -- use --role to override", path, w, ToolName, list)
	}
	notDriven := func(what, s, r string) (string, string, error) {
		return "", "", fmt.Errorf("%s: %s %q\nnames the %s daemon, which %s does not drive\n(it drives %s)", path, what, s, r, ToolName, list)
	}
	// A daemon whose record was replaced (tdns's agent, in a tool with its
	// own) is refused by name, not left to --role: it is not the role's.
	replacedWhy := func(d replacedDaemon) string {
		if cur, err := roleDaemon(d.role); err == nil && slices.Contains(driven, d.role) {
			return "its " + d.role + " is " + daemonName(cur.DefaultConfig)
		}
		return "it drives " + list
	}
	replaced := func(what, s string, d replacedDaemon) (string, string, error) {
		return "", "", fmt.Errorf("%s: %s %q\nnames %s, which %s does not drive\n(%s)", path, what, s, d.name, ToolName, replacedWhy(d))
	}
	// A name that names a driven role and a replaced daemon both
	// (TDNS-MP-SIGNER-AGENT, where the agent is tdns-mp's: signer and
	// tdns-agent) names more than one daemon type, one of them one the
	// tool does not drive. It is refused, never taken as the driven role.
	drivenAndReplaced := func(what, s, r string, d replacedDaemon) (string, string, error) {
		return "", "", fmt.Errorf("%s: %s %q\nnames more than one daemon type (%s, %s),\nand %s does not drive %s\n(%s)",
			path, what, s, r, d.name, ToolName, d.name, replacedWhy(d))
	}
	notImr := func(why string) (string, string, error) {
		return "", "", fmt.Errorf("%s is a tdns-imr config (an imrengine: block,\nno service.name), which %s does not drive\n(%s)", path, ToolName, why)
	}
	// The shape of a tdns-imr config (an imrengine: block and no
	// service.name; a service: block with service.binary alone is still
	// tdns-imr's) is tdns-imr's, and decides imr only while the imr record
	// is tdns's own. Once a downstream record replaces it, a config of that
	// shape is the imr role's only when its file name says so (the
	// replacement's words); else it is tdns-imr, refused by name.
	imrShape, imrGone := serviceName == "" && hasImrEngine, replacedImr()
	// The static tdns-mp words, less the mp daemons the tool drives: a
	// tool that drives tdns-mpsigner takes TDNS-MPSIGNER, and still
	// refuses TDNS-MP-AGENT when its agent is tdns's.
	mp := func(words []string) string { return mpWord(words, driven) }
	// service.name and the file name, each read once (daemonWords).
	nameWords, fileWords := daemonWords(serviceName), daemonWords(base)
	// The default config of a driven role is that role's, whatever it is
	// called, as config add names its entry (chooseEntryName): the advice
	// for a missing entry names that file.
	defRole, rp := "", resolvedPath(path)
	for _, r := range driven {
		if rp == resolvedPath(roleDaemons[r].DefaultConfig) {
			defRole = r
			break
		}
	}

	if w := mp(nameWords); w != "" {
		return refuseMp(w)
	}
	// A deciding name that names two roles (west-agent-auth) is no evidence
	// for either: the first word is not better evidence than the second.
	// That holds when the tool drives only one of them too, so a name is
	// checked against every role's record before the tool's are picked.
	ambiguous := func(what, s string, roles []string) (string, string, error) {
		return "", "", fmt.Errorf("%s %q names more than one daemon type (%s); use --role %s",
			what, s, strings.Join(roles, ", "), choice)
	}
	nameRoles, fileRoles := rolesFromWords(nameWords, driven), rolesFromWords(fileWords, driven)
	nameAll, fileAll := rolesFromWords(nameWords, roleDaemonOrder), rolesFromWords(fileWords, roleDaemonOrder)
	if len(nameAll) > 1 {
		return ambiguous("service.name", serviceName, nameAll)
	}
	fileMp := mp(fileWords)
	// The role service.name decides.
	switch fromName := serviceNameRole(serviceName); {
	case len(nameRoles) == 1 && replacedIn(nameWords) != nil:
		return drivenAndReplaced("service.name", serviceName, nameRoles[0], *replacedIn(nameWords))
	case fromName != "":
		switch d := replacedIn(fileWords); {
		case fileMp != "":
			warning = fmt.Sprintf("service.name says %s but the file name suggests a tdns-mp daemon (%q); using %s", fromName, fileMp, fromName)
		case d != nil:
			// The file name names a daemon the tool does not drive
			// (tdns-agent.yaml), alone or next to a driven role.
			suggests := append(slices.Clone(fileRoles), d.name)
			warning = fmt.Sprintf("service.name says %s but the file name suggests %s; using %s", fromName, strings.Join(suggests, " or "), fromName)
		case len(fileRoles) > 1 || len(fileRoles) == 1 && fileRoles[0] != fromName:
			warning = fmt.Sprintf("service.name says %s but the file name suggests %s; using %s", fromName, strings.Join(fileRoles, " or "), fromName)
		}
		return fromName, warning, nil
	case len(rolesFromWords(nameWords, others)) > 0:
		return notDriven("service.name", serviceName, rolesFromWords(nameWords, others)[0])
	case replacedIn(nameWords) != nil:
		return replaced("service.name", serviceName, *replacedIn(nameWords))
	case imrShape && imrGone == nil && slices.Contains(driven, "imr"):
		return "imr", "", nil
	case imrShape && imrGone == nil:
		return notImr("it drives " + list)
	// From here on, a config of tdns-imr's shape is the replaced imr's
	// unless its file name names the imr role: it is no other role's.
	case defRole != "" && (!imrShape || defRole == "imr"):
		return defRole, "", nil
	case fileMp != "":
		return refuseMp(fileMp)
	case len(fileAll) > 1:
		return ambiguous("the file name", filepath.Base(path), fileAll)
	case len(fileRoles) == 1 && (!imrShape || fileRoles[0] == "imr"):
		if d := replacedIn(fileWords); d != nil {
			return drivenAndReplaced("the file name", filepath.Base(path), fileRoles[0], *d)
		}
		return fileRoles[0], "", nil
	case len(rolesFromWords(fileWords, others)) > 0:
		return notDriven("the file name", filepath.Base(path), rolesFromWords(fileWords, others)[0])
	case replacedIn(fileWords) != nil:
		return replaced("the file name", filepath.Base(path), *replacedIn(fileWords))
	case imrShape:
		return notImr(replacedWhy(*imrGone))
	}
	return "", "", fmt.Errorf(
		"cannot tell which daemon %s is for (service.name %q, file name %q); use --role %s",
		path, serviceName, filepath.Base(path), choice)
}

// serviceNameRole is the role detectDaemonRole files a daemon config under
// by its service.name, its first evidence: the one role the tool drives
// that the name's words name, when they name no other registered role, no
// tdns-mp daemon the tool does not drive, and no replaced daemon. "" when
// the service.name does not decide (detectDaemonRole then goes on to
// other evidence, or refuses). detectDaemonRole takes its answer, after
// its refusals by name.
func serviceNameRole(serviceName string) string {
	words := daemonWords(serviceName)
	driven := toolRoles()
	if mpWord(words, driven) != "" || replacedIn(words) != nil || len(rolesFromWords(words, roleDaemonOrder)) > 1 {
		return ""
	}
	if roles := rolesFromWords(words, driven); len(roles) == 1 {
		return roles[0]
	}
	return ""
}

// replacedImr is tdns-imr when a downstream record for imr replaced tdns's
// (imrReplaced), else nil: then the shape of a tdns-imr config (an
// imrengine: block, no service.name) no longer names the imr role.
func replacedImr() *replacedDaemon {
	if imrReplaced == nil {
		return nil
	}
	d := *imrReplaced
	return &d
}

// replacedIn is the replaced daemon (replacedWords) one of words (those
// of a name: daemonWords) names, trailing digits ignored, or nil.
func replacedIn(words []string) *replacedDaemon {
	for _, w := range words {
		if d, ok := replacedWords[strings.TrimRight(w, "0123456789")]; ok {
			return &d
		}
	}
	return nil
}

// mpWord returns the one of words (those of a name: daemonWords) that
// names a tdns-mp daemon whose record is not among those of roles, or "":
// the static list a tool that does not import tdns-mp knows them by.
// daemonWords glued "mp" to the daemon word after it (TDNS-MP-AGENT is
// mpagent), so an "mp" left on its own names no daemon. It is spared only
// in a tool that drives some tdns-mp daemon, and only when no word names
// a driven role that is not one (namesOtherThanMp): with mpsigner next to
// tdns's agent, TDNS-MP-WEST-AGENT is not that agent.
func mpWord(words, roles []string) string {
	for _, w := range words {
		d := strings.TrimRight(w, "0123456789")
		if !slices.Contains(mpDaemonWords, d) {
			continue
		}
		if (d == "mp" && drivesMp(roles) && !namesOtherThanMp(words, roles)) || len(rolesFromWords([]string{d}, roles)) > 0 {
			continue
		}
		return w
	}
	return ""
}

// mpDaemonWords are the words that name a tdns-mp daemon.
var mpDaemonWords = []string{"mp", "mpagent", "mpsigner", "mpcombiner", "mpauditor"}

// drivesMp says whether one of roles is a tdns-mp daemon: one of its words
// is one of mpDaemonWords. Such a tool spares a lone "mp" that names no
// daemon, unless the name also names a driven role that is not a tdns-mp
// daemon (mpWord).
func drivesMp(roles []string) bool {
	for _, r := range roles {
		for _, w := range roleDaemons[r].Words {
			if slices.Contains(mpDaemonWords, w) {
				return true
			}
		}
	}
	return false
}

// namesOtherThanMp says whether one of words names one of roles whose
// daemon is not a tdns-mp daemon (drivesMp): then a lone "mp" among the
// words is not spared (mpWord).
func namesOtherThanMp(words, roles []string) bool {
	for _, r := range rolesFromWords(words, roles) {
		if !drivesMp([]string{r}) {
			return true
		}
	}
	return false
}

// splitWords lower-cases s and splits it into runs of letters and digits.
func splitWords(s string) []string {
	return strings.FieldsFunc(strings.ToLower(s), func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9')
	})
}

// daemonWords are the words of a name (splitWords) as detection reads
// them: an "mp" on its own (trailing digits ignored) is glued to the word
// after it when the two make a tdns-mp daemon's word (mpDaemonWords), so
// TDNS-MP-SIGNER reads as TDNS-MPSIGNER and tdns-mp-agent.yaml as
// tdns-mpagent.yaml. A name is read once, and every check of it reads
// this list (detectDaemonRole): TDNS-MP-SIGNER-AGENT names signer and
// agent both, never the agent alone.
func daemonWords(s string) []string {
	words := splitWords(s)
	var out []string
	for i := 0; i < len(words); i++ {
		w := words[i]
		if strings.TrimRight(w, "0123456789") == "mp" && i+1 < len(words) {
			if g := strings.TrimRight("mp"+words[i+1], "0123456789"); g != "mp" && slices.Contains(mpDaemonWords, g) {
				w = "mp" + words[i+1]
				i++
			}
		}
		out = append(out, w)
	}
	return out
}

// rolesFromWords returns the distinct roles among roles whose daemon
// record has one of words (those of a name: daemonWords) among its
// words, ignoring trailing digits (auth2), in the order they first
// appear.
func rolesFromWords(words, roles []string) []string {
	var out []string
	for _, w := range words {
		w = strings.TrimRight(w, "0123456789")
		for _, r := range roles {
			if slices.Contains(roleDaemons[r].Words, w) && !slices.Contains(out, r) {
				out = append(out, r)
			}
		}
	}
	return out
}

// apiBaseURL turns one apiserver.addresses entry into the base URL the CLI
// uses: https, as the TCP API is TLS only.
//
// A wildcard listen address (0.0.0.0, ::, or no host) is where the daemon
// listens, not where a client connects, so it becomes loopback: the CLI and
// the daemon run on the same host. Anything else is used as written.
func apiBaseURL(addr string) (string, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return "", fmt.Errorf("apiserver.addresses entry %q is not host:port: %w", addr, err)
	}
	if port == "" {
		return "", fmt.Errorf("apiserver.addresses entry %q has no port", addr)
	}
	switch host {
	case "", "0.0.0.0":
		host = "127.0.0.1"
	case "::":
		host = "::1"
	}
	scheme := "https"
	// Built as a url.URL, so an IPv6 zone (fe80::1%eth0) comes out as %25eth0,
	// which is what a URL parser takes back; a raw % does not parse.
	u := url.URL{Scheme: scheme, Host: net.JoinHostPort(host, port), Path: "/api/v1"}
	return u.String(), nil
}

// deriveInstanceName proposes a command word for a daemon config from its file
// name: tdns-auth2.yaml gives "auth2", sec-tdns-auth.yaml "sec-tdns-auth". The
// result is a valid instance name, or "" if the file name has nothing usable.
func deriveInstanceName(path string) string {
	b := strings.ToLower(filepath.Base(path))
	b = strings.TrimSuffix(b, filepath.Ext(b))
	b = strings.TrimPrefix(b, "tdns-")
	var sb strings.Builder
	for _, r := range b {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' {
			sb.WriteRune(r)
		} else {
			sb.WriteRune('-')
		}
	}
	name := strings.Trim(sb.String(), "-")
	if !validInstanceName(name) {
		return ""
	}
	return name
}

// validInstanceName reports whether s can be a command word: lower-case
// letters, digits and hyphens, starting with a letter, at most 32 characters.
func validInstanceName(s string) bool {
	if s == "" || len(s) > 32 || s[0] < 'a' || s[0] > 'z' || strings.HasSuffix(s, "-") {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
			return false
		}
	}
	return true
}

// freeName returns base if taken(base) is false, else base with a number
// appended (auth -> auth2 -> auth3). A base that already ends in digits is
// stripped of them first, so auth2 becomes auth3, not auth22.
func freeName(base string, taken func(string) bool) string {
	if !taken(base) {
		return base
	}
	stem := strings.TrimRight(base, "0123456789")
	if stem == "" {
		stem = base
	}
	for i := 2; ; i++ {
		if cand := fmt.Sprintf("%s%d", stem, i); cand != base && !taken(cand) {
			return cand
		}
	}
}
