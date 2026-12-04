/*
 * Copyright (c) Johan Stenstam, johani@johani.org
 *
 * The access file of the network management API: who may connect over TCP,
 * by certificate pin, with which role. Designs:
 * docs/2026-11-20-api-pinning-mtls-roles-design.md sections 3.3 and 4, and
 * docs/2026-11-26-tdns-ncli-simple-setup-design.md (always on, no API key).
 */
package tdns

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"unicode"

	"gopkg.in/yaml.v3"
)

// ApiRole is what a caller of the management API may do. The roles are a
// ladder: each may do everything the one below it may.
type ApiRole int

const (
	RoleNone      ApiRole = iota // not authenticated
	RoleReadOnly                 // reports only; no key material
	RoleReadWrite                // operates; no key material, no trust, no stop
	RoleAdmin                    // everything; the local socket only
)

func (r ApiRole) String() string {
	switch r {
	case RoleReadOnly:
		return "read-only"
	case RoleReadWrite:
		return "read-write"
	case RoleAdmin:
		return "admin"
	}
	return "none"
}

// parseNetworkRole parses the role of an access-file client. Only the two
// network roles are accepted: admin exists on the local socket only.
func parseNetworkRole(s string) (ApiRole, error) {
	switch s {
	case "read-only":
		return RoleReadOnly, nil
	case "read-write":
		return RoleReadWrite, nil
	case "admin":
		return RoleNone, errors.New(`role "admin" is available only on the local socket (apiserver.socket); a network client may be read-only or read-write`)
	case "":
		return RoleNone, errors.New("role is required (read-only or read-write)")
	}
	return RoleNone, fmt.Errorf("unknown role %q (read-only or read-write)", s)
}

// AccessFile is the access file as written: what the daemon writes when
// tdns-ncli asks (/access), and a person may edit.
type AccessFile struct {
	// KeyAuth is obsolete: it said whether the API key was still accepted,
	// and there is no API key any more. A file that still has the line
	// loads (the line is ignored, and the daemon says so), and the daemon's
	// next write of the file drops it.
	KeyAuth *bool          `yaml:"keyauth,omitempty"`
	Clients []AccessClient `yaml:"clients"`
}

// AccessClient is one network client: a certificate pin with a name and a role.
type AccessClient struct {
	Name     string `yaml:"name"`
	Pin      string `yaml:"pin"`
	Role     string `yaml:"role"`
	Comment  string `yaml:"comment,omitempty"`
	Disabled bool   `yaml:"disabled,omitempty"`
}

// ParseAccessFile decodes an access file strictly: an unknown key is an error,
// not something silently ignored, because a misspelt "disabled" would leave a
// revoked client enabled.
func ParseAccessFile(data []byte) (*AccessFile, error) {
	var af AccessFile
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&af); err != nil {
		if errors.Is(err, io.EOF) { // an empty file is an empty policy
			return &af, nil
		}
		return nil, err
	}
	return &af, nil
}

// ValidateAccessFile checks an access file. It is the one validator: the
// daemon runs it at start and reload and on every file it is about to write
// (/access), and the offline `config check` runs it, so they cannot
// disagree.
func ValidateAccessFile(af *AccessFile) error {
	var errs []string
	names := map[string]bool{}
	pins := map[string]string{}
	for i, c := range af.Clients {
		where := fmt.Sprintf("clients[%d]", i)
		if c.Name != "" {
			where = fmt.Sprintf("client %q", c.Name)
		}
		if c.Name == "" {
			errs = append(errs, where+": name is required")
		} else if names[c.Name] {
			errs = append(errs, where+": the name is used twice")
		}
		names[c.Name] = true
		if err := checkSpkiPin(c.Pin); err != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", where, err))
		} else if other, ok := pins[c.Pin]; ok {
			errs = append(errs, fmt.Sprintf("%s: the pin is also %q's; one certificate, one client", where, other))
		} else {
			pins[c.Pin] = c.Name
		}
		if _, err := parseNetworkRole(c.Role); err != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", where, err))
		}
	}
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

// CheckAccessClientName checks a client name as an access file and an API
// owner ("cert:<name>") spell it: not empty, and no white space or control
// characters, since names are typed on command lines and printed in columns.
// ValidateAccessFile asks only for a name: a file written by hand before
// this rule must keep loading.
func CheckAccessClientName(name string) error {
	if name == "" {
		return errors.New("the client name is empty")
	}
	for _, r := range name {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return fmt.Errorf("client name %q has white space or a control character", name)
		}
	}
	return nil
}

// checkSpkiPin checks that s is a SPKI pin: base64 of a SHA-256 digest, the form
// SPKISHA256 produces and `tdns-cli cert pin` prints. Only the canonical
// spelling: the decoder also takes embedded newlines and nonzero padding
// bits, so several strings name one key. Pins are looked up and compared for
// duplicates as strings, so a variant would never match, and two variants
// would let one key be two clients.
func checkSpkiPin(s string) error {
	if s == "" {
		return errors.New("pin is required")
	}
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(b) != 32 || base64.StdEncoding.EncodeToString(b) != s {
		return fmt.Errorf("pin %q is not a SPKI SHA-256 pin (44 characters of base64)", s)
	}
	return nil
}

// ApiAccessFilePath is the access file of the daemon whose config file is
// cfgfile: configured (apiserver.access-file) when that is set, else
// <config dir>/<config name>-access.yaml, so /etc/tdns/tdns-auth.yaml has
// /etc/tdns/tdns-auth-access.yaml. "" only when neither is known.
func ApiAccessFilePath(configured, cfgfile string) string {
	if configured != "" || cfgfile == "" {
		return configured
	}
	abs, err := filepath.Abs(cfgfile)
	if err != nil {
		return ""
	}
	base := strings.TrimSuffix(filepath.Base(abs), filepath.Ext(abs))
	return filepath.Join(filepath.Dir(abs), base+"-access.yaml")
}

// LoadAccessFile reads, decodes and validates the access file at path. A
// file that group or others may write is refused (CheckAccessFileMode). A
// missing file is an error that errors.Is(err, fs.ErrNotExist) recognizes:
// the caller decides that it means no TLS clients.
func LoadAccessFile(path string) (*AccessFile, error) {
	af, _, err := loadAccessFileInfo(path)
	return af, err
}

// loadAccessFileInfo is LoadAccessFile, with the file info of the file it
// read, taken from the same open file: what the daemon's stamp of the
// policy is (loadAccessPolicy). fi is nil when the file could not be
// opened or read, and is there for a file read that did not load.
func loadAccessFileInfo(path string) (*AccessFile, os.FileInfo, error) {
	data, fi, err := readCheckedAccessFile(path)
	if err != nil {
		return nil, fi, err
	}
	af, err := ParseAccessFile(data)
	if err != nil {
		return nil, fi, fmt.Errorf("%s: %w", path, err)
	}
	if err := ValidateAccessFile(af); err != nil {
		return nil, fi, fmt.Errorf("%s: %w", path, err)
	}
	return af, fi, nil
}

// CheckAccessFileMode refuses an access file that someone other than the
// daemon's user (or root) may change: anyone who can write it can grant
// themselves access. It must be owned by the daemon's user or by root, and
// group and others must not be able to write it. The refusal gives the
// command that fixes it. Pins and roles are not secrets, so reading is
// anyone's: touch under umask 022 makes 0644, which passes. Nothing is
// checked where the platform has no owners.
func CheckAccessFileMode(path string) error {
	fi, err := os.Stat(path)
	if err != nil {
		return err
	}
	return checkAccessFileInfo(path, fi)
}

// readCheckedAccessFile reads the access file at path through one open
// file: the mode check (checkAccessFileInfo) is of the file read, so a file
// swapped in between a check by name and the read cannot pass as the
// daemon's. fi is that file's info, nil when it could not be opened or
// read; there for a file the mode check refused.
func readCheckedAccessFile(path string) ([]byte, os.FileInfo, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, nil, err
	}
	if err := checkAccessFileInfo(path, fi); err != nil {
		return nil, fi, err
	}
	data, err := io.ReadAll(f)
	if err != nil {
		return nil, nil, err // not read: no file info, so not stamped
	}
	return data, fi, nil
}

// checkAccessFileInfo is CheckAccessFileMode of the file fi describes.
func checkAccessFileInfo(path string, fi os.FileInfo) error {
	uid, _, ok := fileOwner(fi)
	if !ok {
		return nil
	}
	me := os.Geteuid()
	if uid != me && uid != 0 {
		return fmt.Errorf("access file %s is owned by uid %d, not by\n%s, the daemon's user: whoever owns it can grant\nthemselves access. Fix:\n   chown %s %s",
			path, uid, userName(me), shellWord(userName(me)), shellWord(path))
	}
	if perm := fi.Mode().Perm(); perm&0o022 != 0 {
		return fmt.Errorf("access file %s is writable by group or others\n(mode %04o): whoever can write it can grant themselves\naccess. Fix:\n   chmod go-w %s", path, perm, shellWord(path))
	}
	return nil
}

// reShellWord matches a word a POSIX shell takes as it stands: no
// expansion, no splitting, no operator.
var reShellWord = regexp.MustCompile(`^[A-Za-z0-9_./:@%+=,-]+$`)

// shellWord is s as one shell word, for a command printed for the operator
// to run: as it stands when that is safe, single-quoted otherwise, so that
// a path with a space in it runs as pasted. (The CLI's shellQuote is the
// same rule.)
func shellWord(s string) string {
	if reShellWord.MatchString(s) {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// userName is uid's user name, or the number when it has none.
func userName(uid int) string {
	if u, err := user.LookupId(strconv.Itoa(uid)); err == nil && u.Username != "" {
		return u.Username
	}
	return strconv.Itoa(uid)
}

// groupName is gid's group name, or the number when it has none.
func groupName(gid int) string {
	if g, err := user.LookupGroupId(strconv.Itoa(gid)); err == nil && g.Name != "" {
		return g.Name
	}
	return strconv.Itoa(gid)
}

// daemonOwner is the owner and group, as chown takes them ("tdns:tdns"), an
// access file needs for this daemon to write it when the daemon is not
// root: a write keeps the file's owner and group, and only root may give a
// file away. "" for a daemon running as root, which may keep any owner, and
// where the platform has no owners.
func daemonOwner() string {
	uid := os.Geteuid()
	if uid <= 0 {
		return ""
	}
	return userName(uid) + ":" + groupName(os.Getegid())
}

// accessCreateLines are the commands that create the access file at path
// for this daemon, indented for a hint: touch, and for a daemon that is not
// root the chown that lets it write the file root created.
func accessCreateLines(path string) string {
	lines := "   touch " + shellWord(path)
	if owner := daemonOwner(); owner != "" {
		lines += "\n   chown " + shellWord(owner) + " " + shellWord(path)
	}
	return lines
}

// validateAccessSettings checks apiserver.access-file: an explicit path
// must be absolute (the default is made absolute from the config file).
func (a ApiServerConf) validateAccessSettings() error {
	if a.AccessFile != "" && !filepath.IsAbs(a.AccessFile) {
		return fmt.Errorf("apiserver.access-file %q is not an absolute path", a.AccessFile)
	}
	return nil
}
