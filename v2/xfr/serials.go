package xfr

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	core "github.com/johanix/tdns/v2/core"
)

// SerialStore keeps the outbound serial of each published zone across restarts,
// so a serial a downstream has seen is never used again for other content.
type SerialStore interface {
	// Load returns the last saved serial of zone; ok is false when there is none.
	Load(zone string) (serial uint32, ok bool, err error)
	Save(zone string, serial uint32) error
}

// FileSerials is a SerialStore with one small file per zone in Dir.
type FileSerials struct{ Dir string }

func (f FileSerials) path(zone string) string {
	// "/" is legal in a DNS label (RFC 2317) and not in a file name.
	name := strings.ReplaceAll(zone, "/", "%2F") + "serial"
	// A file name holds 255 octets, Save's ".tmp" included. A longer one gives
	// way to a hash of the zone's name: 64 hex digits are more than a label
	// holds, so no zone's own file is called that.
	if len(name)+len(".tmp") > 255 {
		name = fmt.Sprintf("%x.serial", sha256.Sum256([]byte(core.CanonicalizeName(zone))))
	}
	return filepath.Join(f.Dir, name)
}

func (f FileSerials) Load(zone string) (uint32, bool, error) {
	b, err := os.ReadFile(f.path(zone))
	if errors.Is(err, fs.ErrNotExist) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	n, err := strconv.ParseUint(strings.TrimSpace(string(b)), 10, 32)
	if err != nil {
		return 0, false, err
	}
	return uint32(n), true, nil
}

// Save returns once the serial is on stable storage: the file before it takes
// the name, and the directory after. A serial that went out must not be lost.
func (f FileSerials) Save(zone string, serial uint32) error {
	name := f.path(zone)
	tmp := name + ".tmp"
	file, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	_, err = file.WriteString(strconv.FormatUint(uint64(serial), 10) + "\n")
	if err == nil {
		err = file.Sync()
	}
	if err = errors.Join(err, file.Close()); err != nil {
		return err
	}
	if err := os.Rename(tmp, name); err != nil {
		return err
	}
	dir, err := os.Open(filepath.Dir(name))
	if err != nil {
		return err
	}
	return errors.Join(dir.Sync(), dir.Close())
}
