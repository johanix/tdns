package xfr

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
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
	return filepath.Join(f.Dir, strings.ReplaceAll(zone, "/", "%2F")+"serial")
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

func (f FileSerials) Save(zone string, serial uint32) error {
	tmp := f.path(zone) + ".tmp"
	if err := os.WriteFile(tmp, []byte(strconv.FormatUint(uint64(serial), 10)+"\n"), 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, f.path(zone))
}
