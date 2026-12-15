/*
 * Copyright (c) Johan Stenstam, johani@johani.org
 *
 * The locks `tdns-cli config add` holds while it edits a CLI config.
 */
package cli

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
)

// errLockHeld is in the error of a wait for a CLI config's lock that ended
// (its context did) while another edit held the lock.
var errLockHeld = errors.New("another edit holds it")

// cliConfigLockPath is the lock file for the CLI config file path: a file of
// its own beside it, ".<name>.lock", named after the file the path resolves
// to, so one file has one lock however it is reached.
//
// Not the edited file itself: an edit renames a new file over the old one, so
// a lock on the old one would be on a file the next writer no longer opens.
// The lock file is left in place afterwards. Removing it would let a waiting
// writer lock a file that no longer has a name while a third one creates a
// new lock file and locks that.
func cliConfigLockPath(path string) string {
	path = resolvedPath(path)
	return filepath.Join(filepath.Dir(path), "."+filepath.Base(path)+".lock")
}

// resolvedPath is the absolute path p names with every symlink resolved:
// the one name of a file, whatever alias reaches it. A file that does not
// exist yet (config add is about to create it, or config mwe a directory
// above it) has its nearest existing ancestor resolved instead, and the
// rest joined to it, so two aliases of a symlinked directory still give
// one name however deep below it the file is. A symbolic link to nothing
// yet, of the file or of a directory above it, is followed to what it
// names (Readlink): once that is made, the link reaches it, so the link
// and the name it points at are one name already.
//
// It is the path a rename onto p would replace, not the file's identity: two
// hard links are two names, and a rename onto one leaves the other reading
// the old file.
func resolvedPath(p string) string {
	if abs, err := filepath.Abs(p); err == nil {
		p = abs
	}
	p = filepath.Clean(p)
	rest := ""
	for q, hops := p, 0; ; {
		if real, err := filepath.EvalSymlinks(q); err == nil {
			return filepath.Join(real, rest)
		}
		// A link to nothing: follow it, from its own directory, which
		// exists (Lstat found the link in it). A loop of links is bounded
		// and then taken as a name.
		if fi, err := os.Lstat(q); err == nil && fi.Mode()&fs.ModeSymlink != 0 && hops < maxLinkHops {
			to, err := os.Readlink(q)
			parent, perr := filepath.EvalSymlinks(filepath.Dir(q))
			if err == nil && perr == nil {
				if !filepath.IsAbs(to) {
					to = filepath.Join(parent, to)
				}
				q, hops = filepath.Clean(to), hops+1
				continue
			}
		}
		up := filepath.Dir(q)
		if up == q {
			return filepath.Join(q, rest)
		}
		rest = filepath.Join(filepath.Base(q), rest)
		q = up
	}
}

// maxLinkHops bounds the links resolvedPath follows to nothing: past it, a
// loop of links is taken as a name.
const maxLinkHops = 255

// lockCliConfigs takes the lock of each of paths (lockCliConfig), each lock
// once and all in one order, so two adds that need the same two locks cannot
// each hold one and wait for the other. It returns the function that releases
// them all.
func lockCliConfigs(ctx context.Context, paths ...string) (func(), error) {
	byLock := map[string]string{}
	for _, p := range paths {
		byLock[cliConfigLockPath(p)] = p
	}
	order := make([]string, 0, len(byLock))
	for lp := range byLock {
		order = append(order, lp)
	}
	sort.Strings(order)

	var unlocks []func()
	release := func() {
		for i := len(unlocks) - 1; i >= 0; i-- {
			unlocks[i]()
		}
	}
	for _, lp := range order {
		u, err := lockCliConfig(ctx, byLock[lp])
		if err != nil {
			release()
			return nil, err
		}
		unlocks = append(unlocks, u)
	}
	return release, nil
}
