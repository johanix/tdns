//go:build unix

/*
 * Copyright (c) Johan Stenstam, johani@johani.org
 */
package cli

import (
	"fmt"
	"syscall"
)

// dirWritable says whether this user may make files in the directory p
// (access(2), W_OK and X_OK), writing nothing.
func dirWritable(p string) error {
	if err := syscall.Access(p, 0x2|0x1); err != nil {
		return fmt.Errorf("%s is not writable: %w", p, err)
	}
	return nil
}

// fileWritable says whether this user may open the file p for writing
// (access(2), W_OK), writing nothing.
func fileWritable(p string) error {
	if err := syscall.Access(p, 0x2); err != nil {
		return fmt.Errorf("%s is not writable: %w", p, err)
	}
	return nil
}
