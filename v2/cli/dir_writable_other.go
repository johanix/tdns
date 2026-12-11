//go:build !unix

/*
 * Copyright (c) Johan Stenstam, johani@johani.org
 */
package cli

// dirWritable is not checked where there is no access(2): making the
// files says it. See the unix version.
func dirWritable(p string) error {
	return nil
}

// fileWritable is not checked where there is no access(2), as dirWritable
// is not.
func fileWritable(p string) error {
	return nil
}
