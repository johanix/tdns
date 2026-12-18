package tdns

import (
	"path/filepath"
	"testing"
)

// sourceFiles are the files the source scans read: this package's and
// keylifecycle's. The key lifecycle was cut out of this package and reaches
// it only through its exported names, so what a scan guards holds there too.
func sourceFiles(t *testing.T) []string {
	t.Helper()
	var files []string
	for _, pat := range []string{"*.go", "keylifecycle/*.go"} {
		m, err := filepath.Glob(pat)
		if err != nil {
			t.Fatalf("glob %s: %v", pat, err)
		}
		files = append(files, m...)
	}
	return files
}
