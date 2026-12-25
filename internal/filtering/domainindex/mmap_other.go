//go:build !unix && !windows

package domainindex

import (
	"fmt"
	"os"
)

// mmapAlloc is unavailable on this OS.  The caller keeps the index in one
// heap slice instead.
func mmapAlloc(n int) (data []byte, err error) {
	return nil, fmt.Errorf("anonymous mapping is not available")
}

// mmapFree has nothing to release when mmapAlloc cannot succeed.
func mmapFree(data []byte) (err error) {
	return nil
}

// mmapFile is not supported on this OS, because a mapped file cannot be removed
// or because there is no mapping at all.  The caller copies the data instead.
func mmapFile(_ *os.File, _ int) (data []byte, err error) {
	return nil, errNoFileMapping
}
