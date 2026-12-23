//go:build !unix && !windows

package domainindex

import "fmt"

// mmapAlloc is unavailable on this OS.  The caller keeps the index in one
// heap slice instead.
func mmapAlloc(n int) (data []byte, err error) {
	return nil, fmt.Errorf("anonymous mapping is not available")
}

// mmapFree has nothing to release when mmapAlloc cannot succeed.
func mmapFree(data []byte) (err error) {
	return nil
}
