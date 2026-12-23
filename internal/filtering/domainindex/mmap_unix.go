//go:build unix

package domainindex

import "golang.org/x/sys/unix"

// mmapAlloc returns an anonymous mapping of n bytes.
func mmapAlloc(n int) (data []byte, err error) {
	if n == 0 {
		return []byte{}, nil
	}

	return unix.Mmap(
		-1,
		0,
		n,
		unix.PROT_READ|unix.PROT_WRITE,
		unix.MAP_ANON|unix.MAP_PRIVATE,
	)
}

// mmapFree releases a mapping from mmapAlloc.
func mmapFree(data []byte) (err error) {
	if len(data) == 0 {
		return nil
	}

	return unix.Munmap(data)
}
