//go:build unix

package domainindex

import (
	"os"

	"golang.org/x/sys/unix"
)

// mmapFile returns a read-only mapping of the first n bytes of f.  The mapping
// remains valid after f is closed.
func mmapFile(f *os.File, n int) (data []byte, err error) {
	// Make sure that the data has reached the disk.  A delayed write error would
	// otherwise crash the process when a page is read again.
	err = f.Sync()
	if err != nil {
		return nil, err
	}

	// #nosec G115 -- File descriptors fit into int.
	data, err = unix.Mmap(int(f.Fd()), 0, n, unix.PROT_READ, unix.MAP_SHARED)
	if err != nil {
		return nil, err
	}

	// Lookups are random, so reading ahead only wastes memory.  This is just a
	// hint, so ignore the error.
	_ = unix.Madvise(data, unix.MADV_RANDOM)

	return data, nil
}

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
