//go:build windows

package domainindex

import (
	"fmt"
	"math"
	"os"
	"unsafe"

	"golang.org/x/sys/windows"
)

// mmapAlloc returns an anonymous mapping of n bytes.
func mmapAlloc(n int) (data []byte, err error) {
	if n == 0 {
		return []byte{}, nil
	}

	// n is an int.  On 32-bit Windows that type cannot hold MaxUint32.
	if uint64(n) > math.MaxUint32 {
		return nil, fmt.Errorf("index is too large: %d bytes", n)
	}

	handle, err := windows.CreateFileMapping(
		windows.InvalidHandle,
		nil,
		windows.PAGE_READWRITE,
		0,
		uint32(n),
		nil,
	)
	if err != nil {
		return nil, err
	}
	defer func() { _ = windows.CloseHandle(handle) }()

	addr, err := windows.MapViewOfFile(
		handle,
		windows.FILE_MAP_WRITE,
		0,
		0,
		uintptr(n),
	)
	if err != nil {
		return nil, err
	}

	return unsafe.Slice((*byte)(unsafe.Pointer(addr)), n), nil
}

// mmapFree releases a mapping from mmapAlloc.
func mmapFree(data []byte) (err error) {
	if len(data) == 0 {
		return nil
	}

	return windows.UnmapViewOfFile(uintptr(unsafe.Pointer(&data[0])))
}

// mmapFile is not supported on this OS, because a mapped file cannot be removed
// or because there is no mapping at all.  The caller copies the data instead.
func mmapFile(_ *os.File, _ int) (data []byte, err error) {
	return nil, errNoFileMapping
}
