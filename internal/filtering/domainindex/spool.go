package domainindex

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"

	"github.com/AdguardTeam/golibs/errors"
)

// tempPattern is the pattern for the names of temporary files.
const tempPattern = ".domainindex-*.tmp"

// errNoFileMapping is returned by mmapFile on platforms where it is not
// implemented.  There, a copy of the index in memory is expected.
const errNoFileMapping errors.Error = "mapping files is not implemented"

// spool is an append-only temporary store.  It is kept in a file, and moves to
// memory if there is no directory for the file or if writing to it fails, for
// example because the disk is full.  Filtering must work in that case as well.
type spool struct {
	// file is nil when the data is in mem.
	file *os.File

	// fileErr is the reason why the data is not in a file, if it is not.
	fileErr error

	// mapFile maps the file.  It is [mmapFile] except in tests.
	mapFile func(f *os.File, n int) (data []byte, err error)

	mem  []byte
	size int64

	// unlinked is true if file has already been removed from its directory.
	unlinked bool
}

// type check
var (
	_ io.Writer   = (*spool)(nil)
	_ io.ReaderAt = (*spool)(nil)
)

// newSpool returns a spool that uses a temporary file in dir.  If dir is empty
// or not writable, the data is kept in memory.
func newSpool(dir string) (s *spool) {
	s = &spool{mapFile: mmapFile}
	if dir == "" {
		s.fileErr = errors.Error("no directory for temporary files")

		return s
	}

	f, err := os.CreateTemp(dir, tempPattern)
	if err != nil {
		s.fileErr = fmt.Errorf("creating temporary file: %w", err)

		return s
	}

	s.file = f
	if runtime.GOOS != "windows" {
		// Unlink the file at once, so that it can't outlive the process.
		s.unlinked = os.Remove(f.Name()) == nil
	}

	return s
}

// Write implements the [io.Writer] interface for *spool.
func (s *spool) Write(p []byte) (n int, err error) {
	if s.file != nil {
		_, err = s.file.WriteAt(p, s.size)
		if err == nil {
			s.size += int64(len(p))

			return len(p), nil
		}

		s.fileErr = fmt.Errorf("writing temporary file: %w", err)
		err = s.moveToMemory()
		if err != nil {
			return 0, err
		}
	}

	s.mem = append(s.mem, p...)
	s.size += int64(len(p))

	return len(p), nil
}

// moveToMemory replaces the file with a memory buffer.
func (s *spool) moveToMemory() (err error) {
	mem := make([]byte, s.size)
	err = readFull(s.file, mem)
	if err != nil {
		return fmt.Errorf("reading back temporary file: %w", err)
	}

	s.mem = mem

	s.closeFile()

	return nil
}

// ReadAt implements the [io.ReaderAt] interface for *spool.
func (s *spool) ReadAt(p []byte, off int64) (n int, err error) {
	if s.file != nil {
		return s.file.ReadAt(p, off)
	}

	if off >= int64(len(s.mem)) {
		return 0, io.EOF
	}

	n = copy(p, s.mem[off:])
	if n < len(p) {
		err = io.EOF
	}

	return n, err
}

// Close releases the data.
func (s *spool) Close() {
	s.mem = nil
	s.closeFile()
}

// closeFile closes and removes the file, if any.  Errors are ignored, because
// by this time the data is either not needed or stored elsewhere, and a failed
// cleanup must not disable filtering.  See also [RemoveTemp].
func (s *spool) closeFile() {
	if s.file == nil {
		return
	}

	f := s.file
	s.file = nil
	_ = f.Close()
	if !s.unlinked {
		_ = os.Remove(f.Name())
	}
}

// freeze returns the contents as read-only memory and closes s.  The contents
// of a file are mapped where that is supported, so the kernel can drop the
// pages and read them again.  Otherwise they are copied outside of the Go heap,
// or, if that is not possible either, into a single heap slice.
func (s *spool) freeze() (m *mapping, err error) {
	defer s.Close()

	if s.file != nil {
		var data []byte
		data, err = s.mapFile(s.file, int(s.size))
		if err == nil {
			return &mapping{data: data, kind: mappingFile}, nil
		} else if !errors.Is(err, errNoFileMapping) {
			s.fileErr = fmt.Errorf("mapping temporary file: %w", err)
		}
	}

	m = &mapping{kind: mappingAnon}
	m.data, err = mmapAlloc(int(s.size))
	if err != nil {
		m = &mapping{data: make([]byte, s.size), kind: mappingHeap}
	}

	err = readFull(s, m.data)
	if err != nil {
		return nil, errors.WithDeferred(fmt.Errorf("copying index: %w", err), m.Close())
	}

	return m, nil
}

// RemoveTemp removes the temporary files that a crashed process may have left in
// dir.  It must not be called while an index is being built.
func RemoveTemp(dir string) (err error) {
	// Don't use [filepath.Glob], since dir may contain special characters.
	entries, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("looking for temporary files: %w", err)
	}

	var errs []error
	for _, e := range entries {
		// The pattern is a valid constant, so ignore the error.
		if ok, _ := filepath.Match(tempPattern, e.Name()); !ok {
			continue
		}

		err = os.Remove(filepath.Join(dir, e.Name()))
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, err)
		}
	}

	return errors.Join(errs...)
}

// readFull fills p from the start of r.
func readFull(r io.ReaderAt, p []byte) (err error) {
	_, err = io.ReadFull(io.NewSectionReader(r, 0, int64(len(p))), p)

	return err
}

// mappingKind is the kind of memory behind a [mapping].
type mappingKind uint8

// Mapping kinds.
const (
	mappingHeap mappingKind = iota
	mappingAnon
	mappingFile
)

// mapping is a read-only block of memory.
type mapping struct {
	data []byte
	kind mappingKind
}

// Close releases the memory.  m.data must not be used after that.
func (m *mapping) Close() (err error) {
	data := m.data
	m.data = nil
	if m.kind == mappingHeap || len(data) == 0 {
		return nil
	}

	return mmapFree(data)
}
