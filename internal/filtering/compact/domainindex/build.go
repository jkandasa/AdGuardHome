package domainindex

import (
	"bufio"
	"bytes"
	"cmp"
	"container/heap"
	"encoding/binary"
	"fmt"
	"io"
	"math"
	"net/netip"
	"slices"

	"github.com/AdguardTeam/golibs/errors"
	"github.com/AdguardTeam/urlfilter/rules"
)

const (
	// runSize is the size of the buffer rules are collected in.  A full buffer
	// is sorted and written out as a run, so runSize, and not the number of
	// rules, defines how much memory a build takes.
	runSize = 2 << 20

	// ioBufSize is the size of the write buffers and of the read buffer of
	// each run.  It must be greater than maxRecordLen.
	ioBufSize = 16 << 10

	// blockSize is the number of records per block.  The first record of a
	// block has its complete name, so lookups search the blocks and then scan.
	blockSize = 32
)

// Raw record layout in the collecting buffer: name length, class, list ID, IPv6
// form of the address, reversed name.
const (
	rawClassPos = 1
	rawIDPos    = 2
	rawIPPos    = rawIDPos + 8
	rawNamePos  = rawIPPos + 16
)

// rawIs4 is set in the class byte of a raw record with an IPv4 address.
const rawIs4 = 0x80

// Builder collects simple rules and compiles them into an [Index].  Memory use
// does not depend on the number of rules as long as dir is writable.
type Builder struct {
	// excluded contains trimmed rule texts cancelled by a simple $badfilter
	// rule.  Those lines stay on the urlfilter engine so the negation still
	// applies.  It may be nil.
	excluded map[string]struct{}

	// dir is the directory for temporary files.
	dir string

	// raw contains the rules collected since the last run was written.
	raw []byte

	// offs are the offsets of the records in raw.
	offs []uint32

	// spool contains the sorted runs.  It is nil until there is one.
	spool *spool

	// runEnds are the end offsets of the runs in spool.
	runEnds []int64

	// ipText and ip are the last parsed address.  Hosts files repeat the same
	// one on every line.
	ipText []byte
	ip     netip.Addr

	// fileErr is the first reason for keeping data in memory.
	fileErr error
}

// NewBuilder returns a builder.  excluded is the set of simple rule texts that
// must not be indexed because a "$badfilter" rule cancels them; it may be nil.
// dir is an existing directory for temporary files.  If it is empty, everything
// is kept in memory.  b must be closed.
func NewBuilder(excluded map[string]struct{}, dir string) (b *Builder) {
	return &Builder{
		excluded: excluded,
		dir:      dir,
	}
}

// Close releases the resources of the builder.  It doesn't affect the index.
func (b *Builder) Close() {
	b.raw, b.offs, b.runEnds = nil, nil, nil
	if b.spool != nil {
		b.spool.Close()
		b.spool = nil
	}
}

// FileErr returns the reason why the rules or the index had to be kept in memory
// instead of files, or nil if they did not.  It should be called after Build.
func (b *Builder) FileErr() (err error) {
	return b.fileErr
}

// noteFileErr saves the error of s for [Builder.FileErr].
func (b *Builder) noteFileErr(s *spool) {
	if b.fileErr == nil {
		b.fileErr = s.fileErr
	}
}

// Consume reads rules from r, keeps the simple ones, and returns the text of
// the remaining ones, which the caller passes to urlfilter.  Comments and
// cosmetic rules are dropped.  listID is stored with every simple rule.
func (b *Builder) Consume(listID rules.ListID, r io.Reader) (rest []byte, err error) {
	lr := newLineReader(r)
	for {
		var line []byte
		line, err = lr.next()
		if err == io.EOF {
			return rest, nil
		} else if err != nil {
			return nil, err
		}

		line = bytes.TrimSpace(line)
		if isSkippable(line) {
			continue
		}

		ok := false
		if !b.isExcluded(line) {
			ok, err = b.add(uint64(listID), line)
			if err != nil {
				return nil, err
			}
		}

		if !ok {
			rest = append(rest, line...)
			rest = append(rest, '\n')
		}
	}
}

// isExcluded reports whether line is cancelled by $badfilter.
func (b *Builder) isExcluded(line []byte) (ok bool) {
	_, ok = b.excluded[string(line)]

	return ok
}

// add stores the rule in line.  ok is false if it is not a simple rule.
func (b *Builder) add(id uint64, line []byte) (ok bool, err error) {
	if r, isDomain := parseDomain(line); isDomain {
		c := classBlock
		if r.allow {
			c = classAllow
		}

		// Leave space for openMark.
		if len(r.domain) >= maxNameLen {
			return false, nil
		}

		return true, b.addName(r.domain, c, r.open, id, netip.Addr{})
	}

	addr, names := splitHosts(line)
	if len(addr) == 0 {
		return false, nil
	}

	if len(names) == 0 {
		if !isDomainName(addr) {
			return false, nil
		}

		return true, b.addName(addr, classHosts, false, id, netip.IPv4Unspecified())
	}

	ip, ok := b.parseIP(addr)
	if !ok {
		return false, nil
	}

	// Check all names first, since a line must not be stored partially.
	for name, rest := splitSpace(names); len(name) > 0; name, rest = splitSpace(rest) {
		if len(name) > maxNameLen || name[len(name)-1] == openMark {
			return false, nil
		}
	}

	for name, rest := splitSpace(names); len(name) > 0; name, rest = splitSpace(rest) {
		err = b.addName(name, classHosts, false, id, ip)
		if err != nil {
			return false, err
		}
	}

	return true, nil
}

// parseIP parses text.  Addresses with zones are not supported by the index.
func (b *Builder) parseIP(text []byte) (ip netip.Addr, ok bool) {
	if b.ip.IsValid() && bytes.Equal(text, b.ipText) {
		return b.ip, true
	}

	ip, err := netip.ParseAddr(string(text))
	if err != nil || ip.Zone() != "" {
		return netip.Addr{}, false
	}

	b.ip, b.ipText = ip, append(b.ipText[:0], text...)

	return ip, true
}

// addName collects one record.  Names of domain rules are lowercased; hosts
// names are case-sensitive, as in urlfilter.  open is true for "||domain" rules.
func (b *Builder) addName(
	name []byte,
	c class,
	open bool,
	id uint64,
	ip netip.Addr,
) (err error) {
	keyLen := len(name)
	if open {
		keyLen++
	}

	if len(b.raw)+rawNamePos+keyLen > runSize {
		err = b.flush()
		if err != nil {
			return err
		}
	}

	if b.raw == nil {
		b.raw = make([]byte, 0, runSize)
	}

	// #nosec G115 -- The offset is limited by runSize, and the length has been
	// checked by the caller.
	b.offs = append(b.offs, uint32(len(b.raw)))
	rawClass := byte(c)
	if ip.Is4() {
		// Distinguish 1.2.3.4 from ::ffff:1.2.3.4.
		rawClass |= rawIs4
	}

	b.raw = append(b.raw, byte(keyLen), rawClass)
	b.raw = binary.LittleEndian.AppendUint64(b.raw, id)

	var ip16 [16]byte
	if ip.IsValid() {
		ip16 = ip.As16()
	}

	b.raw = append(b.raw, ip16[:]...)
	if open {
		b.raw = append(b.raw, openMark)
		for _, char := range name {
			b.raw = append(b.raw, asciiLowerByte(char))
		}

		return nil
	}

	for i := len(name) - 1; i >= 0; i-- {
		char := name[i]
		if c != classHosts {
			char = asciiLowerByte(char)
		}

		b.raw = append(b.raw, char)
	}

	return nil
}

// rawKey returns the reversed name and the class of the raw record at off.
func (b *Builder) rawKey(off uint32) (name []byte, c class) {
	rec := b.raw[off:]

	return rec[rawNamePos : rawNamePos+int(rec[0])], class(rec[rawClassPos] &^ rawIs4)
}

// loadRaw fills r from the raw record at off.
func (b *Builder) loadRaw(off uint32, r *record) {
	rec := b.raw[off:]
	name, c := b.rawKey(off)
	r.n = copy(r.name[:], name)
	r.class = c
	r.id = binary.LittleEndian.Uint64(rec[rawIDPos:])
	r.ip = netip.Addr{}
	if c == classHosts {
		r.ip = netip.AddrFrom16([16]byte(rec[rawIPPos:rawNamePos]))
		if rec[rawClassPos]&rawIs4 != 0 {
			r.ip = r.ip.Unmap()
		}
	}
}

// flush sorts the collected rules and writes them out as a run.
func (b *Builder) flush() (err error) {
	if len(b.offs) == 0 {
		return nil
	}

	slices.SortFunc(b.offs, func(x, y uint32) (res int) {
		xName, xClass := b.rawKey(x)
		yName, yClass := b.rawKey(y)

		// Compare offsets last to keep the load order.
		return cmp.Or(bytes.Compare(xName, yName), cmp.Compare(xClass, yClass), cmp.Compare(x, y))
	})

	if b.spool == nil {
		b.spool = newSpool(b.dir)
	}

	w := bufio.NewWriterSize(b.spool, ioBufSize)
	var prev *record
	cur, spare := &record{}, &record{}
	var buf []byte
	for _, off := range b.offs {
		b.loadRaw(off, cur)
		if prev != nil && isRepeated(prev, cur) {
			continue
		}

		buf = appendRecord(buf[:0], prev, cur)
		_, err = w.Write(buf)
		if err != nil {
			return fmt.Errorf("writing run: %w", err)
		}

		prev, cur, spare = cur, spare, cur
	}

	err = w.Flush()
	if err != nil {
		return fmt.Errorf("writing run: %w", err)
	}

	b.noteFileErr(b.spool)
	b.runEnds = append(b.runEnds, b.spool.size)
	b.raw, b.offs = b.raw[:0], b.offs[:0]

	return nil
}

// isRepeated reports whether cur adds nothing to prev, which precedes it.  The
// list ID is not compared, because the first list that has a rule wins.
func isRepeated(prev, cur *record) (ok bool) {
	return prev.class == cur.class &&
		prev.ip == cur.ip &&
		bytes.Equal(prev.key(), cur.key())
}

// Build compiles the collected rules.  Rules present in several lists are
// stored once.  It returns a nil index when there are no simple rules.  b must
// not be used after that, except for closing it.
func (b *Builder) Build() (idx *Index, err error) {
	err = b.flush()
	if err != nil {
		return nil, err
	}

	// Release the collecting buffer before merging.
	b.raw, b.offs = nil, nil
	if len(b.runEnds) == 0 {
		return nil, nil
	}

	out := newSpool(b.dir)
	w := &indexWriter{w: bufio.NewWriterSize(out, ioBufSize)}
	err = b.merge(w)
	if err == nil {
		err = w.finish()
	}

	if err != nil {
		out.Close()

		return nil, fmt.Errorf("writing index: %w", err)
	}

	m, err := out.freeze()
	b.noteFileErr(out)
	if err != nil {
		return nil, fmt.Errorf("mapping index: %w", err)
	}

	return &Index{
		mapping:  m,
		tablePos: int(w.pos),
		blocks:   len(w.blocks),
		count:    w.count,
		hasOpen:  w.hasOpen,
	}, nil
}

// merge writes the records of all runs to w in order.
func (b *Builder) merge(w *indexWriter) (err error) {
	h := make(runHeap, 0, len(b.runEnds))
	start := int64(0)
	for i, end := range b.runEnds {
		r := &runReader{
			r:     bufio.NewReaderSize(io.NewSectionReader(b.spool, start, end-start), ioBufSize),
			order: i,
		}
		start = end

		var ok bool
		ok, err = r.next()
		if err != nil {
			return err
		} else if ok {
			h = append(h, r)
		}
	}

	heap.Init(&h)
	for len(h) > 0 {
		r := h[0]
		err = w.add(&r.rec)
		if err != nil {
			return err
		}

		var ok bool
		ok, err = r.next()
		if err != nil {
			return err
		} else if ok {
			heap.Fix(&h, 0)
		} else {
			heap.Pop(&h)
		}
	}

	return nil
}

// runReader reads a sorted run.
type runReader struct {
	r *bufio.Reader

	// order is the index of the run.  Rules of earlier runs come first.
	order int

	rec record
}

// next reads the next record into r.rec.  ok is false at the end of the run.
func (r *runReader) next() (ok bool, err error) {
	data, err := r.r.Peek(maxRecordLen)
	if err != nil && err != io.EOF {
		return false, fmt.Errorf("reading run: %w", err)
	} else if len(data) == 0 {
		return false, nil
	}

	n := r.rec.decode(data)
	if n == 0 {
		return false, errors.Error("reading run: bad record")
	}

	_, err = r.r.Discard(n)

	return err == nil, err
}

// runHeap is a heap of runs ordered by their current records.
type runHeap []*runReader

// type check
var _ heap.Interface = (*runHeap)(nil)

// Len implements the [heap.Interface] interface for runHeap.
func (h runHeap) Len() (n int) { return len(h) }

// Swap implements the [heap.Interface] interface for runHeap.
func (h runHeap) Swap(i, j int) { h[i], h[j] = h[j], h[i] }

// Less implements the [heap.Interface] interface for runHeap.
func (h runHeap) Less(i, j int) (ok bool) {
	x, y := h[i], h[j]

	return cmp.Or(
		bytes.Compare(x.rec.key(), y.rec.key()),
		cmp.Compare(x.rec.class, y.rec.class),
		cmp.Compare(x.order, y.order),
	) < 0
}

// Push implements the [heap.Interface] interface for *runHeap.
func (h *runHeap) Push(x any) { *h = append(*h, x.(*runReader)) }

// Pop implements the [heap.Interface] interface for *runHeap.
func (h *runHeap) Pop() (x any) {
	last := len(*h) - 1
	x = (*h)[last]
	(*h)[last] = nil
	*h = (*h)[:last]

	return x
}

// maxSeenIPs is the size after which the set of addresses is reallocated
// instead of being cleared, since clearing takes time proportional to capacity.
const maxSeenIPs = 64

// indexWriter writes sorted records in the index format, which is the blocks
// followed by the table of their offsets.
type indexWriter struct {
	w *bufio.Writer

	// seenIPs are the addresses of the current hosts name.
	seenIPs map[netip.Addr]struct{}

	blocks []uint32
	buf    []byte
	pos    uint64
	count  int

	// hasOpen shows for each class if there are "||domain" rules.
	hasOpen [classHosts]bool

	prev record
}

// add writes r unless it repeats an earlier record.
func (w *indexWriter) add(r *record) (err error) {
	if w.isKnown(r) {
		return nil
	}

	prev := &w.prev
	if w.count%blockSize == 0 {
		if w.pos > math.MaxUint32 {
			return errors.Error("too many rules")
		}

		w.blocks = append(w.blocks, uint32(w.pos))
		prev = nil
	}

	w.buf = appendRecord(w.buf[:0], prev, r)
	_, err = w.w.Write(w.buf)
	if err != nil {
		return err
	}

	w.pos += uint64(len(w.buf))
	w.count++
	if r.name[0] == openMark {
		w.hasOpen[r.class] = true
	}

	w.prev = *r

	return nil
}

// isKnown reports whether the rule in r has already been written.
func (w *indexWriter) isKnown(r *record) (ok bool) {
	sameRule := w.count > 0 &&
		w.prev.class == r.class &&
		bytes.Equal(w.prev.key(), r.key())
	if r.class != classHosts {
		return sameRule
	}

	if !sameRule {
		if len(w.seenIPs) > maxSeenIPs || w.seenIPs == nil {
			w.seenIPs = map[netip.Addr]struct{}{}
		} else {
			clear(w.seenIPs)
		}
	}

	_, ok = w.seenIPs[r.ip]
	w.seenIPs[r.ip] = struct{}{}

	return ok
}

// finish writes the block table.
func (w *indexWriter) finish() (err error) {
	if w.pos+uint64(len(w.blocks))*blockOffLen > math.MaxInt {
		return errors.Error("too many rules")
	}

	for _, off := range w.blocks {
		w.buf = binary.LittleEndian.AppendUint32(w.buf[:0], off)
		_, err = w.w.Write(w.buf)
		if err != nil {
			return err
		}
	}

	return w.w.Flush()
}
