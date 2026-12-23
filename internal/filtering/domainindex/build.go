package domainindex

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"hash/maphash"
	"math"
	"net/netip"

	"github.com/AdguardTeam/urlfilter/rules"
)

// headerSize is the size of the index header.
//
//	magic uint32, version uint32, slots uint32, count uint32
const headerSize = 16

// slotSize is one open-addressed slot: hash uint64, record offset uint32, pad.
const slotSize = 16

// recPrefix is the fixed prefix of a record before the name length:
// next uint32, flags uint8, list ID uint64.
const recPrefix = 4 + 1 + 8

const (
	indexMagic   uint32 = 0x43484741 // 'AGHC'
	indexVersion uint32 = 1
)

// Record flags.
const (
	flagAllow uint8 = 1 << iota
	flagNetwork
	flagHas4
	flagHas6
)

// maxTextLen is the longest rule text stored in the index.  Longer lines stay
// on the urlfilter engine.
const maxTextLen = 64 * 1024

// Builder collects simple rules and compiles them into an [Index].
type Builder struct {
	// excluded contains trimmed rule texts cancelled by a simple $badfilter
	// rule.  Those lines stay on the urlfilter engine so the negation still
	// applies.  It may be nil.
	excluded map[string]struct{}

	recs bytes.Buffer
	refs []ref

	seed maphash.Seed
}

// ref points at one record in recs.
type ref struct {
	hash uint64
	rel  uint32
}

// NewBuilder returns a builder.  excluded is the set of simple rule texts that
// must not be indexed because a "$badfilter" rule cancels them.  It may be nil.
func NewBuilder(excluded map[string]struct{}) (b *Builder) {
	return &Builder{
		excluded: excluded,
		seed:     maphash.MakeSeed(),
	}
}

// Consume splits data into simple rules, which it keeps, and the remaining
// rule text, which the caller passes to urlfilter.  Comments and cosmetic
// rules are dropped.  listID is stored with every simple rule from data.
func (b *Builder) Consume(listID rules.ListID, data []byte) (complex []byte) {
	var rest bytes.Buffer

	for len(data) > 0 {
		var line []byte
		line, data, _ = bytes.Cut(data, []byte{'\n'})
		line = bytes.TrimSuffix(line, []byte{'\r'})

		trimmed := trimASCII(line)
		if len(trimmed) == 0 {
			continue
		}

		text := string(trimmed)
		if isSkippable(text) {
			continue
		}

		if _, skip := b.excluded[text]; skip || !b.add(listID, text) {
			rest.Write(trimmed)
			rest.WriteByte('\n')
		}
	}

	return rest.Bytes()
}

// add indexes one line.  It reports whether the line was a simple rule and was
// stored.
func (b *Builder) add(listID rules.ListID, text string) (ok bool) {
	if len(text) == 0 || len(text) > maxTextLen {
		return false
	}

	if hosts, ip, isHost := parseHostLine(text); isHost {
		for _, host := range hosts {
			if len(host) == 0 || len(host) > math.MaxUint16 {
				return false
			}
		}

		for _, host := range hosts {
			b.append(listID, host, text, 0, ip)
		}

		return true
	}

	domain, flags, isDomain := parseDomainLine(text)
	if !isDomain || len(domain) > math.MaxUint16 {
		return false
	}

	b.append(listID, asciiLower(domain), text, flags|flagNetwork, netip.Addr{})

	return true
}

// append writes one record and remembers its hash.
func (b *Builder) append(
	listID rules.ListID,
	name string,
	text string,
	flags uint8,
	ip netip.Addr,
) {
	if ip.IsValid() {
		if ip.Is4() {
			flags |= flagHas4
		} else {
			flags |= flagHas6
		}
	}

	rel := b.recs.Len()
	if rel > math.MaxUint32 {
		return
	}

	var prefix [recPrefix]byte
	// next is filled after the records are copied into the mapping.
	prefix[4] = flags
	binary.LittleEndian.PutUint64(prefix[5:], uint64(listID))
	b.recs.Write(prefix[:])

	var nameLen [2]byte
	binary.LittleEndian.PutUint16(nameLen[:], uint16(len(name)))
	b.recs.Write(nameLen[:])
	b.recs.WriteString(name)

	if flags&flagHas4 != 0 {
		addr := ip.As4()
		b.recs.Write(addr[:])
	} else if flags&flagHas6 != 0 {
		addr := ip.As16()
		b.recs.Write(addr[:])
	}

	var textLen [2]byte
	binary.LittleEndian.PutUint16(textLen[:], uint16(len(text)))
	b.recs.Write(textLen[:])
	b.recs.WriteString(text)

	b.refs = append(b.refs, ref{
		hash: maphash.String(b.seed, name),
		rel:  uint32(rel),
	})
}

// Build compiles the collected rules.  It returns a nil index when no simple
// rules were collected.
func (b *Builder) Build() (idx *Index, err error) {
	count := len(b.refs)
	if count == 0 {
		return nil, nil
	}

	if count > math.MaxUint32/2 {
		return nil, fmt.Errorf("too many simple rules: %d", count)
	}

	slots := pow2AtLeast(uint64(count) * 2)
	if slots == 0 || slots > math.MaxUint32 {
		return nil, fmt.Errorf("simple-rule table does not fit: %d rules", count)
	}

	recBytes := b.recs.Len()
	size64 := uint64(headerSize) + slots*uint64(slotSize) + uint64(recBytes)
	if size64 > math.MaxUint32 || size64 > uint64(math.MaxInt) {
		return nil, fmt.Errorf("simple-rule index is too large: %d bytes", size64)
	}

	data, heap, err := allocIndex(int(size64))
	if err != nil {
		return nil, fmt.Errorf("allocating simple-rule index: %w", err)
	}

	idx = &Index{
		data:  data,
		seed:  b.seed,
		slots: uint32(slots),
		count: uint32(count),
		heap:  heap,
	}

	binary.LittleEndian.PutUint32(data[0:], indexMagic)
	binary.LittleEndian.PutUint32(data[4:], indexVersion)
	binary.LittleEndian.PutUint32(data[8:], uint32(slots))
	binary.LittleEndian.PutUint32(data[12:], uint32(count))

	recStart := headerSize + int(slots)*slotSize
	copy(data[recStart:], b.recs.Bytes())

	if err = idx.insert(recStart, b.refs); err != nil {
		_ = idx.Close()

		return nil, err
	}

	return idx, nil
}

// insert places every record into the hash table and links records that share
// a name.  refs are in load order, so each chain runs from the earliest rule
// to the latest.
func (idx *Index) insert(recStart int, refs []ref) (err error) {
	mask := idx.slots - 1

	for _, ref := range refs {
		abs := uint32(recStart) + ref.rel
		slot := uint32(ref.hash & uint64(mask))

		placed := false
		for range idx.slots {
			slotAt := headerSize + slot*slotSize
			recOff := binary.LittleEndian.Uint32(idx.data[slotAt+8:])
			if recOff == 0 {
				binary.LittleEndian.PutUint64(idx.data[slotAt:], ref.hash)
				binary.LittleEndian.PutUint32(idx.data[slotAt+8:], abs)
				placed = true

				break
			}

			stored := binary.LittleEndian.Uint64(idx.data[slotAt:])
			if stored == ref.hash && idx.sameName(recOff, abs) {
				idx.link(recOff, abs)
				placed = true

				break
			}

			slot = (slot + 1) & mask
		}

		if !placed {
			return fmt.Errorf("simple-rule table is full at %d rules", idx.count)
		}
	}

	return nil
}

// link appends abs at the end of the chain that starts at head.
func (idx *Index) link(head, abs uint32) {
	for {
		next := binary.LittleEndian.Uint32(idx.data[head:])
		if next == 0 {
			binary.LittleEndian.PutUint32(idx.data[head:], abs)

			return
		}

		head = next
	}
}

// sameName reports whether two records store the same name.
func (idx *Index) sameName(a, b uint32) (ok bool) {
	left, okLeft := idx.nameBytes(a)
	right, okRight := idx.nameBytes(b)
	if !okLeft || !okRight || len(left) != len(right) {
		return false
	}

	for i := range left {
		if left[i] != right[i] {
			return false
		}
	}

	return true
}

// allocIndex returns size bytes of index storage.  A failed mapping falls back
// to one heap slice.  That slice has no interior pointers, so the garbage
// collector does not scan the rules.
func allocIndex(size int) (data []byte, heap bool, err error) {
	data, err = mmapAlloc(size)
	if err == nil {
		return data, false, nil
	}

	return make([]byte, size), true, nil
}

// pow2AtLeast returns the smallest power of two greater than or equal to n.
// It returns 0 when that value does not fit in a uint64.
func pow2AtLeast(n uint64) (p uint64) {
	if n <= 2 {
		return 2
	}

	p = 2
	for p < n {
		if p > math.MaxUint64/2 {
			return 0
		}

		p <<= 1
	}

	return p
}
