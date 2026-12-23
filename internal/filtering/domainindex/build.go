package domainindex

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math"
	"net/netip"
	"sort"

	"github.com/AdguardTeam/urlfilter/rules"
)

// headerSize is the index header: magic, version, count, reserved.
const headerSize = 16

// recFixed is the fixed prefix of a record: name length, flags, list ID, IP count.
const recFixed = 7

const (
	indexMagic   uint32 = 0x43484741 // 'AGHC'
	indexVersion uint32 = 3
)

// blockSize is how many sorted rules share one full key in the block index.
// Lookup binary-searches the block leaders, then scans one block.
const blockSize = 32

// prefixFull marks a block leader whose suffix is the whole reversed name.
const prefixFull = 255

// packedFixed is prefix, suffix length, flags, list id, and IP count.
const packedFixed = 6

// Record flags.  Hosts rules have neither bit set.
const (
	flagAllow uint8 = 1 << iota
	flagNetwork
)

// maxNameLen is the longest name stored in the index.  Longer lines stay on
// the urlfilter engine.  A domain name is at most 253 bytes.
const maxNameLen = 255

// Builder collects simple rules and compiles them into an [Index].
type Builder struct {
	// excluded contains trimmed rule texts cancelled by a simple $badfilter
	// rule.  Those lines stay on the urlfilter engine so the negation still
	// applies.  It may be nil.
	excluded map[string]struct{}

	recs bytes.Buffer
	offs []uint32

	// slots maps a network-rule name to its raw record offset plus one.
	// Duplicate plain rules from stacked lists are dropped here, so the
	// buffer never holds a second copy.  It is build scratch, not part of
	// the finished index.
	slots []uint32
	mask  uint32
	nets  int
}

// NewBuilder returns a builder.  excluded is the set of simple rule texts that
// must not be indexed because a "$badfilter" rule cancels them.  It may be nil.
func NewBuilder(excluded map[string]struct{}) (b *Builder) {
	return &Builder{
		excluded: excluded,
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

		if isSkippableBytes(trimmed) {
			continue
		}

		if b.excludedHit(trimmed) || !b.addBytes(listID, trimmed) {
			rest.Write(trimmed)
			rest.WriteByte('\n')
		}
	}

	return rest.Bytes()
}

// excludedHit reports whether line is cancelled by $badfilter.  The map is
// empty for almost every list, so the string copy happens only then.
func (b *Builder) excludedHit(line []byte) (ok bool) {
	if len(b.excluded) == 0 {
		return false
	}

	_, ok = b.excluded[string(line)]

	return ok
}

// addBytes indexes one line without copying it.  It reports whether the line
// was a simple rule and was stored.
func (b *Builder) addBytes(listID rules.ListID, text []byte) (ok bool) {
	if len(text) == 0 || listID > math.MaxUint16 {
		return false
	}

	if hosts, ip, isHost := parseHostBytes(text); isHost {
		for _, host := range hosts {
			if len(host) == 0 || len(host) > maxNameLen {
				return false
			}
		}

		for _, host := range hosts {
			b.append(host, 0, uint32(listID), []netip.Addr{ip})
		}

		return true
	}

	domain, flags, isDomain := parseDomainBytes(text)
	if !isDomain || len(domain) > maxNameLen {
		return false
	}

	domain = lowerASCII(domain)
	b.append(domain, flags|flagNetwork, uint32(listID), nil)

	return true
}

// lowerASCII returns domain in ASCII lowercase, copying only when needed.
func lowerASCII(domain []byte) (lower []byte) {
	for _, c := range domain {
		if c < 'A' || c > 'Z' {
			continue
		}

		lower = bytes.ToLower(domain)

		return lower
	}

	return domain
}

// append writes one record and remembers where it starts.  A repeated plain
// domain rule is ignored.  The first list id is the one already stored.
func (b *Builder) append(name []byte, flags uint8, listID uint32, ips []netip.Addr) {
	if flags&flagNetwork != 0 && b.dupNetwork(name, flags) {
		return
	}

	rel := b.recs.Len()
	if uint64(rel) > math.MaxUint32 {
		return
	}

	if flags&flagNetwork != 0 && (len(b.slots) == 0 || (b.nets+1)*2 > len(b.slots)) {
		b.rehash()
	}

	b.offs = append(b.offs, uint32(rel))
	writeRecord(&b.recs, name, flags, listID, ips)
	if flags&flagNetwork != 0 {
		b.fillSlot(name, uint32(rel))
		b.nets++
	}
}

// dupNetwork reports whether this plain domain rule is already indexed.
func (b *Builder) dupNetwork(name []byte, flags uint8) (dup bool) {
	if len(b.slots) == 0 {
		return false
	}

	h := hashName(name)
	for n := 0; n <= int(b.mask); n++ {
		slot := b.slots[(h+uint32(n))&b.mask]
		if slot == 0 {
			return false
		}

		gotFlags, _, got, _, ok := decodeRecord(b.recs.Bytes(), slot-1)
		if ok &&
			gotFlags&flagNetwork != 0 &&
			(gotFlags&flagAllow) == (flags&flagAllow) &&
			bytes.Equal(got, name) {
			return true
		}
	}

	return false
}

// fillSlot records the network rule written at off.  The slot table must
// already be large enough.
func (b *Builder) fillSlot(name []byte, off uint32) {
	h := hashName(name)
	for {
		i := h & b.mask
		if b.slots[i] == 0 {
			b.slots[i] = off + 1

			return
		}

		h++
	}
}

// rehash grows the duplicate index and reinserts the network rules already
// written.  Hosts rules are not indexed there.
func (b *Builder) rehash() {
	size := 1024
	if len(b.slots) > 0 {
		size = len(b.slots) * 2
	}

	slots := make([]uint32, size)
	mask := uint32(size - 1)
	raw := b.recs.Bytes()
	for _, off := range b.offs {
		flags, _, name, _, ok := decodeRecord(raw, off)
		if !ok || flags&flagNetwork == 0 {
			continue
		}

		h := hashName(name)
		for {
			i := h & mask
			if slots[i] == 0 {
				slots[i] = off + 1

				break
			}

			h++
		}
	}

	b.slots = slots
	b.mask = mask
}

// hashName is FNV-1a for the duplicate index.
func hashName(name []byte) (h uint32) {
	h = 2166136261
	for _, c := range name {
		h ^= uint32(c)
		h *= 16777619
	}

	return h
}

// Build compiles the collected rules.  Duplicate names are merged: stacked
// blocklists repeat the same domains, and keeping each copy is what made the
// process run out of memory.  It returns a nil index when no simple rules were
// collected.
func (b *Builder) Build() (idx *Index, err error) {
	if len(b.offs) == 0 {
		return nil, nil
	}

	packed, blockOffs, count := b.compact()
	if count == 0 {
		return nil, nil
	}

	size64 := uint64(headerSize) + uint64(len(blockOffs))*4 + uint64(len(packed))
	if size64 > math.MaxUint32 || size64 > uint64(math.MaxInt) {
		return nil, fmt.Errorf("simple-rule index is too large: %d bytes", size64)
	}

	// Drop the unsorted copy and the duplicate hash before the mapping is
	// allocated, so those copies are not live together with the final table.
	b.recs = bytes.Buffer{}
	b.offs = nil
	b.slots = nil

	data, heap, err := allocIndex(int(size64))
	if err != nil {
		return nil, fmt.Errorf("allocating simple-rule index: %w", err)
	}

	idx = &Index{
		data:  data,
		count: uint32(count),
		heap:  heap,
	}

	binary.LittleEndian.PutUint32(data[0:], indexMagic)
	binary.LittleEndian.PutUint32(data[4:], indexVersion)
	binary.LittleEndian.PutUint32(data[8:], uint32(count))
	binary.LittleEndian.PutUint32(data[12:], blockSize)

	recStart := headerSize + len(blockOffs)*4
	for i, off := range blockOffs {
		binary.LittleEndian.PutUint32(data[headerSize+i*4:], uint32(recStart)+off)
	}

	copy(data[recStart:], packed)

	return idx, nil
}

// compact sorts rules by reversed name and writes them front-coded.  A block
// leader stores the whole reversed name.  Each following record stores only
// the reversed bytes that differ from the previous name, not from the leader.
// Block offsets are relative to the packed bytes.
func (b *Builder) compact() (packed []byte, blockOffs []uint32, count int) {
	raw := b.recs.Bytes()
	sort.Slice(b.offs, func(i, j int) bool {
		left, _ := nameAt(raw, b.offs[i])
		right, _ := nameAt(raw, b.offs[j])
		if cmp := compareReversed(left, right); cmp != 0 {
			return cmp < 0
		}

		return b.offs[i] < b.offs[j]
	})

	var out bytes.Buffer
	var prev []byte
	for i := 0; i < len(b.offs); {
		name, ok := nameAt(raw, b.offs[i])
		if !ok {
			i++

			continue
		}

		j := i + 1
		for j < len(b.offs) {
			next, okNext := nameAt(raw, b.offs[j])
			if !okNext || !bytes.Equal(name, next) {
				break
			}

			j++
		}

		items := groupItems(raw, b.offs[i:j])
		for _, it := range items {
			if count%blockSize == 0 {
				blockOffs = append(blockOffs, uint32(out.Len()))
			}

			writePacked(&out, prev, it, count%blockSize == 0)
			prev = append(prev[:0], it.name...)
			count++
		}

		i = j
	}

	return out.Bytes(), blockOffs, count
}

// item is one merged rule before front-coding.
type item struct {
	name  []byte
	ips   []netip.Addr
	id    uint32
	flags uint8
}

// groupItems merges one domain's raw records.  Network rules keep the earliest
// list id.  Hosts rules keep every distinct address in load order.
func groupItems(raw []byte, group []uint32) (items []item) {
	var (
		allowID   uint32
		blockID   uint32
		haveAllow bool
		haveBlock bool
		hostID    uint32
		haveHost  bool
		hostIPs   []netip.Addr
		name      []byte
	)

	for _, off := range group {
		flags, id, gotName, ips, ok := decodeRecord(raw, off)
		if !ok {
			continue
		}

		name = gotName
		if flags&flagNetwork != 0 {
			if flags&flagAllow != 0 {
				if !haveAllow {
					allowID = id
					haveAllow = true
				}
			} else if !haveBlock {
				blockID = id
				haveBlock = true
			}

			continue
		}

		if !haveHost {
			hostID = id
			haveHost = true
		}

		for _, ip := range ips {
			if !containsAddr(hostIPs, ip) {
				hostIPs = append(hostIPs, ip)
			}
		}
	}

	if len(name) == 0 {
		return nil
	}

	if haveAllow {
		items = append(items, item{name: name, id: allowID, flags: flagAllow | flagNetwork})
	}

	if haveBlock {
		items = append(items, item{name: name, id: blockID, flags: flagNetwork})
	}

	if haveHost {
		// The packed address count is one byte.  More than 255 addresses are
		// split across records so the count cannot wrap and shift the next rule.
		for len(hostIPs) > 0 {
			n := len(hostIPs)
			if n > 255 {
				n = 255
			}

			chunk := hostIPs[:n]
			hostIPs = hostIPs[n:]
			items = append(items, item{name: name, ips: chunk, id: hostID})
		}
	}

	return items
}

// compareReversed orders names by their reversed bytes, so shared suffixes
// sort together.
func compareReversed(a, b []byte) (cmp int) {
	ia := len(a) - 1
	ib := len(b) - 1
	for ia >= 0 && ib >= 0 {
		if a[ia] != b[ib] {
			if a[ia] < b[ib] {
				return -1
			}

			return 1
		}

		ia--
		ib--
	}

	switch {
	case ia < 0 && ib >= 0:
		return -1
	case ib < 0 && ia >= 0:
		return 1
	default:
		return 0
	}
}

// writePacked appends one front-coded record.  leader stores the whole
// reversed name.  Other records store only the reversed bytes that differ
// from the previous name.
func writePacked(buf *bytes.Buffer, prev []byte, it item, leader bool) {
	shared := 0
	if !leader {
		shared = sharedSuffix(prev, it.name)
	}

	var sufLen int
	if leader {
		buf.WriteByte(prefixFull)
		sufLen = len(it.name)
	} else {
		buf.WriteByte(byte(shared))
		sufLen = len(it.name) - shared
	}

	buf.WriteByte(byte(sufLen))
	buf.WriteByte(it.flags)

	var idb [2]byte
	binary.LittleEndian.PutUint16(idb[:], uint16(it.id))
	buf.Write(idb[:])
	buf.WriteByte(byte(len(it.ips)))

	if leader {
		writeReversed(buf, it.name)
	} else {
		writeReversed(buf, it.name[:len(it.name)-shared])
	}

	for _, ip := range it.ips {
		if ip.Is4() {
			buf.WriteByte(4)
			addr := ip.As4()
			buf.Write(addr[:])
		} else {
			buf.WriteByte(16)
			addr := ip.As16()
			buf.Write(addr[:])
		}
	}
}

// sharedSuffix returns how many trailing bytes a and b share.
func sharedSuffix(a, b []byte) (n int) {
	for n < len(a) && n < len(b) && a[len(a)-1-n] == b[len(b)-1-n] {
		n++
	}

	return n
}

// writeReversed writes name last byte first.
func writeReversed(buf *bytes.Buffer, name []byte) {
	for i := len(name) - 1; i >= 0; i-- {
		buf.WriteByte(name[i])
	}
}

// writeRecord appends one raw record to buf.
func writeRecord(buf *bytes.Buffer, name []byte, flags uint8, listID uint32, ips []netip.Addr) {
	buf.WriteByte(byte(len(name)))
	buf.WriteByte(flags)

	var idb [4]byte
	binary.LittleEndian.PutUint32(idb[:], listID)
	buf.Write(idb[:])
	buf.WriteByte(byte(len(ips)))
	buf.Write(name)

	for _, ip := range ips {
		if ip.Is4() {
			buf.WriteByte(4)
			addr := ip.As4()
			buf.Write(addr[:])
		} else {
			buf.WriteByte(16)
			addr := ip.As16()
			buf.Write(addr[:])
		}
	}
}

// decodeRecord reads one record from data at off.
func decodeRecord(
	data []byte,
	off uint32,
) (flags uint8, id uint32, name []byte, ips []netip.Addr, ok bool) {
	if int(off)+recFixed > len(data) {
		return 0, 0, nil, nil, false
	}

	nameLen := int(data[off])
	flags = data[off+1]
	id = binary.LittleEndian.Uint32(data[off+2 : off+6])
	nIP := int(data[off+6])
	nameStart := int(off) + recFixed
	nameEnd := nameStart + nameLen
	if nameEnd > len(data) {
		return 0, 0, nil, nil, false
	}

	name = data[nameStart:nameEnd]
	pos := nameEnd
	ips = make([]netip.Addr, 0, nIP)
	for range nIP {
		if pos >= len(data) {
			return 0, 0, nil, nil, false
		}

		n := int(data[pos])
		pos++
		if (n != 4 && n != 16) || pos+n > len(data) {
			return 0, 0, nil, nil, false
		}

		if n == 4 {
			ips = append(ips, netip.AddrFrom4([4]byte(data[pos:pos+4])))
		} else {
			ips = append(ips, netip.AddrFrom16([16]byte(data[pos:pos+16])))
		}

		pos += n
	}

	return flags, id, name, ips, true
}

// nameAt returns the name stored at off.
func nameAt(data []byte, off uint32) (name []byte, ok bool) {
	_, _, name, _, ok = decodeRecord(data, off)

	return name, ok
}

// containsAddr reports whether ips already contains ip.
func containsAddr(ips []netip.Addr, ip netip.Addr) (ok bool) {
	for _, have := range ips {
		if have == ip {
			return true
		}
	}

	return false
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
