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
	indexVersion uint32 = 2
)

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
	if len(text) == 0 || listID > math.MaxUint32 {
		return false
	}

	if hosts, ip, isHost := parseHostLine(text); isHost {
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

	domain, flags, isDomain := parseDomainLine(text)
	if !isDomain || len(domain) > maxNameLen {
		return false
	}

	b.append(asciiLower(domain), flags|flagNetwork, uint32(listID), nil)

	return true
}

// append writes one record and remembers where it starts.
func (b *Builder) append(name string, flags uint8, listID uint32, ips []netip.Addr) {
	rel := b.recs.Len()
	if uint64(rel) > math.MaxUint32 {
		return
	}

	b.offs = append(b.offs, uint32(rel))
	writeRecord(&b.recs, name, flags, listID, ips)
}

// Build compiles the collected rules.  Duplicate names are merged: stacked
// blocklists repeat the same domains, and keeping each copy is what made the
// process run out of memory.  It returns a nil index when no simple rules were
// collected.
func (b *Builder) Build() (idx *Index, err error) {
	if len(b.offs) == 0 {
		return nil, nil
	}

	packed, offs := b.compact()
	count := len(offs)
	if count == 0 {
		return nil, nil
	}

	size64 := uint64(headerSize) + uint64(count)*4 + uint64(len(packed))
	if size64 > math.MaxUint32 || size64 > uint64(math.MaxInt) {
		return nil, fmt.Errorf("simple-rule index is too large: %d bytes", size64)
	}

	// Drop the unsorted copy before allocating the mapping so both are not
	// live together.
	b.recs = bytes.Buffer{}
	b.offs = nil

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

	recStart := headerSize + count*4
	for i, off := range offs {
		binary.LittleEndian.PutUint32(data[headerSize+i*4:], uint32(recStart)+off)
	}

	copy(data[recStart:], packed)

	return idx, nil
}

// compact sorts rules by name and merges duplicates.  The returned offsets are
// relative to the start of the packed records.
func (b *Builder) compact() (packed []byte, offs []uint32) {
	raw := b.recs.Bytes()
	sort.Slice(b.offs, func(i, j int) bool {
		left, _ := nameAt(raw, b.offs[i])
		right, _ := nameAt(raw, b.offs[j])
		cmp := bytes.Compare(left, right)
		if cmp == 0 {
			return b.offs[i] < b.offs[j]
		}

		return cmp < 0
	})

	var out bytes.Buffer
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

		groupOffs := writeGroup(&out, raw, b.offs[i:j])
		offs = append(offs, groupOffs...)
		i = j
	}

	return out.Bytes(), offs
}

// writeGroup writes the merged records for one domain name.  Network rules
// keep the earliest list id.  Hosts rules keep every distinct address in the
// order they were loaded.
func writeGroup(out *bytes.Buffer, raw []byte, group []uint32) (offs []uint32) {
	var (
		allowID   uint32
		blockID   uint32
		haveAllow bool
		haveBlock bool
		hostID    uint32
		haveHost  bool
		hostIPs   []netip.Addr
		name      string
	)

	for _, off := range group {
		flags, id, gotName, ips, ok := decodeRecord(raw, off)
		if !ok {
			continue
		}

		name = string(gotName)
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

	if name == "" {
		return nil
	}

	if haveAllow {
		offs = append(offs, uint32(out.Len()))
		writeRecord(out, name, flagAllow|flagNetwork, allowID, nil)
	}

	if haveBlock {
		offs = append(offs, uint32(out.Len()))
		writeRecord(out, name, flagNetwork, blockID, nil)
	}

	if haveHost {
		offs = append(offs, uint32(out.Len()))
		writeRecord(out, name, 0, hostID, hostIPs)
	}

	return offs
}

// writeRecord appends one record to buf.
func writeRecord(buf *bytes.Buffer, name string, flags uint8, listID uint32, ips []netip.Addr) {
	buf.WriteByte(byte(len(name)))
	buf.WriteByte(flags)

	var idb [4]byte
	binary.LittleEndian.PutUint32(idb[:], listID)
	buf.Write(idb[:])
	buf.WriteByte(byte(len(ips)))
	buf.WriteString(name)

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
