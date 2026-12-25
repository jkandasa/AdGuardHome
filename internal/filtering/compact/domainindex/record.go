package domainindex

import (
	"encoding/binary"
	"net/netip"
)

// class is the kind of a stored rule.  The numeric order is the order in which
// rules with the same name are stored.
type class uint8

// Rule classes.
const (
	classAllow class = iota
	classBlock
	classHosts
)

// Tag byte layout.  The two lowest bits are the class.
const (
	tagClassMask byte = 0b0000_0011

	// tagSameList means that the list ID is equal to that of the previous
	// record and is not stored.
	tagSameList byte = 0b0000_0100

	// tagIPv4 and tagIPv6 mean that an address follows the name.  A hosts
	// record with neither has the address 0.0.0.0, which is what nearly every
	// blocklist uses.
	tagIPv4 byte = 0b0000_1000
	tagIPv6 byte = 0b0001_0000
)

const (
	// maxNameLen is the longest name stored in the index.  Rules with longer
	// names stay on the urlfilter engine.
	maxNameLen = 255

	// recordFixedLen is the length of the tag, the shared-prefix length, and
	// the suffix length.
	recordFixedLen = 3

	// maxRecordLen is the longest possible encoded record.
	maxRecordLen = recordFixedLen + binary.MaxVarintLen64 + maxNameLen + 16
)

// openMark is the first byte of the names of "||domain" rules, which are not
// reversed, because they are searched by prefix.  No other stored name starts
// with it, so these rules are sorted after all other ones.
const openMark = 0xff

// record is one rule.  Names are kept reversed, so that names with a common
// domain suffix sort next to each other and share a prefix.  See [openMark] for
// the exception.
//
// The encoded form is:
//
//	tag | shared | len(suffix) | [list ID, uvarint] | suffix | [address]
//
// where shared is the number of leading bytes of the reversed name taken from
// the previous record.  Both the sorted runs and the index use this form.
type record struct {
	ip    netip.Addr
	id    uint64
	n     int
	class class
	name  [maxNameLen]byte
}

// key returns the name in its stored form.  It is only valid until r changes.
func (r *record) key() (name []byte) {
	return r.name[:r.n]
}

// appendRecord appends the encoded form of cur to dst.  prev is the preceding
// record, or nil if cur must be decodable on its own.
func appendRecord(dst []byte, prev, cur *record) (res []byte) {
	tag := byte(cur.class)
	shared := 0
	if prev != nil {
		shared = commonPrefix(prev.key(), cur.key())
		if prev.id == cur.id {
			tag |= tagSameList
		}
	}

	if cur.class == classHosts && cur.ip != netip.IPv4Unspecified() {
		if cur.ip.Is4() {
			tag |= tagIPv4
		} else {
			tag |= tagIPv6
		}
	}

	// #nosec G115 -- Names are never longer than maxNameLen.
	dst = append(dst, tag, byte(shared), byte(cur.n-shared))
	if tag&tagSameList == 0 {
		dst = binary.AppendUvarint(dst, cur.id)
	}

	dst = append(dst, cur.name[shared:cur.n]...)

	switch {
	case tag&tagIPv4 != 0:
		ip := cur.ip.As4()
		dst = append(dst, ip[:]...)
	case tag&tagIPv6 != 0:
		ip := cur.ip.As16()
		dst = append(dst, ip[:]...)
	}

	return dst
}

// decode replaces r, which must contain the preceding record, with the record
// at the start of data.  It returns the encoded length, or zero if data is not
// a valid record.
func (r *record) decode(data []byte) (n int) {
	if len(data) < recordFixedLen {
		return 0
	}

	tag, shared, sufLen := data[0], int(data[1]), int(data[2])
	n = recordFixedLen
	if tag&tagSameList == 0 {
		id, idLen := binary.Uvarint(data[n:])
		if idLen <= 0 {
			return 0
		}

		r.id = id
		n += idLen
	}

	ipLen := 0
	if tag&tagIPv4 != 0 {
		ipLen = 4
	} else if tag&tagIPv6 != 0 {
		ipLen = 16
	}

	if shared > r.n || shared+sufLen > maxNameLen || n+sufLen+ipLen > len(data) {
		return 0
	}

	r.class = class(tag & tagClassMask)
	r.n = shared + copy(r.name[shared:], data[n:n+sufLen])
	n += sufLen

	switch {
	case ipLen == 4:
		r.ip = netip.AddrFrom4([4]byte(data[n : n+4]))
	case ipLen == 16:
		r.ip = netip.AddrFrom16([16]byte(data[n : n+16]))
	case r.class == classHosts:
		r.ip = netip.IPv4Unspecified()
	default:
		r.ip = netip.Addr{}
	}

	return n + ipLen
}

// commonPrefix returns the length of the common prefix of a and b.
func commonPrefix(a, b []byte) (n int) {
	l := min(len(a), len(b))
	for n < l && a[n] == b[n] {
		n++
	}

	return n
}
