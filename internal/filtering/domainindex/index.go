// Package domainindex is a compact index for plain "||domain^" rules and
// hosts-file lines.
package domainindex

import (
	"encoding/binary"
	"hash/maphash"
	"net/netip"
	"strings"

	"github.com/AdguardTeam/urlfilter/rules"
)

// Index is a read-only domain index.  A nil *Index contains no rules and is
// safe to query.  Close releases the underlying mapping.
type Index struct {
	// data is the whole index.  It is either an anonymous mapping or, if that
	// was not available, a single heap slice with no interior pointers.
	data []byte

	// seed hashes domain names into slots.  It is process-local; the index is
	// rebuilt whenever filters are loaded.
	seed maphash.Seed

	// slots is the number of hash slots.  It is a power of two.
	slots uint32

	// count is the number of stored rules.
	count uint32

	// heap is true when data is a Go slice rather than a mapping.
	heap bool
}

// Rule is one simple "||domain^" or "@@||domain^" rule.
type Rule struct {
	// Text is the rule text, copied out of the index.
	Text string

	// ListID is the filter list that contributed the rule.
	ListID rules.ListID
}

// Host is one hosts-file rule for a single hostname.
type Host struct {
	// Text is the original rule line, copied out of the index.
	Text string

	// IP is the address from that line.
	IP netip.Addr

	// ListID is the filter list that contributed the rule.
	ListID rules.ListID
}

// Len returns the number of stored rules.  A nil index has length zero.
func (idx *Index) Len() (n int) {
	if idx == nil {
		return 0
	}

	return int(idx.count)
}

// Close releases the index memory.  It is safe to call on a nil index and more
// than once.
func (idx *Index) Close() (err error) {
	if idx == nil || len(idx.data) == 0 {
		return nil
	}

	data := idx.data
	idx.data = nil
	idx.slots = 0
	idx.count = 0
	if idx.heap {
		return nil
	}

	return mmapFree(data)
}

// MatchDomain returns the most specific simple domain rule of the requested
// class.  allow selects exception rules ("@@||domain^") when true and blocking
// rules ("||domain^") when false.  host may be mixed case; matching is
// case-insensitive.
//
// The match is urlfilter's "||domain^" pattern: an optional prefix of
// [a-z0-9-_.] ending in a dot, the domain, then the end of the name or one
// separator.  A separator is any character other than a space, a letter, a
// digit, or ".", "%", "_", "-".
func (idx *Index) MatchDomain(host string, allow bool) (rule Rule, ok bool) {
	if idx == nil || idx.slots == 0 || host == "" {
		return Rule{}, false
	}

	stem, ok := domainStem(asciiLower(host))
	if !ok {
		return Rule{}, false
	}

	var (
		bestOff uint32
		bestLen int
		found   bool
	)

	for name := stem; name != ""; {
		if off, hit := idx.chain(name); hit {
			for off != 0 {
				flags, _, next, valid := idx.recordHead(off)
				if !valid {
					break
				}

				if flags&flagNetwork != 0 && (flags&flagAllow != 0) == allow {
					if !found || len(name) > bestLen || (len(name) == bestLen && off < bestOff) {
						bestOff = off
						bestLen = len(name)
						found = true
					}
				}

				off = next
			}
		}

		dot := strings.IndexByte(name, '.')
		if dot < 0 {
			break
		}

		name = name[dot+1:]
	}

	if !found {
		return Rule{}, false
	}

	return idx.ruleAt(bestOff), true
}

// domainStem returns the leading slice of host that can participate in a
// "||domain^" match.  The slice contains only [a-z0-9-_.].  It stops before a
// separator, which still counts as a match, and rejects a character that is
// neither (for example "%"), because that character makes the urlfilter
// pattern fail.
func domainStem(host string) (stem string, ok bool) {
	i := 0
	for i < len(host) && isURLFilterPrefixChar(host[i]) {
		i++
	}

	if i == len(host) {
		return host, host != ""
	}

	if i > 0 && isURLFilterSeparator(host[i]) {
		return host[:i], true
	}

	return "", false
}

// isURLFilterPrefixChar reports whether c may appear in the optional subdomain
// prefix of a "||domain^" rule.
func isURLFilterPrefixChar(c byte) (ok bool) {
	return (c >= 'a' && c <= 'z') ||
		(c >= '0' && c <= '9') ||
		c == '-' ||
		c == '_' ||
		c == '.'
}

// isURLFilterSeparator reports whether c is urlfilter's "^" separator.
func isURLFilterSeparator(c byte) (ok bool) {
	switch {
	case c == ' ' || c == '.' || c == '%' || c == '_' || c == '-':
		return false
	case (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9'):
		return false
	default:
		return true
	}
}

// MatchHosts returns hosts-file rules whose hostname is exactly host, in the
// order they were loaded.  The match is case-sensitive, which is how urlfilter
// compares hosts-file names.  Subdomains do not match.
func (idx *Index) MatchHosts(host string) (hosts []Host) {
	if idx == nil || idx.slots == 0 || host == "" {
		return nil
	}

	off, ok := idx.chain(host)
	if !ok {
		return nil
	}

	for off != 0 {
		flags, id, next, valid := idx.recordHead(off)
		if !valid {
			break
		}

		if flags&flagNetwork == 0 {
			text, ip, okText := idx.hostTail(off, flags)
			if okText {
				hosts = append(hosts, Host{
					Text:   text,
					IP:     ip,
					ListID: id,
				})
			}
		}

		off = next
	}

	return hosts
}

// chain returns the first record of name, probing the open-addressed table.
func (idx *Index) chain(name string) (off uint32, ok bool) {
	hash := maphash.String(idx.seed, name)
	mask := idx.slots - 1
	slot := uint32(hash & uint64(mask))

	for range idx.slots {
		slotOff := headerSize + slot*slotSize
		stored, has := idx.u64(slotOff)
		recOff, hasOff := idx.u32(slotOff + 8)
		if !has || !hasOff || recOff == 0 {
			return 0, false
		}

		if stored == hash && idx.nameIs(recOff, name) {
			return recOff, true
		}

		slot = (slot + 1) & mask
	}

	return 0, false
}

// ruleAt decodes a domain rule.  off must point at a valid record.
func (idx *Index) ruleAt(off uint32) (rule Rule) {
	_, id, _, _ := idx.recordHead(off)
	text, _, _ := idx.hostTail(off, 0)

	return Rule{
		Text:   text,
		ListID: id,
	}
}

// recordHead reads the fixed prefix of the record at off.
func (idx *Index) recordHead(off uint32) (flags uint8, id rules.ListID, next uint32, ok bool) {
	next, ok = idx.u32(off)
	if !ok || int(off)+recPrefix > len(idx.data) {
		return 0, 0, 0, false
	}

	flags = idx.data[off+4]
	id = rules.ListID(binary.LittleEndian.Uint64(idx.data[off+5 : off+13]))

	return flags, id, next, true
}

// nameIs reports whether the record at off stores name.
func (idx *Index) nameIs(off uint32, name string) (ok bool) {
	nameBytes, ok := idx.nameBytes(off)
	if !ok || len(nameBytes) != len(name) {
		return false
	}

	for i := range nameBytes {
		if nameBytes[i] != name[i] {
			return false
		}
	}

	return true
}

// nameBytes returns the name stored in the record without copying.
func (idx *Index) nameBytes(off uint32) (name []byte, ok bool) {
	nameLenOff := off + 13
	nameLen, ok := idx.u16(nameLenOff)
	if !ok {
		return nil, false
	}

	start := nameLenOff + 2
	end := start + uint32(nameLen)
	if !idx.inRange(start, end) {
		return nil, false
	}

	return idx.data[start:end], true
}

// hostTail reads the text and, when flags request it, the IP after the name.
// flags may be zero when the caller only needs the text; the IP is then the
// zero address.
func (idx *Index) hostTail(off uint32, flags uint8) (text string, ip netip.Addr, ok bool) {
	name, ok := idx.nameBytes(off)
	if !ok {
		return "", netip.Addr{}, false
	}

	pos := off + 15 + uint32(len(name))
	if flags&flagHas4 != 0 {
		if !idx.inRange(pos, pos+4) {
			return "", netip.Addr{}, false
		}

		ip = netip.AddrFrom4([4]byte(idx.data[pos : pos+4]))
		pos += 4
	} else if flags&flagHas6 != 0 {
		if !idx.inRange(pos, pos+16) {
			return "", netip.Addr{}, false
		}

		ip = netip.AddrFrom16([16]byte(idx.data[pos : pos+16]))
		pos += 16
	}

	textLen, ok := idx.u16(pos)
	if !ok {
		return "", netip.Addr{}, false
	}

	start := pos + 2
	end := start + uint32(textLen)
	if !idx.inRange(start, end) {
		return "", netip.Addr{}, false
	}

	return string(idx.data[start:end]), ip, true
}

func (idx *Index) u16(off uint32) (v uint16, ok bool) {
	if !idx.inRange(off, off+2) {
		return 0, false
	}

	return binary.LittleEndian.Uint16(idx.data[off : off+2]), true
}

func (idx *Index) u32(off uint32) (v uint32, ok bool) {
	if !idx.inRange(off, off+4) {
		return 0, false
	}

	return binary.LittleEndian.Uint32(idx.data[off : off+4]), true
}

func (idx *Index) u64(off uint32) (v uint64, ok bool) {
	if !idx.inRange(off, off+8) {
		return 0, false
	}

	return binary.LittleEndian.Uint64(idx.data[off : off+8]), true
}

func (idx *Index) inRange(start, end uint32) (ok bool) {
	return start <= end && int(end) <= len(idx.data)
}

// asciiLower returns host in ASCII lowercase.  It allocates only when host
// contains an uppercase letter.  Non-ASCII bytes are left unchanged, matching
// a case-sensitive comparison for those bytes.
func asciiLower(host string) (lower string) {
	for i := range len(host) {
		if host[i] >= 'A' && host[i] <= 'Z' {
			buf := []byte(host)
			for j := i; j < len(buf); j++ {
				if buf[j] >= 'A' && buf[j] <= 'Z' {
					buf[j] += 'a' - 'A'
				}
			}

			return string(buf)
		}
	}

	return host
}
