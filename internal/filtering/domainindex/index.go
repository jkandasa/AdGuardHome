// Package domainindex is a compact index for plain "||domain^" rules and
// hosts-file lines.
package domainindex

import (
	"bytes"
	"encoding/binary"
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

	// count is the number of stored rules after duplicate names are merged.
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
	if idx == nil || idx.count == 0 || host == "" {
		return Rule{}, false
	}

	stem, ok := domainStem(asciiLower(host))
	if !ok {
		return Rule{}, false
	}

	for name := stem; name != ""; {
		if rule, hit := idx.networkRule(name, allow); hit {
			return rule, true
		}

		dot := strings.IndexByte(name, '.')
		if dot < 0 {
			break
		}

		name = name[dot+1:]
	}

	return Rule{}, false
}

// networkRule returns the "||domain^" or "@@||domain^" rule stored for name.
func (idx *Index) networkRule(name string, allow bool) (rule Rule, ok bool) {
	var (
		found bool
		id    uint32
	)

	idx.visit(name, func(flags uint8, list uint32, _ []netip.Addr) bool {
		if flags&flagNetwork == 0 || (flags&flagAllow != 0) != allow {
			return true
		}

		found = true
		id = list

		return false
	})
	if !found {
		return Rule{}, false
	}

	text := "||" + name + "^"
	if allow {
		text = "@@||" + name + "^"
	}

	return Rule{
		Text:   text,
		ListID: rules.ListID(id),
	}, true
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
	if idx == nil || idx.count == 0 || host == "" {
		return nil
	}

	idx.visit(host, func(flags uint8, id uint32, ips []netip.Addr) bool {
		if flags&flagNetwork != 0 {
			return true
		}

		for _, ip := range ips {
			hosts = append(hosts, Host{
				Text:   ip.String() + " " + host,
				IP:     ip,
				ListID: rules.ListID(id),
			})
		}

		return true
	})

	return hosts
}

// visit calls fn for every record whose domain is name.  fn returning false
// stops the walk.  Names are stored reversed.  Lookup binary-searches block
// leaders, steps back one block, and scans that block and the next, stopping
// once a reconstructed name sorts after the key.  Non-leaders store the
// reversed bytes that differ from the previous name.
func (idx *Index) visit(name string, fn func(flags uint8, id uint32, ips []netip.Addr) bool) {
	if idx == nil || idx.count == 0 || len(name) == 0 || len(name) > maxNameLen {
		return
	}

	var key [maxNameLen]byte
	for i := 0; i < len(name); i++ {
		key[len(name)-1-i] = name[i]
	}

	block := idx.findBlock(key[:len(name)])
	idx.scanBlocks(block, key[:len(name)], fn)
}

// nBlocks returns the number of front-coded blocks.
func (idx *Index) nBlocks() (n int) {
	n = (int(idx.count) + blockSize - 1) / blockSize
	if n < 1 {
		return 0
	}

	return n
}

// blockPos returns the absolute offset of block b's first record.
func (idx *Index) blockPos(b int) (pos int) {
	off := headerSize + b*4

	return int(binary.LittleEndian.Uint32(idx.data[off : off+4]))
}

// findBlock returns the first block that can contain key.  key is the reversed
// domain.
func (idx *Index) findBlock(key []byte) (block int) {
	nBlocks := idx.nBlocks()
	lo, hi := 0, nBlocks
	for lo < hi {
		mid := (lo + hi) / 2
		rev, ok := idx.leader(mid)
		if !ok || bytes.Compare(rev, key) < 0 {
			lo = mid + 1

			continue
		}

		hi = mid
	}

	if lo > 0 {
		lo--
	}

	return lo
}

// leader returns the reversed name of a block leader.
func (idx *Index) leader(block int) (rev []byte, ok bool) {
	pos := idx.blockPos(block)
	if pos < 0 || pos+packedFixed > len(idx.data) || idx.data[pos] != prefixFull {
		return nil, false
	}

	sufLen := int(idx.data[pos+1])
	start := pos + packedFixed
	if start+sufLen > len(idx.data) {
		return nil, false
	}

	return idx.data[start : start+sufLen], true
}

// scanBlocks walks block and the following block until names pass key.
func (idx *Index) scanBlocks(
	block int,
	key []byte,
	fn func(flags uint8, id uint32, ips []netip.Addr) bool,
) {
	nBlocks := idx.nBlocks()
	var rev [maxNameLen]byte
	revLen := 0
	pos := idx.blockPos(block)
	endBlock := block + 2
	if endBlock > nBlocks {
		endBlock = nBlocks
	}

	end := len(idx.data)
	if endBlock < nBlocks {
		end = idx.blockPos(endBlock)
	}

	for pos+packedFixed <= end && pos+packedFixed <= len(idx.data) {
		prefix := idx.data[pos]
		sufLen := int(idx.data[pos+1])
		flags := idx.data[pos+2]
		id := uint32(binary.LittleEndian.Uint16(idx.data[pos+3 : pos+5]))
		nIP := int(idx.data[pos+5])
		sufStart := pos + packedFixed
		sufEnd := sufStart + sufLen
		if sufEnd > len(idx.data) {
			return
		}

		suf := idx.data[sufStart:sufEnd]
		if prefix == prefixFull {
			if sufLen > len(rev) {
				return
			}

			copy(rev[:sufLen], suf)
			revLen = sufLen
		} else {
			n := int(prefix) + sufLen
			if int(prefix) > revLen || n > len(rev) {
				return
			}

			copy(rev[prefix:n], suf)
			revLen = n
		}

		ipPos := sufEnd
		var stack [8]netip.Addr
		ips := stack[:0]
		if nIP > len(stack) {
			ips = make([]netip.Addr, 0, nIP)
		}

		for range nIP {
			if ipPos >= len(idx.data) {
				return
			}

			n := int(idx.data[ipPos])
			ipPos++
			if (n != 4 && n != 16) || ipPos+n > len(idx.data) {
				return
			}

			if n == 4 {
				ips = append(ips, netip.AddrFrom4([4]byte(idx.data[ipPos:ipPos+4])))
			} else {
				ips = append(ips, netip.AddrFrom16([16]byte(idx.data[ipPos:ipPos+16])))
			}

			ipPos += n
		}

		cmp := bytes.Compare(rev[:revLen], key)
		if cmp > 0 {
			return
		}

		if cmp == 0 && !fn(flags, id, ips) {
			return
		}

		pos = ipPos
		if pos >= end {
			return
		}
	}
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
