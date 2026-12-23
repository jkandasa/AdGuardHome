// Package domainindex is a compact index for plain "||domain^" rules and
// hosts-file lines.
package domainindex

import (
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
	start, end := idx.span(name)
	for i := start; i < end; i++ {
		flags, id, _, _, valid := decodeRecord(idx.data, idx.offset(i))
		if !valid || flags&flagNetwork == 0 || (flags&flagAllow != 0) != allow {
			continue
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

	return Rule{}, false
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

	start, end := idx.span(host)
	for i := start; i < end; i++ {
		flags, id, name, ips, valid := decodeRecord(idx.data, idx.offset(i))
		if !valid || flags&flagNetwork != 0 {
			continue
		}

		for _, ip := range ips {
			hosts = append(hosts, Host{
				Text:   ip.String() + " " + string(name),
				IP:     ip,
				ListID: rules.ListID(id),
			})
		}
	}

	return hosts
}

// span returns the offset-table range of records whose name equals name.
func (idx *Index) span(name string) (start, end int) {
	count := int(idx.count)
	lo, hi := 0, count
	for lo < hi {
		mid := (lo + hi) / 2
		got, ok := nameAt(idx.data, idx.offset(mid))
		if !ok || bytesCompare(got, name) < 0 {
			lo = mid + 1

			continue
		}

		hi = mid
	}

	start = lo
	for end = start; end < count; end++ {
		got, ok := nameAt(idx.data, idx.offset(end))
		if !ok || bytesCompare(got, name) != 0 {
			break
		}
	}

	return start, end
}

// offset returns the absolute file offset of record i.
func (idx *Index) offset(i int) (off uint32) {
	pos := headerSize + i*4

	return binary.LittleEndian.Uint32(idx.data[pos : pos+4])
}

// bytesCompare compares name with a string without allocating.
func bytesCompare(name []byte, host string) (cmp int) {
	n := len(name)
	if len(host) < n {
		n = len(host)
	}

	for i := range n {
		if name[i] == host[i] {
			continue
		}

		if name[i] < host[i] {
			return -1
		}

		return 1
	}

	switch {
	case len(name) < len(host):
		return -1
	case len(name) > len(host):
		return 1
	default:
		return 0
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
