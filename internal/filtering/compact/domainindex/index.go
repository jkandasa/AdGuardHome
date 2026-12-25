// Package domainindex is a compact index for plain "||domain^" and "||domain"
// rules and hosts-file lines.
package domainindex

import (
	"bytes"
	"encoding/binary"
	"iter"
	"net/netip"
	"sort"
	"strings"

	"github.com/AdguardTeam/urlfilter/rules"
)

// blockOffLen is the length of an item of the block table.
const blockOffLen = 4

// Index is a read-only domain index.  A nil *Index contains no rules and is
// safe to query.  Close releases the underlying memory.
type Index struct {
	// mapping contains the blocks and the block table.  It is nil after Close.
	mapping *mapping

	// tablePos is the position of the block table.
	tablePos int

	// blocks is the number of blocks.
	blocks int

	// count is the number of stored rules after duplicates are removed.
	count int

	// hasOpen shows for each class if there are "||domain" rules.
	hasOpen [classHosts]bool
}

// Rule is one simple "||domain^" or "||domain" rule, possibly with "@@".
type Rule struct {
	// Text is the rule text, copied out of the index.
	Text string

	// ListID is the filter list that contributed the rule.
	ListID rules.ListID
}

// Host is one hosts-file rule for a single hostname.
type Host struct {
	// Text is the rule text, rebuilt from the address and the name.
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

	return idx.count
}

// Size returns the size of the index in bytes.
func (idx *Index) Size() (n int) {
	if idx == nil || idx.mapping == nil {
		return 0
	}

	return len(idx.mapping.data)
}

// IsFileBacked reports whether the index is a mapped file, in which case the OS
// can reclaim its memory when needed.
func (idx *Index) IsFileBacked() (ok bool) {
	return idx != nil && idx.mapping != nil && idx.mapping.kind == mappingFile
}

// Close releases the index memory.  It is safe to call on a nil index and more
// than once.
func (idx *Index) Close() (err error) {
	if idx == nil || idx.mapping == nil {
		return nil
	}

	m := idx.mapping
	idx.mapping = nil
	idx.count = 0

	return m.Close()
}

// MatchDomain returns the most specific simple domain rule of the requested
// class.  allow selects exception rules ("@@||domain^") when true and blocking
// rules ("||domain^") when false.  host may be mixed case; matching is
// case-insensitive.
//
// The match is urlfilter's "||domain^" pattern: an optional prefix of
// [a-z0-9-_.] ending in a dot, the domain, then the end of the name or one
// separator.  A separator is any character other than a space, a letter, a
// digit, or ".", "%", "_", "-".  "||domain" is the same, except that anything
// may follow the domain.
func (idx *Index) MatchDomain(host string, allow bool) (rule Rule, ok bool) {
	if idx == nil || idx.count == 0 || host == "" {
		return Rule{}, false
	}

	host = asciiLower(host)
	stem, ok := domainStem(host)
	if ok {
		for name := range labelStarts(stem) {
			rule, ok = idx.networkRule(name, allow)
			if ok {
				return rule, true
			}
		}
	}

	want := classBlock
	if allow {
		want = classAllow
	}

	if !idx.hasOpen[want] {
		return Rule{}, false
	}

	for name := range labelStarts(host[:prefixCharsLen(host)]) {
		rule, ok = idx.openRule(name, want)
		if ok {
			return rule, true
		}
	}

	return Rule{}, false
}

// labelStarts returns the parts of stem in which the domain of a rule may start,
// beginning with stem itself.
func labelStarts(stem string) (seq iter.Seq[string]) {
	return func(yield func(string) bool) {
		for name := stem; name != ""; {
			// A subdomain prefix must have something before its dot.
			if len(stem)-len(name) != 1 && !yield(name) {
				return
			}

			_, name, _ = strings.Cut(name, ".")
		}
	}
}

// openRule returns the longest "||domain" rule of the given class with a domain
// that name starts with.
func (idx *Index) openRule(name string, want class) (rule Rule, ok bool) {
	// Stored names are never longer than maxNameLen, so ignore the rest.
	var keyBuf, prevBuf [maxNameLen]byte
	keyBuf[0] = openMark
	key := keyBuf[:1+copy(keyBuf[1:], name)]

	// Any stored prefix of key is also a prefix of the last stored name that is
	// not greater than key.  So, look that name up, and shorten key to what they
	// have in common until it is the name itself.
	for len(key) > 1 {
		prev := idx.floor(key, prevBuf[:0])
		n := commonPrefix(prev, key)
		if n < len(prev) {
			key = key[:n]

			continue
		} else if n <= 1 {
			break
		}

		key = key[:n]
		idx.visitKey(key, func(r *record) (cont bool) {
			if r.class == want {
				ok = true
				rule = newRule(string(key[1:]), want, "", r.id)
			}

			return r.class < want
		})
		if ok {
			return rule, true
		}

		// The rule is of the other class, so look for a shorter one.
		key = key[:n-1]
	}

	return Rule{}, false
}

// floor appends the last stored name that is not greater than key to buf.  It
// appends nothing if there isn't one.
func (idx *Index) floor(key, buf []byte) (name []byte) {
	block := sort.Search(idx.blocks, func(i int) (ok bool) {
		return bytes.Compare(idx.leader(i), key) > 0
	}) - 1
	if block < 0 {
		return buf
	}

	name = buf
	for r := range idx.records(block) {
		if bytes.Compare(r.key(), key) > 0 {
			break
		}

		name = append(buf, r.key()...)
	}

	return name
}

// newRule returns a rule for name.  suffix is the end of the rule text.
func newRule(name string, c class, suffix string, id uint64) (r Rule) {
	prefix := "||"
	if c == classAllow {
		prefix = "@@||"
	}

	return Rule{
		Text:   prefix + name + suffix,
		ListID: rules.ListID(id),
	}
}

// networkRule returns the "||domain^" or "@@||domain^" rule stored for name.
func (idx *Index) networkRule(name string, allow bool) (rule Rule, ok bool) {
	want := classBlock
	if allow {
		want = classAllow
	}

	idx.visit(name, func(r *record) (cont bool) {
		if r.class == want {
			ok = true
			rule = newRule(name, want, "^", r.id)
		}

		// Records are sorted by class.
		return r.class < want
	})

	return rule, ok
}

// domainStem returns the leading slice of host that can participate in a
// "||domain^" match.  The slice contains only [a-z0-9-_.].  It stops before a
// separator, which still counts as a match, and rejects a character that is
// neither (for example "%"), because that character makes the urlfilter
// pattern fail.
func domainStem(host string) (stem string, ok bool) {
	i := prefixCharsLen(host)
	if i == len(host) {
		return host, host != ""
	}

	if i > 0 && isURLFilterSeparator(host[i]) {
		return host[:i], true
	}

	return "", false
}

// prefixCharsLen returns the number of leading characters of host that may appear
// in the domain of a rule or before it.
func prefixCharsLen(host string) (n int) {
	for n < len(host) && isURLFilterPrefixChar(host[n]) {
		n++
	}

	return n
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

	idx.visit(host, func(r *record) (cont bool) {
		if r.class == classHosts {
			hosts = append(hosts, Host{
				Text:   r.ip.String() + " " + host,
				IP:     r.ip,
				ListID: rules.ListID(r.id),
			})
		}

		return true
	})

	return hosts
}

// visit calls fn for every record with the given name until it returns false.
// The record is only valid during the call.
func (idx *Index) visit(name string, fn func(r *record) (cont bool)) {
	if len(name) > maxNameLen {
		return
	}

	var keyBuf [maxNameLen]byte
	key := keyBuf[:len(name)]
	for i := range len(name) {
		key[len(name)-1-i] = name[i]
	}

	idx.visitKey(key, fn)
}

// visitKey is like visit, but uses the stored form of the name.
func (idx *Index) visitKey(key []byte, fn func(r *record) (cont bool)) {
	// Records with the same name may start in the block before the first one
	// that has a leader not less than key, and may take any number of blocks.
	block := sort.Search(idx.blocks, func(i int) (ok bool) {
		return bytes.Compare(idx.leader(i), key) >= 0
	})
	for r := range idx.records(max(block-1, 0)) {
		c := bytes.Compare(r.key(), key)
		if c > 0 || (c == 0 && !fn(r)) {
			return
		}
	}
}

// records returns the records from the start of block to the end of the index.
// The record is reused between the iterations.
func (idx *Index) records(block int) (seq iter.Seq[*record]) {
	return func(yield func(*record) bool) {
		data := idx.mapping.data[:idx.tablePos]
		r := &record{}
		for pos := idx.blockPos(block); pos < len(data); {
			n := r.decode(data[pos:])
			if n == 0 || !yield(r) {
				return
			}

			pos += n
		}
	}
}

// blockPos returns the position of a block.
func (idx *Index) blockPos(block int) (pos int) {
	return int(binary.LittleEndian.Uint32(idx.mapping.data[idx.tablePos+block*blockOffLen:]))
}

// leader returns the reversed name of the first record of a block.  That record
// always has a list ID and a complete name.
func (idx *Index) leader(block int) (name []byte) {
	data := idx.mapping.data[idx.blockPos(block):idx.tablePos]
	_, idLen := binary.Uvarint(data[recordFixedLen:])
	start := recordFixedLen + idLen

	return data[start : start+int(data[2])]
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
