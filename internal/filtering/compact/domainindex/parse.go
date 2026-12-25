package domainindex

import (
	"bufio"
	"bytes"
	"io"
	"strings"
)

// maxDomainNameLen and maxDomainLabelLen match the limits urlfilter uses when
// it decides that a line is a plain domain hosts rule.
const (
	maxDomainNameLen  = 253
	maxDomainLabelLen = 63
)

// cosmeticMarkers are the urlfilter cosmetic-rule markers.  DNS filtering
// ignores those lines, so they are not indexed and not passed to the engine.
var cosmeticMarkers = []string{
	"##",
	"#@#",
	"#?#",
	"#@?#",
	"#$#",
	"#@$#",
	"#$?#",
	"#@$?#",
	"#%#",
	"#@%#",
	"$$",
	"$@$",
}

// CollectExcluded records simple rule texts from r cancelled by a "$badfilter"
// line.  dst may be nil; a new map is returned when the first target is found.
func CollectExcluded(
	r io.Reader,
	dst map[string]struct{},
) (excluded map[string]struct{}, err error) {
	excluded = dst

	lr := newLineReader(r)
	for {
		var line []byte
		line, err = lr.next()
		if err != nil {
			if err == io.EOF {
				return excluded, nil
			}

			return nil, err
		}

		// Avoid allocating a string for each line.
		if !bytes.Contains(line, []byte("badfilter")) {
			continue
		}

		target, ok := badfilterTarget(string(bytes.TrimSpace(line)))
		if !ok {
			continue
		}

		if excluded == nil {
			excluded = map[string]struct{}{}
		}

		excluded[target] = struct{}{}
	}
}

// lineReader reads lines from a stream without copying the common case.
type lineReader struct {
	br *bufio.Reader

	// buf holds a line longer than the read buffer.
	buf []byte
}

// newLineReader returns a lineReader over r.
func newLineReader(r io.Reader) (lr *lineReader) {
	return &lineReader{br: bufio.NewReaderSize(r, 64<<10)}
}

// next returns the next line without its line ending, or io.EOF.  The returned
// slice is valid only until the next call.
func (lr *lineReader) next() (line []byte, err error) {
	lr.buf = lr.buf[:0]
	for {
		var frag []byte
		frag, err = lr.br.ReadSlice('\n')
		if err == bufio.ErrBufferFull {
			lr.buf = append(lr.buf, frag...)

			continue
		}

		if err != nil && err != io.EOF {
			return nil, err
		}

		if len(lr.buf) > 0 {
			lr.buf = append(lr.buf, frag...)
			line = lr.buf
		} else {
			line = frag
		}

		line = bytes.TrimSuffix(line, []byte{'\n'})
		line = bytes.TrimSuffix(line, []byte{'\r'})

		if len(line) == 0 && err == io.EOF {
			return nil, io.EOF
		}

		return line, nil
	}
}

// badfilterTarget returns the simple rule that line may cancel, which is
// "||domain^", with or without "@@" and "^", for the same pattern with a
// $badfilter modifier.
//
// Other modifiers are not checked, because urlfilter ignores some of them, such
// as $dnstype, when it compares the rules.  Returning a rule that isn't cancelled
// is safe, since it is then left to urlfilter, which decides.
//
// urlfilter rewrites a trailing "/*" to "^" before comparing $badfilter, so
// "||domain/*$badfilter" cancels "||domain^".
func badfilterTarget(line string) (target string, ok bool) {
	pattern, opt, found := strings.Cut(line, "$")
	if !found || !strings.Contains(opt, "badfilter") {
		return "", false
	}

	pattern = strings.TrimSpace(pattern)
	if strings.HasSuffix(pattern, "/*") {
		pattern = pattern[:len(pattern)-len("/*")] + "^"
	}

	if _, isDomain := parseDomain([]byte(pattern)); !isDomain {
		return "", false
	}

	return pattern, true
}

// isSkippable reports whether urlfilter would ignore line for DNS filtering.
func isSkippable(line []byte) (ok bool) {
	// A leading '#' is either a comment or a cosmetic marker.
	return len(line) == 0 || line[0] == '!' || line[0] == '#' || isCosmetic(line)
}

// isCosmetic reports whether line is a cosmetic rule, using urlfilter's marker
// search.  A marker whose first character is preceded by a space is a hosts
// comment, not a cosmetic rule ("0.0.0.0 example.com  ## phishing").  The
// search stops at the first candidate character, which is also what urlfilter
// does.
func isCosmetic(line []byte) (ok bool) {
	return hasCosmeticMarker(line, '#') || hasCosmeticMarker(line, '$')
}

// hasCosmeticMarker reports whether line has a cosmetic marker that starts with
// first.  first is '#' or '$'.
func hasCosmeticMarker(line []byte, first byte) (ok bool) {
	start := bytes.IndexByte(line, first)
	if start < 0 || (start > 0 && line[start-1] == ' ') {
		return false
	}

	rest := line[start:]
	for _, marker := range cosmeticMarkers {
		if len(rest) >= len(marker) && string(rest[:len(marker)]) == marker {
			return true
		}
	}

	return false
}

// domainRule is a parsed network rule without modifiers.
type domainRule struct {
	// domain is the text between the markers.  It only contains characters
	// allowed by isURLFilterPrefixChar, in any case.
	domain []byte

	// allow is true for exception rules.
	allow bool

	// open is true for rules without the trailing '^', "||domain".  These match
	// when domain is found at the start of any label, whatever follows it.
	open bool
}

// parseDomain parses "||domain^", "||domain", and their "@@" variants.
func parseDomain(line []byte) (r domainRule, ok bool) {
	r.domain, r.allow = bytes.CutPrefix(line, []byte("@@"))
	r.domain, ok = bytes.CutPrefix(r.domain, []byte("||"))
	if !ok {
		return domainRule{}, false
	}

	var closed bool
	r.domain, closed = bytes.CutSuffix(r.domain, []byte("^"))
	r.open = !closed
	if len(r.domain) == 0 {
		return domainRule{}, false
	}

	for _, c := range r.domain {
		if !isURLFilterPrefixChar(asciiLowerByte(c)) {
			return domainRule{}, false
		}
	}

	return r, true
}

// asciiLowerByte returns c in lowercase if it is an ASCII letter.
func asciiLowerByte(c byte) (lower byte) {
	if c >= 'A' && c <= 'Z' {
		return c + 'a' - 'A'
	}

	return c
}

// splitHosts splits a hosts-file line into the address and the names without
// the comment, the way urlfilter does.  If the line only has a single field,
// names is empty.
func splitHosts(line []byte) (addr, names []byte) {
	if i := bytes.IndexByte(line, '#'); i > 0 {
		line = line[:i-1]
	}

	return splitSpace(line)
}

// splitSpace returns the first field of s and the rest of it without leading
// spaces.  Fields are separated with spaces and tabs.
func splitSpace(s []byte) (field, rest []byte) {
	s = bytes.TrimLeft(s, " \t")
	i := bytes.IndexAny(s, " \t")
	if i < 0 {
		return s, nil
	}

	return s[:i], bytes.TrimLeft(s[i:], " \t")
}

// isDomainName reports whether name is a domain urlfilter accepts as a bare
// hosts rule.  The label rules follow that parser so a line is indexed only
// when urlfilter would also treat it as an exact hosts rule.
func isDomainName(name []byte) (ok bool) {
	if len(name) == 0 || len(name) > maxDomainNameLen {
		return false
	}

	if name[0] == '.' || name[len(name)-1] == '.' {
		return false
	}

	for {
		i := bytes.IndexByte(name, '.')
		if i < 0 {
			return isDomainLabel(name, true)
		}

		if !isDomainLabel(name[:i], false) {
			return false
		}

		name = name[i+1:]
	}
}

func isDomainLabel(label []byte, tld bool) (ok bool) {
	if len(label) == 0 || len(label) > maxDomainLabelLen {
		return false
	}

	if bytes.HasPrefix(label, []byte("xn--")) && len(label) < 8 {
		return false
	}

	for i, c := range label {
		letter := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
		digit := c >= '0' && c <= '9'
		if letter || digit {
			continue
		}

		if c != '-' || i == 0 || i == len(label)-1 {
			return false
		}
	}

	if !tld {
		return true
	}

	if len(label) < 2 {
		return false
	}

	start := label[0]
	end := label[len(label)-1]
	startLetter := (start >= 'a' && start <= 'z') || (start >= 'A' && start <= 'Z')
	endLetter := (end >= 'a' && end <= 'z') || (end >= 'A' && end <= 'Z')

	return startLetter && endLetter
}
