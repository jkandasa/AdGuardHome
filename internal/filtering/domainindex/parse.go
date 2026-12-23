package domainindex

import (
	"bytes"
	"net/netip"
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

// CollectExcluded records simple rule texts cancelled by a "$badfilter" line.
// dst may be nil; a new map is returned when the first target is found.
func CollectExcluded(data []byte, dst map[string]struct{}) (excluded map[string]struct{}) {
	excluded = dst

	for len(data) > 0 {
		var line []byte
		line, data = bytesCut(data)
		text := string(trimASCII(line))
		target, ok := badfilterTarget(text)
		if !ok {
			continue
		}

		if excluded == nil {
			excluded = map[string]struct{}{}
		}

		excluded[target] = struct{}{}
	}

	return excluded
}

// badfilterTarget returns the simple rule cancelled by line.  Only a plain
// "||domain^$badfilter" or "@@||domain^$badfilter" cancels an indexed rule.
// A badfilter with other modifiers does not, because it does not match a rule
// that has no modifiers.
//
// urlfilter rewrites a trailing "/*" to "^" before comparing $badfilter, so
// "||domain/*$badfilter" cancels "||domain^".
func badfilterTarget(line string) (target string, ok bool) {
	pattern, opt, found := strings.Cut(line, "$")
	if !found || strings.TrimSpace(opt) != "badfilter" {
		return "", false
	}

	pattern = strings.TrimSpace(pattern)
	if strings.HasSuffix(pattern, "/*") {
		pattern = pattern[:len(pattern)-len("/*")] + "^"
	}

	if _, _, isDomain := parseDomainLine(pattern); !isDomain {
		return "", false
	}

	return pattern, true
}

// bytesCut splits data on the first newline and strips a trailing CR.
func bytesCut(data []byte) (line, rest []byte) {
	for i, c := range data {
		if c == '\n' {
			line = data[:i]
			if len(line) > 0 && line[len(line)-1] == '\r' {
				line = line[:len(line)-1]
			}

			return line, data[i+1:]
		}
	}

	line = data
	if len(line) > 0 && line[len(line)-1] == '\r' {
		line = line[:len(line)-1]
	}

	return line, nil
}

// isSkippable reports whether urlfilter would ignore line for DNS filtering.
func isSkippable(line string) (ok bool) {
	return isSkippableBytes([]byte(line))
}

// isSkippableBytes is isSkippable without copying line.
func isSkippableBytes(line []byte) (ok bool) {
	if len(line) == 0 {
		return true
	}

	if line[0] == '!' {
		return true
	}

	if isCosmeticBytes(line) {
		return true
	}

	// A leading '#' that is not a cosmetic marker is a comment.
	return line[0] == '#'
}

// isCosmeticBytes reports whether line is a cosmetic rule.  A marker whose
// first byte is preceded by a space is a hosts comment, not a cosmetic rule.
func isCosmeticBytes(line []byte) (ok bool) {
	return cosmeticMarkerBytes(line, '#') || cosmeticMarkerBytes(line, '$')
}

func cosmeticMarkerBytes(line []byte, first byte) (ok bool) {
	start := bytes.IndexByte(line, first)
	if start < 0 {
		return false
	}

	if start > 0 && line[start-1] == ' ' {
		return false
	}

	rest := line[start:]
	for _, marker := range cosmeticMarkers {
		if len(marker) > 0 && marker[0] == first && bytes.HasPrefix(rest, []byte(marker)) {
			return true
		}
	}

	return false
}

// isCosmetic reports whether line is a cosmetic rule, using urlfilter's marker
// search.  A marker whose first character is preceded by a space is a hosts
// comment, not a cosmetic rule ("0.0.0.0 example.com  ## phishing").  The
// search stops at the first candidate character, which is also what urlfilter
// does.
func isCosmetic(line string) (ok bool) {
	return cosmeticMarkerAt(line, '#') || cosmeticMarkerAt(line, '$')
}

// cosmeticMarkerAt reports whether line has a cosmetic marker that starts with
// first.  first is '#' or '$'.
func cosmeticMarkerAt(line string, first byte) (ok bool) {
	start := strings.IndexByte(line, first)
	if start < 0 {
		return false
	}

	if start > 0 && line[start-1] == ' ' {
		return false
	}

	rest := line[start:]
	for _, marker := range cosmeticMarkers {
		if len(marker) > 0 && marker[0] == first && strings.HasPrefix(rest, marker) {
			return true
		}
	}

	return false
}

// parseDomainLine parses "||domain^" and "@@||domain^".  The domain uses a
// label boundary, which is what the trailing '^' means for a DNS name.
func parseDomainLine(line string) (domain string, flags uint8, ok bool) {
	raw, flags, ok := parseDomainBytes([]byte(line))
	if !ok {
		return "", 0, false
	}

	return string(raw), flags, true
}

// parseDomainBytes is parseDomainLine for a line that is not copied.
func parseDomainBytes(line []byte) (domain []byte, flags uint8, ok bool) {
	body := line
	if bytes.HasPrefix(body, []byte("@@")) {
		flags = flagAllow
		body = body[len("@@"):]
	}

	if !bytes.HasPrefix(body, []byte("||")) || !bytes.HasSuffix(body, []byte("^")) {
		return nil, 0, false
	}

	domain = body[len("||") : len(body)-1]
	if !isDomainNameBytes(domain) {
		return nil, 0, false
	}

	return domain, flags, true
}

// parseHostBytes parses a hosts-file line without copying it.  A line that is
// only a domain name becomes 0.0.0.0 and matches that name exactly.
func parseHostBytes(line []byte) (hosts [][]byte, ip netip.Addr, ok bool) {
	parsed := line
	if i := bytes.IndexByte(parsed, '#'); i > 0 {
		parsed = parsed[:i-1]
	}

	first, rest := splitWSBytes(parsed)
	if len(first) == 0 {
		return nil, netip.Addr{}, false
	}

	if len(rest) == 0 {
		if !isDomainNameBytes(first) {
			return nil, netip.Addr{}, false
		}

		return [][]byte{first}, netip.IPv4Unspecified(), true
	}

	addr, err := netip.ParseAddr(string(first))
	if err != nil {
		return nil, netip.Addr{}, false
	}

	for len(rest) > 0 {
		var host []byte
		host, rest = splitWSBytes(rest)
		if len(host) == 0 {
			break
		}

		hosts = append(hosts, host)
	}

	if len(hosts) == 0 {
		return nil, netip.Addr{}, false
	}

	return hosts, addr, true
}

func splitWSBytes(s []byte) (before, after []byte) {
	i := 0
	for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
		i++
	}

	s = s[i:]
	j := 0
	for j < len(s) && s[j] != ' ' && s[j] != '\t' {
		j++
	}

	if j == len(s) {
		return s, nil
	}

	k := j
	for k < len(s) && (s[k] == ' ' || s[k] == '\t') {
		k++
	}

	return s[:j], s[k:]
}

// parseHostLine parses a hosts-file line the way urlfilter's host rules do.
// A line that is only a domain name becomes 0.0.0.0 and matches that name
// exactly, not its subdomains.
func parseHostLine(line string) (hosts []string, ip netip.Addr, ok bool) {
	parsed := line
	if i := strings.IndexByte(parsed, '#'); i > 0 {
		parsed = parsed[:i-1]
	}

	first, rest := splitWS(parsed)
	if first == "" {
		return nil, netip.Addr{}, false
	}

	if rest == "" {
		if !isDomainName(first) {
			return nil, netip.Addr{}, false
		}

		return []string{first}, netip.IPv4Unspecified(), true
	}

	addr, err := netip.ParseAddr(first)
	if err != nil {
		return nil, netip.Addr{}, false
	}

	for rest != "" {
		var host string
		host, rest = splitWS(rest)
		if host == "" {
			break
		}

		hosts = append(hosts, host)
	}

	if len(hosts) == 0 {
		return nil, netip.Addr{}, false
	}

	return hosts, addr, true
}

// splitWS splits s on the first run of spaces or tabs.
func splitWS(s string) (before, after string) {
	s = strings.TrimLeft(s, " \t")
	i := strings.IndexAny(s, " \t")
	if i < 0 {
		return s, ""
	}

	return s[:i], strings.TrimLeft(s[i:], " \t")
}

// trimASCII trims ASCII whitespace from both ends.  Filtering-rule lines do
// not rely on Unicode space.
func trimASCII(line []byte) (trimmed []byte) {
	i := 0
	for i < len(line) && isASCIISpace(line[i]) {
		i++
	}

	j := len(line)
	for j > i && isASCIISpace(line[j-1]) {
		j--
	}

	return line[i:j]
}

func isASCIISpace(c byte) (ok bool) {
	return c == ' ' || c == '\t' || c == '\r' || c == '\v' || c == '\f'
}

// isDomainName reports whether name is a domain urlfilter accepts as a bare
// hosts rule.  The label rules follow that parser so a line is indexed only
// when urlfilter would also treat it as an exact hosts rule.
func isDomainName(name string) (ok bool) {
	return isDomainNameBytes([]byte(name))
}

func isDomainNameBytes(name []byte) (ok bool) {
	if len(name) == 0 || len(name) > maxDomainNameLen {
		return false
	}

	if name[0] == '.' || name[len(name)-1] == '.' {
		return false
	}

	for len(name) > 0 {
		label, rest, found := bytes.Cut(name, []byte("."))
		tld := !found
		if !isDomainLabelBytes(label, tld) {
			return false
		}

		if !found {
			return true
		}

		name = rest
	}

	return false
}

func isDomainLabelBytes(label []byte, tld bool) (ok bool) {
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
