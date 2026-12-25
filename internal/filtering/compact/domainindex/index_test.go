package domainindex_test

import (
	"net/netip"
	"strconv"
	"strings"
	"testing"

	"github.com/AdguardTeam/AdGuardHome/internal/filtering/compact/domainindex"
	"github.com/AdguardTeam/urlfilter/rules"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func buildIndex(t *testing.T, listID rules.ListID, text string) (idx *domainindex.Index) {
	t.Helper()

	excluded, err := domainindex.CollectExcluded(strings.NewReader(text), nil)
	require.NoError(t, err)

	builder := domainindex.NewBuilder(excluded, t.TempDir())
	t.Cleanup(builder.Close)
	_, err = builder.Consume(listID, strings.NewReader(text))
	require.NoError(t, err)

	idx, err = builder.Build()
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, idx.Close()) })

	return idx
}

func TestIndex_domainRules(t *testing.T) {
	const rulesText = `
! comment
||example.org^
@@||good.example.org^
||Example.COM^
# another comment
example.org##.banner
`
	idx := buildIndex(t, 7, rulesText)
	require.Equal(t, 3, idx.Len())

	rule, ok := idx.MatchDomain("www.example.org", false)
	require.True(t, ok)
	assert.Equal(t, "||example.org^", rule.Text)
	assert.Equal(t, rules.ListID(7), rule.ListID)

	_, ok = idx.MatchDomain("example.org.ru", false)
	assert.False(t, ok)

	_, ok = idx.MatchDomain("notexample.org", false)
	assert.False(t, ok)

	rule, ok = idx.MatchDomain("WWW.EXAMPLE.COM", false)
	require.True(t, ok)
	assert.Equal(t, "||example.com^", rule.Text)

	rule, ok = idx.MatchDomain("a.good.example.org", true)
	require.True(t, ok)
	assert.Equal(t, "@@||good.example.org^", rule.Text)

	_, ok = idx.MatchDomain("example.org", true)
	assert.False(t, ok)
}

func TestIndex_hostsRules(t *testing.T) {
	const rulesText = `
0.0.0.1 host2
0.0.0.2 host2
::1 host2
0.0.0.0 block.com
example.org
216.239.38.120  google.com www.google.com   # comment
`
	idx := buildIndex(t, 1, rulesText)

	hosts := idx.MatchHosts("host2")
	require.Len(t, hosts, 3)
	assert.Equal(t, netip.MustParseAddr("0.0.0.1"), hosts[0].IP)
	assert.Equal(t, netip.MustParseAddr("0.0.0.2"), hosts[1].IP)
	assert.Equal(t, netip.MustParseAddr("::1"), hosts[2].IP)
	assert.Equal(t, "0.0.0.1 host2", hosts[0].Text)

	assert.Empty(t, idx.MatchHosts("sub.host2"))

	hosts = idx.MatchHosts("example.org")
	require.Len(t, hosts, 1)
	assert.Equal(t, netip.IPv4Unspecified(), hosts[0].IP)
	assert.Empty(t, idx.MatchHosts("www.example.org"))

	hosts = idx.MatchHosts("www.google.com")
	require.Len(t, hosts, 1)
	assert.Equal(t, "216.239.38.120 www.google.com", hosts[0].Text)
	assert.Equal(t, netip.MustParseAddr("216.239.38.120"), hosts[0].IP)

	_, ok := idx.MatchDomain("block.com", false)
	assert.False(t, ok)
}

func TestIndex_badfilterStaysOut(t *testing.T) {
	const rulesText = `
||blocked.example^
||blocked.example^$badfilter
||kept.example^
`
	excluded, err := domainindex.CollectExcluded(strings.NewReader(rulesText), nil)
	require.NoError(t, err)

	builder := domainindex.NewBuilder(excluded, t.TempDir())
	t.Cleanup(builder.Close)
	rest, err := builder.Consume(1, strings.NewReader(rulesText))
	require.NoError(t, err)

	idx, err := builder.Build()
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, idx.Close()) })

	_, ok := idx.MatchDomain("blocked.example", false)
	assert.False(t, ok)

	rule, ok := idx.MatchDomain("kept.example", false)
	require.True(t, ok)
	assert.Equal(t, "||kept.example^", rule.Text)

	assert.Contains(t, string(rest), "||blocked.example^")
	assert.Contains(t, string(rest), "$badfilter")
	assert.NotContains(t, string(rest), "||kept.example^")
}

func TestIndex_badfilterSlash(t *testing.T) {
	const rulesText = `
||blocked.example^
||blocked.example/*$badfilter
@@||allowed.example^
@@||allowed.example/*$badfilter
||allowed.example^
`
	idx := buildIndex(t, 1, rulesText)

	_, ok := idx.MatchDomain("www.blocked.example", false)
	assert.False(t, ok)

	rule, ok := idx.MatchDomain("www.allowed.example", false)
	require.True(t, ok)
	assert.Equal(t, "||allowed.example^", rule.Text)

	_, ok = idx.MatchDomain("allowed.example", true)
	assert.False(t, ok)
}

func TestIndex_hostsCommentMarkers(t *testing.T) {
	const rulesText = `
0.0.0.0 jackbootedroom.com  ## phishing
0.0.0.0 dollar.example $$ ads
0.0.0.0 hashdollar.example  #$# x
example.org##.banner
`
	idx := buildIndex(t, 1, rulesText)

	hosts := idx.MatchHosts("jackbootedroom.com")
	require.Len(t, hosts, 1)
	assert.Equal(t, netip.IPv4Unspecified(), hosts[0].IP)

	hosts = idx.MatchHosts("dollar.example")
	require.Len(t, hosts, 1)

	hosts = idx.MatchHosts("hashdollar.example")
	require.Len(t, hosts, 1)

	_, ok := idx.MatchDomain("example.org", false)
	assert.False(t, ok)
}

func TestIndex_domainPattern(t *testing.T) {
	idx := buildIndex(t, 1, "||example.org^\n")

	matches := []string{
		"example.org",
		"www.example.org",
		"_dmarc.example.org",
		"example.org/foo",
		"example.org:80",
		"www.example.org/foo",
		"WWW.Example.ORG:80",
	}
	for _, host := range matches {
		_, ok := idx.MatchDomain(host, false)
		assert.Truef(t, ok, "host %q", host)
	}

	misses := []string{
		".example.org",
		"foo*bar.example.org",
		"foo%bar.example.org",
		"foo+bar.example.org",
		"münchen.example.org",
		"example.org.evil",
		"notexample.org",
		"example.org%foo",
		"example.org foo",
	}
	for _, host := range misses {
		_, ok := idx.MatchDomain(host, false)
		assert.Falsef(t, ok, "host %q", host)
	}
}

func TestIndex_manyDomains(t *testing.T) {
	var text string
	for i := range 2000 {
		text += "||d" + strconv.Itoa(i) + ".example^\n"
	}

	idx := buildIndex(t, 3, text)
	require.Equal(t, 2000, idx.Len())

	rule, ok := idx.MatchDomain("www.d1500.example", false)
	require.True(t, ok)
	assert.Equal(t, "||d1500.example^", rule.Text)

	_, ok = idx.MatchDomain("missing.example", false)
	assert.False(t, ok)
}

// TestBuilder_lines checks a line longer than the read buffer, CRLF endings,
// and a last line without a newline.
func TestBuilder_lines(t *testing.T) {
	longHosts := "0.0.0.0 " + strings.Repeat("h.example ", 8000) + "end.example"
	idx := buildIndex(t, 1, "! comment\r\n||example.org^\r\n"+longHosts+"\r\n||last.example^")

	assert.Equal(t, 4, idx.Len())
	assert.Len(t, idx.MatchHosts("h.example"), 1)
	assert.Len(t, idx.MatchHosts("end.example"), 1)

	_, ok := idx.MatchDomain("www.example.org", false)
	assert.True(t, ok)

	_, ok = idx.MatchDomain("last.example", false)
	assert.True(t, ok)
}
