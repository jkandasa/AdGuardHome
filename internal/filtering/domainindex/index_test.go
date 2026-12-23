package domainindex_test

import (
	"net/netip"
	"testing"

	"github.com/AdguardTeam/AdGuardHome/internal/filtering/domainindex"
	"github.com/AdguardTeam/urlfilter/rules"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func buildIndex(t *testing.T, listID rules.ListID, text string) (idx *domainindex.Index) {
	t.Helper()

	excluded := domainindex.CollectExcluded([]byte(text), nil)
	builder := domainindex.NewBuilder(excluded)
	complex := builder.Consume(listID, []byte(text))
	idx, err := builder.Build()
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, idx.Close()) })

	// Keep complex referenced so a test can ask for it via the returned pair
	// when needed.  Most tests only check the index.
	_ = complex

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
	assert.Equal(t, "||Example.COM^", rule.Text)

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
	assert.Equal(t, "216.239.38.120  google.com www.google.com   # comment", hosts[0].Text)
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
	excluded := domainindex.CollectExcluded([]byte(rulesText), nil)
	builder := domainindex.NewBuilder(excluded)
	complex := builder.Consume(1, []byte(rulesText))
	idx, err := builder.Build()
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, idx.Close()) })

	_, ok := idx.MatchDomain("blocked.example", false)
	assert.False(t, ok)

	rule, ok := idx.MatchDomain("kept.example", false)
	require.True(t, ok)
	assert.Equal(t, "||kept.example^", rule.Text)

	assert.Contains(t, string(complex), "||blocked.example^")
	assert.Contains(t, string(complex), "$badfilter")
	assert.NotContains(t, string(complex), "||kept.example^")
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
		text += "||d" + itoa(i) + ".example^\n"
	}

	idx := buildIndex(t, 3, text)
	require.Equal(t, 2000, idx.Len())

	rule, ok := idx.MatchDomain("www.d1500.example", false)
	require.True(t, ok)
	assert.Equal(t, "||d1500.example^", rule.Text)

	_, ok = idx.MatchDomain("missing.example", false)
	assert.False(t, ok)
}

func itoa(n int) (s string) {
	if n == 0 {
		return "0"
	}

	var buf [16]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}

	return string(buf[i:])
}
