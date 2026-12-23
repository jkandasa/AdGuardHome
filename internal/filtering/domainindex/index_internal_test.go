package domainindex

import (
	"fmt"
	"strings"
	"testing"

	"github.com/AdguardTeam/urlfilter/rules"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestIndex_storage(t *testing.T) {
	builder := NewBuilder(nil)
	builder.Consume(1, []byte("||example.org^\n0.0.0.0 ads.test\n"))
	idx, err := builder.Build()
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, idx.Close()) })

	assert.False(t, idx.heap)
	assert.Equal(t, 2, idx.Len())

	require.NoError(t, idx.Close())
	assert.Nil(t, idx.data)
	require.NoError(t, idx.Close())
}

func TestIndex_dedup(t *testing.T) {
	builder := NewBuilder(nil)
	builder.Consume(1, []byte("||example.org^\n||example.org^\n0.0.0.0 example.org\n"))
	builder.Consume(2, []byte("||example.org^\n0.0.0.1 example.org\n"))
	idx, err := builder.Build()
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, idx.Close()) })

	// One network rule and one hosts rule, not one record per copy.
	assert.Equal(t, 2, idx.Len())

	rule, ok := idx.MatchDomain("www.example.org", false)
	require.True(t, ok)
	assert.Equal(t, rules.ListID(1), rule.ListID)

	hosts := idx.MatchHosts("example.org")
	require.Len(t, hosts, 2)
	assert.Equal(t, "0.0.0.0", hosts[0].IP.String())
	assert.Equal(t, "0.0.0.1", hosts[1].IP.String())
}

func TestIndex_manyHostAddresses(t *testing.T) {
	var b strings.Builder
	for i := range 256 {
		fmt.Fprintf(&b, "10.0.%d.%d many.example\n", i/256, i%256)
	}

	b.WriteString("||z.example^\n")

	builder := NewBuilder(nil)
	builder.Consume(1, []byte(b.String()))
	idx, err := builder.Build()
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, idx.Close()) })

	hosts := idx.MatchHosts("many.example")
	require.Len(t, hosts, 256)
	assert.Equal(t, "10.0.0.0", hosts[0].IP.String())
	assert.Equal(t, "10.0.0.255", hosts[255].IP.String())

	rule, ok := idx.MatchDomain("z.example", false)
	require.True(t, ok)
	assert.Equal(t, "||z.example^", rule.Text)
}

func TestParse_skipsModifiers(t *testing.T) {
	const text = "||example.org^$dnstype=AAAA\n/example\\.org/\n@@||good.example.org\n"
	builder := NewBuilder(nil)
	complex := builder.Consume(1, []byte(text))
	idx, err := builder.Build()
	require.NoError(t, err)
	assert.Nil(t, idx)
	assert.Contains(t, string(complex), "$dnstype")
	assert.Contains(t, string(complex), "/example")
	assert.Contains(t, string(complex), "@@||good.example.org\n")
}
