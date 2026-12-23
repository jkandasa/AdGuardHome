package domainindex

import (
	"testing"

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
