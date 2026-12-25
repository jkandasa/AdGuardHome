package domainindex_test

import (
	"fmt"
	"math/rand/v2"
	"strings"
	"testing"

	"github.com/AdguardTeam/AdGuardHome/internal/filtering/compact/domainindex"
	"github.com/AdguardTeam/urlfilter"
	"github.com/AdguardTeam/urlfilter/filterlist"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// randString returns a string of up to maxLen characters from alphabet.
func randString(r *rand.Rand, alphabet string, maxLen int) (s string) {
	b := make([]byte, 1+r.IntN(maxLen))
	for i := range b {
		b[i] = alphabet[r.IntN(len(alphabet))]
	}

	return string(b)
}

// TestIndex_parity compares domain matching with urlfilter using random rules
// from a small alphabet, so that rules are often prefixes and suffixes of each
// other.
func TestIndex_parity(t *testing.T) {
	const (
		builds      = 60
		hostsPerSet = 400
	)

	r := rand.New(rand.NewPCG(1, 2))
	for i := range builds {
		text := &strings.Builder{}
		for range 1 + r.IntN(150) {
			allow := []string{"", "", "@@"}[r.IntN(3)]
			end := []string{"", "^", "^", "$badfilter", "^$badfilter"}[r.IntN(5)]
			if strings.HasSuffix(end, "$badfilter") && r.IntN(8) != 0 {
				end = strings.TrimSuffix(end, "$badfilter")
			}

			_, _ = fmt.Fprintf(text, "%s||%s%s\n", allow, randString(r, "aabB..-_1", 7), end)
		}

		excluded, err := domainindex.CollectExcluded(strings.NewReader(text.String()), nil)
		require.NoError(t, err)

		b := domainindex.NewBuilder(excluded, t.TempDir())
		rest, err := b.Consume(1, strings.NewReader(text.String()))
		require.NoError(t, err)

		idx, err := b.Build()
		require.NoError(t, err)
		b.Close()

		full := newEngine(t, []byte(text.String()))
		partial := newEngine(t, rest)

		for range hostsPerSet {
			host := randString(r, "aaabb...-_1%:", 14)
			want := "none"
			if res, ok := full.Match(host); ok {
				want = fmt.Sprintf("allow=%t", res.NetworkRule.Whitelist)
			}

			// Rules cancelled by $badfilter are left to the engine.
			res, _ := partial.Match(host)
			_, allow := idx.MatchDomain(host, true)
			_, block := idx.MatchDomain(host, false)
			got := "none"
			switch {
			case allow, res.NetworkRule != nil && res.NetworkRule.Whitelist:
				got = "allow=true"
			case block, res.NetworkRule != nil:
				got = "allow=false"
			}

			if got != want {
				t.Fatalf("build %d: host %q: got %s, want %s; rules:\n%s", i, host, got, want, text)
			}
		}

		require.NoError(t, idx.Close())
	}
}

// newEngine returns a urlfilter engine for the rules in text.
func newEngine(tb testing.TB, text []byte) (e *urlfilter.DNSEngine) {
	tb.Helper()

	s, err := filterlist.NewRuleStorage([]filterlist.Interface{
		filterlist.NewBytes(&filterlist.BytesConfig{
			ID:             1,
			RulesText:      text,
			IgnoreCosmetic: true,
		}),
	})
	require.NoError(tb, err)

	return urlfilter.NewDNSEngine(s)
}

func TestIndex_openRules(t *testing.T) {
	const rulesText = `
||ads.co
||ads.example.org
@@||ads.example.org.good
||_track.example
||closed.example^
`
	idx := buildIndex(t, 5, rulesText)
	require.Equal(t, 5, idx.Len())

	testCases := []struct {
		host string
		want string
	}{
		{host: "ads.co", want: "||ads.co"},
		{host: "ADS.com", want: "||ads.co"},
		{host: "www.ads.company.example", want: "||ads.co"},
		{host: "ads.example.org.evil", want: "||ads.example.org"},
		{host: "ads.example.org.good", want: "||ads.example.org"},
		{host: "x._track.example", want: "||_track.example"},
		{host: "a.closed.example", want: "||closed.example^"},
		{host: "ads.c", want: ""},
		{host: "xads.co", want: ""},
		{host: "closed.example.org", want: ""},
	}

	for _, tc := range testCases {
		rule, ok := idx.MatchDomain(tc.host, false)
		assert.Equal(t, tc.want != "", ok, tc.host)
		assert.Equal(t, tc.want, rule.Text, tc.host)
	}

	rule, ok := idx.MatchDomain("ads.example.org.good.example", true)
	require.True(t, ok)
	assert.Equal(t, "@@||ads.example.org.good", rule.Text)
}
