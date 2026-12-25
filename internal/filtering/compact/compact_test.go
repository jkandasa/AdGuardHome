package compact_test

import (
	"bytes"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"github.com/AdguardTeam/AdGuardHome/internal/filtering/compact"
	"github.com/AdguardTeam/golibs/logutil/slogutil"
	"github.com/AdguardTeam/urlfilter"
	"github.com/miekg/dns"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// newEngine returns an engine for the given rules.
func newEngine(tb testing.TB, allow, block string) (e *compact.Engine) {
	tb.Helper()

	e, err := compact.New(tb.Context(), &compact.Config{
		Logger: slogutil.NewDiscardLogger(),
		TmpDir: tb.TempDir(),
		Allow:  []compact.List{{ID: 1, Data: []byte(allow)}},
		Block:  []compact.List{{ID: 2, Data: []byte(block)}},
	})
	require.NoError(tb, err)

	return e
}

// matchBlock matches host against the blocklists of e.
func matchBlock(e *compact.Engine, host string, qtype uint16) (m compact.Match, ok bool) {
	req := &urlfilter.DNSRequest{Hostname: host, DNSType: qtype}
	res, matched := e.MatchOther(req)

	return e.MatchBlock(req, res, matched)
}

func TestEngine_MatchBlock(t *testing.T) {
	e := newEngine(t, "", `
||blocked.example^
@@||good.blocked.example^
||open.example
||forced.example^$important
@@||forced.example^
1.2.3.4 hosts.example
::1 hosts.example
`)
	t.Cleanup(func() { require.NoError(t, e.Close()) })

	assert.Equal(t, compact.Stats{BlockSimple: 6, BlockOther: 1}, e.Stats())

	testCases := []struct {
		host      string
		wantRule  string
		wantIP    netip.Addr
		qtype     uint16
		wantAllow bool
	}{{
		host:     "www.blocked.example",
		wantRule: "||blocked.example^",
		qtype:    dns.TypeA,
	}, {
		host:      "good.blocked.example",
		wantRule:  "@@||good.blocked.example^",
		qtype:     dns.TypeA,
		wantAllow: true,
	}, {
		host:     "open.example.org",
		wantRule: "||open.example",
		qtype:    dns.TypeA,
	}, {
		host:     "hosts.example",
		wantRule: "1.2.3.4 hosts.example",
		wantIP:   netip.MustParseAddr("1.2.3.4"),
		qtype:    dns.TypeA,
	}, {
		host:     "hosts.example",
		wantRule: "::1 hosts.example",
		wantIP:   netip.MustParseAddr("::1"),
		qtype:    dns.TypeAAAA,
	}, {
		host:     "hosts.example",
		wantRule: "1.2.3.4 hosts.example",
		qtype:    dns.TypeTXT,
	}}

	for _, tc := range testCases {
		m, ok := matchBlock(e, tc.host, tc.qtype)
		require.True(t, ok, tc.host)

		assert.Nil(t, m.Other, tc.host)
		assert.Equal(t, tc.wantAllow, m.Allow, tc.host)
		assert.Equal(t, []compact.Rule{{
			Text:   tc.wantRule,
			IP:     tc.wantIP,
			ListID: 2,
		}}, m.Rules, tc.host)
	}

	m, ok := matchBlock(e, "forced.example", dns.TypeA)
	require.True(t, ok)
	require.NotNil(t, m.Other)
	assert.Equal(t, "||forced.example^$important", m.Other.NetworkRule.Text())

	_, ok = matchBlock(e, "other.example", dns.TypeA)
	assert.False(t, ok)
}

func TestEngine_MatchAllow(t *testing.T) {
	e := newEngine(t, "||plain.example^\n@@||exception.example^\n1.1.1.1 hosts.example\n/^re[0-9]$/\n", "")
	t.Cleanup(func() { require.NoError(t, e.Close()) })

	for _, host := range []string{"plain.example", "exception.example", "hosts.example"} {
		m, ok := e.MatchAllow(&urlfilter.DNSRequest{Hostname: host, DNSType: dns.TypeA})
		require.True(t, ok, host)

		assert.True(t, m.Allow, host)
		require.Len(t, m.Rules, 1, host)
		assert.False(t, m.Rules[0].IP.IsValid(), host)
	}

	m, ok := e.MatchAllow(&urlfilter.DNSRequest{Hostname: "re1", DNSType: dns.TypeA})
	require.True(t, ok)
	assert.NotNil(t, m.Other)

	_, ok = e.MatchAllow(&urlfilter.DNSRequest{Hostname: "other.example", DNSType: dns.TypeA})
	assert.False(t, ok)
}

// TestNew_memoryWarning checks that there is exactly one warning if the
// directory for temporary files cannot be used, and none otherwise.
func TestNew_memoryWarning(t *testing.T) {
	// A directory can't be created inside of a regular file.
	file := filepath.Join(t.TempDir(), "file")
	require.NoError(t, os.WriteFile(file, nil, 0o600))

	for _, tc := range []struct {
		name string
		dir  string
		want int
	}{{
		name: "good",
		dir:  t.TempDir(),
		want: 0,
	}, {
		name: "created",
		dir:  filepath.Join(t.TempDir(), "new"),
		want: 0,
	}, {
		name: "bad",
		dir:  filepath.Join(file, "dir"),
		want: 1,
	}} {
		t.Run(tc.name, func(t *testing.T) {
			out := &bytes.Buffer{}
			e, err := compact.New(t.Context(), &compact.Config{
				Logger: slog.New(slog.NewTextHandler(out, nil)),
				TmpDir: tc.dir,
				Allow:  []compact.List{{ID: 1, Data: []byte("||allowed.example^\n")}},
				Block:  []compact.List{{ID: 1, Data: []byte("||blocked.example^\n")}},
			})
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, e.Close()) })

			assert.Equal(t, compact.Stats{AllowSimple: 1, BlockSimple: 1}, e.Stats())
			assert.Equal(t, tc.want, bytes.Count(out.Bytes(), []byte("level=WARN")))
		})
	}
}

func TestRemoveTemp_missing(t *testing.T) {
	assert.NoError(t, compact.RemoveTemp(filepath.Join(t.TempDir(), "missing")))
}

// TestNew_unreadableList checks that a list that can't be read doesn't affect
// the other ones.
func TestNew_unreadableList(t *testing.T) {
	out := &bytes.Buffer{}
	e, err := compact.New(t.Context(), &compact.Config{
		Logger: slog.New(slog.NewTextHandler(out, nil)),
		TmpDir: t.TempDir(),
		Block: []compact.List{{
			// Reading a directory fails.
			ID:       1,
			FilePath: t.TempDir(),
		}, {
			ID:   2,
			Data: []byte("||blocked.example^\n"),
		}},
	})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, e.Close()) })

	_, ok := matchBlock(e, "blocked.example", dns.TypeA)
	assert.True(t, ok)
	assert.Equal(t, 1, bytes.Count(out.Bytes(), []byte("level=WARN")))
}
