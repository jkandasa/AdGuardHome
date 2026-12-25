package filtering

import (
	"bytes"
	"log/slog"
	"testing"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// compactOf returns the current compact engine of d.
func compactOf(tb testing.TB, d *DNSFilter) (e *compactEngine) {
	tb.Helper()

	e, ok := d.engine.(*compactEngine)
	require.Truef(tb, ok, "got engine of type %T", d.engine)

	return e
}

func TestNew_engine(t *testing.T) {
	testCases := []struct {
		name        string
		value       string
		wantCompact bool
		wantWarn    bool
	}{{
		name:        "default",
		value:       "",
		wantCompact: true,
		wantWarn:    false,
	}, {
		name:        "compact",
		value:       engineNameCompact,
		wantCompact: true,
		wantWarn:    false,
	}, {
		name:        "legacy",
		value:       engineNameLegacy,
		wantCompact: false,
		wantWarn:    false,
	}, {
		name:        "unknown",
		value:       "bad",
		wantCompact: true,
		wantWarn:    true,
	}}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(engineEnv, tc.value)

			out := &bytes.Buffer{}
			d, _ := newForTest(t, &Config{
				Logger:  slog.New(slog.NewTextHandler(out, nil)),
				DataDir: t.TempDir(),
			}, []Filter{{ID: 1, Data: []byte("||example.org^\n")}})
			t.Cleanup(d.Close)

			assert.Equal(t, tc.wantCompact, d.engine != nil)
			assert.Equal(t, tc.wantCompact, d.filteringEngine == nil)
			assert.Equal(t, tc.wantWarn, bytes.Contains(out.Bytes(), []byte("level=WARN")))
		})
	}
}

// TestDNSFilter_engineParity checks that both engines return equal results with
// allowlists, rewrites, and disabled protection, before and after a reload.
func TestDNSFilter_engineParity(t *testing.T) {
	block := []Filter{{
		ID: 1,
		Data: []byte(`||blocked.example^
||allowed.example^
||open.example
@@||good.blocked.example^
||wild*.example^
||important.example^$important
||rewritten.example^$dnsrewrite=1.2.3.4
||typed.example^$dnstype=AAAA
1.1.1.1 hosts.example
::1 hosts.example
bare.example
`),
	}}
	allow := []Filter{{
		ID:   2,
		Data: []byte("||allowed.example^\n||important.example^\n1.1.1.1 allowhost.example\n/^re[0-9]+\\.example$/\n"),
	}}

	filters := map[string]*DNSFilter{}
	for _, name := range []string{engineNameCompact, engineNameLegacy} {
		t.Setenv(engineEnv, name)

		d, _ := newForTest(t, &Config{DataDir: t.TempDir()}, block)
		t.Cleanup(d.Close)
		filters[name] = d
	}

	hosts := []string{
		"blocked.example", "www.blocked.example", "a.good.blocked.example",
		"allowed.example", "sub.allowed.example", "open.example", "open.example.org",
		"wild1.example", "important.example", "rewritten.example", "typed.example",
		"hosts.example", "sub.hosts.example", "bare.example", "www.bare.example",
		"allowhost.example", "re1.example", "other.example",
	}

	for _, allowFilters := range [][]Filter{nil, allow} {
		matched := 0
		for _, d := range filters {
			require.NoError(t, d.initFiltering(t.Context(), allowFilters, block))
		}

		for _, host := range hosts {
			for _, qtype := range []uint16{dns.TypeA, dns.TypeAAAA, dns.TypeHTTPS} {
				for _, protection := range []bool{true, false} {
					setts := &Settings{ProtectionEnabled: protection, FilteringEnabled: true}

					want, err := filters[engineNameLegacy].CheckHostRules(host, qtype, setts)
					require.NoError(t, err)

					got, err := filters[engineNameCompact].CheckHostRules(host, qtype, setts)
					require.NoError(t, err)

					assertSameResult(t, host, qtype, want, got)
					if want.Reason.Matched() {
						matched++
					}
				}
			}
		}

		assert.Greater(t, matched, len(hosts))
	}
}
