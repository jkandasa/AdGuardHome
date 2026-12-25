package filtering

import (
	"bytes"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/AdguardTeam/golibs/container"
	"github.com/AdguardTeam/golibs/testutil"
	"github.com/AdguardTeam/urlfilter"
	"github.com/AdguardTeam/urlfilter/filterlist"
	"github.com/AdguardTeam/urlfilter/rules"
	"github.com/miekg/dns"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSplit_parityWithURLFilter(t *testing.T) {
	t.Setenv(engineEnv, engineNameCompact)

	const rulesText = `
||example.org^
@@||good.example.org^
||Example.COM^
||example.org^$dnstype=AAAA
@@||example.org
||important.example^$important
@@||important.example^
0.0.0.1 host2
0.0.0.2 host2
::1 host2
0.0.0.0 block.com
example.net
||example.net^
||blocked.example^
||blocked.example^$badfilter
||kept.example^
||rewrite.example^$dnsrewrite=127.0.0.1
||rewrite.example^
||barewrite.example^$dnsrewrite=REFUSED
||typed.example^
||typed.example^$dnstype=AAAA
||wide.example^$dnstype=AAAA
||www.wide.example^
||only.client^$client=192.0.2.10
216.239.38.120  google.com www.google.com   # comment
0.0.0.0 jackbootedroom.com  ## phishing
0.0.0.0 dollar.example $$ ads
0.0.0.0 hashdollar.example  #$# x
||sep.example^
||badstar.example^
||badstar.example/*$badfilter
@@||badallow.example^
@@||badallow.example/*$badfilter
||badallow.example^
0.0.0.0 nbsp.example 
||wide-space.example^　
`
	// Use an ID like the ones that [idGenerator] assigns.
	const listID rules.ListID = 1_766_600_000

	filters := []Filter{{
		ID:   listID,
		Data: []byte(rulesText),
	}}
	d, setts := newForTest(t, nil, filters)
	t.Cleanup(d.Close)

	// Make sure that the rules are actually in the index.
	require.Greater(t, compactOf(t, d).block.index.Len(), 10)

	storage, err := newLegacyStorage(rulesText, listID)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, storage.Close()) })

	engine := urlfilter.NewDNSEngine(storage)
	legacy := &DNSFilter{logger: testLogger}

	hosts := []string{
		"example.org",
		"www.example.org",
		"good.example.org",
		"a.good.example.org",
		"example.org.ru",
		"notexample.org",
		"example.com",
		"www.example.com",
		"important.example",
		"www.important.example",
		"other.example",
		"host2",
		"sub.host2",
		"block.com",
		"www.block.com",
		"example.net",
		"www.example.net",
		"blocked.example",
		"www.blocked.example",
		"kept.example",
		"www.kept.example",
		"rewrite.example",
		"www.rewrite.example",
		"barewrite.example",
		"typed.example",
		"www.typed.example",
		"wide.example",
		"www.wide.example",
		"a.www.wide.example",
		"google.com",
		"www.google.com",
		"sub.google.com",
		"only.client",
		"www.only.client",
		"jackbootedroom.com",
		"dollar.example",
		"hashdollar.example",
		"sep.example",
		"www.sep.example",
		"sep.example/foo",
		"www.sep.example:80",
		"foo*bar.sep.example",
		"foo%bar.sep.example",
		"foo+bar.sep.example",
		"münchen.sep.example",
		"_dmarc.sep.example",
		"badstar.example",
		"www.badstar.example",
		"badallow.example",
		"www.badallow.example",
		"nbsp.example",
		"wide-space.example",
	}
	qtypes := []uint16{dns.TypeA, dns.TypeAAAA, dns.TypeTXT}

	for _, host := range hosts {
		for _, qtype := range qtypes {
			got, gotErr := d.CheckHostRules(host, qtype, setts)
			require.NoError(t, gotErr)

			want := legacyResult(legacy, engine, strings.ToLower(host), qtype, netip.Addr{})
			assertSameResult(t, host, qtype, want, got)
		}
	}

	client := netip.MustParseAddr("192.0.2.10")
	setts.ClientIP = client
	got, err := d.CheckHostRules("only.client", dns.TypeA, setts)
	require.NoError(t, err)

	want := legacyResult(legacy, engine, "only.client", dns.TypeA, client)
	assertSameResult(t, "only.client", dns.TypeA, want, got)
}

// newLegacyStorage builds the pre-split engine for a parity check.
func newLegacyStorage(rulesText string, id rules.ListID) (s *filterlist.RuleStorage, err error) {
	return filterlist.NewRuleStorage([]filterlist.Interface{
		filterlist.NewBytes(&filterlist.BytesConfig{
			ID:             id,
			RulesText:      []byte(rulesText),
			IgnoreCosmetic: true,
		}),
	})
}

// legacyResult matches host the way DNSFilter did before simple rules were
// indexed separately.
func legacyResult(
	d *DNSFilter,
	engine *urlfilter.DNSEngine,
	host string,
	qtype uint16,
	client netip.Addr,
) (res Result) {
	dnsres, matched := engine.MatchRequest(&urlfilter.DNSRequest{
		Hostname:          host,
		DNSType:           qtype,
		ClientIP:          client,
		ClientTags:        container.NewSortedSliceSet[string](),
		ClientIdentifiers: container.NewSortedSliceSet(""),
	})

	rewritten := d.processDNSResultRewrites(dnsres, host)
	if rewritten.Reason != NotFilteredNotFound {
		return rewritten
	}

	if !matched {
		return Result{}
	}

	return d.matchHostProcessDNSResult(qtype, dnsres)
}

// assertSameResult compares the filtering decision and the response addresses.
func assertSameResult(t *testing.T, host string, qtype uint16, want, got Result) {
	t.Helper()

	assert.Equalf(t, want.Reason, got.Reason, "host %s qtype %d reason", host, qtype)
	assert.Equalf(t, want.IsFiltered, got.IsFiltered, "host %s qtype %d filtered", host, qtype)
	assert.Equalf(t, want.CanonName, got.CanonName, "host %s qtype %d cname", host, qtype)
	assert.Equalf(t, want.DNSRewriteResult, got.DNSRewriteResult, "host %s qtype %d rewrite", host, qtype)
	require.Lenf(t, got.Rules, len(want.Rules), "host %s qtype %d rules", host, qtype)

	for i := range want.Rules {
		assert.Equalf(t, want.Rules[i].IP, got.Rules[i].IP, "host %s qtype %d ip %d", host, qtype, i)
	}
}

func TestSplit_fileFilter(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "list.txt")
	err := os.WriteFile(path, []byte("||file.example^\n0.0.0.0 exact.file\n"), 0o644)
	require.NoError(t, err)

	d, setts := newForTest(t, nil, nil)
	t.Cleanup(d.Close)

	ctx := testutil.ContextWithTimeout(t, testTimeout)
	err = d.setFilters(ctx, []Filter{{
		ID:       3,
		FilePath: path,
	}}, nil, false)
	require.NoError(t, err)

	res, err := d.CheckHost("www.file.example", dns.TypeA, setts)
	require.NoError(t, err)
	assert.True(t, res.IsFiltered)
	require.Len(t, res.Rules, 1)
	assert.Equal(t, "||file.example^", res.Rules[0].Text)

	res, err = d.CheckHost("www.exact.file", dns.TypeA, setts)
	require.NoError(t, err)
	assert.False(t, res.IsFiltered)

	res, err = d.CheckHost("exact.file", dns.TypeA, setts)
	require.NoError(t, err)
	assert.True(t, res.IsFiltered)
	assert.Equal(t, netip.IPv4Unspecified(), res.Rules[0].IP)

	missing := filepath.Join(dir, "missing.txt")
	err = d.setFilters(ctx, []Filter{{
		ID:       3,
		FilePath: missing,
	}}, nil, false)
	require.NoError(t, err)

	res, err = d.CheckHost("www.file.example", dns.TypeA, setts)
	require.NoError(t, err)
	assert.False(t, res.IsFiltered)
}

// TestDNSFilter_memoryWarning checks that there is exactly one warning per load
// if the directory for temporary files cannot be used, and none otherwise.
func TestDNSFilter_memoryWarning(t *testing.T) {
	t.Setenv(engineEnv, engineNameCompact)

	out := &bytes.Buffer{}
	d, _ := newForTest(t, &Config{
		Logger:  slog.New(slog.NewTextHandler(out, nil)),
		DataDir: t.TempDir(),
	}, []Filter{{ID: 1, Data: []byte("||example.org^\n")}})
	t.Cleanup(d.Close)

	assert.Equal(t, 1, compactOf(t, d).block.index.Len())
	assert.NotContains(t, out.String(), "level=WARN")

	// Use a regular file as the data directory, so that the one for temporary
	// files can't be created.
	d.conf.DataDir = filepath.Join(t.TempDir(), "file")
	require.NoError(t, os.WriteFile(d.conf.DataDir, nil, 0o600))

	err := d.initFiltering(
		t.Context(),
		[]Filter{{ID: 2, Data: []byte("||allowed.example^\n")}},
		[]Filter{{ID: 1, Data: []byte("||example.org^\n")}},
	)
	require.NoError(t, err)

	assert.Equal(t, 1, compactOf(t, d).block.index.Len())
	assert.Equal(t, 1, compactOf(t, d).allow.index.Len())
	assert.Equal(t, 1, strings.Count(out.String(), "level=WARN"))
}

// TestNew_removesTemp checks that files left by a crash are removed at start.
func TestNew_removesTemp(t *testing.T) {
	t.Setenv(engineEnv, engineNameCompact)

	dataDir := t.TempDir()
	dir := filepath.Join(dataDir, filterDir)
	require.NoError(t, os.Mkdir(dir, 0o700))

	name := filepath.Join(dir, ".domainindex-123.tmp")
	require.NoError(t, os.WriteFile(name, nil, 0o600))

	d, _ := newForTest(t, &Config{DataDir: dataDir}, nil)
	t.Cleanup(d.Close)

	assert.NoFileExists(t, name)
}
