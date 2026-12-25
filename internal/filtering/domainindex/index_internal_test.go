package domainindex

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/AdguardTeam/urlfilter/rules"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// mustConsume adds text to b and returns the rules that are not simple.
func mustConsume(tb testing.TB, b *Builder, id rules.ListID, text string) (rest string) {
	tb.Helper()

	data, err := b.Consume(id, strings.NewReader(text))
	require.NoError(tb, err)

	return string(data)
}

func TestIndex_storage(t *testing.T) {
	builder := NewBuilder(nil, t.TempDir())
	t.Cleanup(builder.Close)
	mustConsume(t, builder, 1, "||example.org^\n0.0.0.0 ads.test\n")
	idx, err := builder.Build()
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, idx.Close()) })

	assert.Equal(t, 2, idx.Len())

	require.NoError(t, idx.Close())
	assert.Zero(t, idx.Len())
	assert.Empty(t, idx.MatchHosts("ads.test"))
	require.NoError(t, idx.Close())
}

func TestIndex_dedup(t *testing.T) {
	builder := NewBuilder(nil, t.TempDir())
	t.Cleanup(builder.Close)
	mustConsume(t, builder, 1, "||example.org^\n||example.org^\n0.0.0.0 example.org\n")
	mustConsume(t, builder, 2, "||example.org^\n0.0.0.1 example.org\n")
	idx, err := builder.Build()
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, idx.Close()) })

	// One network rule and one hosts rule per address, not one per copy.
	assert.Equal(t, 3, idx.Len())

	rule, ok := idx.MatchDomain("www.example.org", false)
	require.True(t, ok)
	assert.Equal(t, rules.ListID(1), rule.ListID)

	hosts := idx.MatchHosts("example.org")
	require.Len(t, hosts, 2)
	assert.Equal(t, "0.0.0.0", hosts[0].IP.String())
	assert.Equal(t, rules.ListID(1), hosts[0].ListID)
	assert.Equal(t, "0.0.0.1", hosts[1].IP.String())
	assert.Equal(t, rules.ListID(2), hosts[1].ListID)
}

func TestIndex_manyHostAddresses(t *testing.T) {
	var b strings.Builder
	for i := range 256 {
		fmt.Fprintf(&b, "10.0.%d.%d many.example\n", i/256, i%256)
	}

	b.WriteString("||z.example^\n")

	builder := NewBuilder(nil, t.TempDir())
	t.Cleanup(builder.Close)
	mustConsume(t, builder, 1, b.String())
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
	const text = "||example.org^$dnstype=AAAA\n/example\\.org/\n@@||good.example.org|\n"
	builder := NewBuilder(nil, t.TempDir())
	t.Cleanup(builder.Close)
	rest := mustConsume(t, builder, 1, text)
	idx, err := builder.Build()
	require.NoError(t, err)
	assert.Nil(t, idx)
	assert.Contains(t, rest, "$dnstype")
	assert.Contains(t, rest, "/example")
	assert.Contains(t, rest, "@@||good.example.org|\n")
}

// TestBuilder_runs checks an index merged from several runs, both with files
// and in memory.
func TestBuilder_runs(t *testing.T) {
	const (
		// n is enough for several runs.
		n = 100_000

		// Generated list IDs are based on the Unix time.
		firstID  rules.ListID = 1_766_600_000
		secondID rules.ListID = 1<<64 - 1
	)

	testCases := []struct {
		name string
		dir  string
	}{{
		name: "file",
		dir:  t.TempDir(),
	}, {
		name: "memory",
		dir:  "",
	}, {
		name: "bad_dir",
		dir:  filepath.Join(t.TempDir(), "missing"),
	}}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			b := NewBuilder(nil, tc.dir)

			text := &strings.Builder{}
			for i := range n {
				fmt.Fprintf(text, "||d%d.example^\n", i)
			}

			assert.Empty(t, mustConsume(t, b, firstID, text.String()))

			// Repeat all rules in another list, and add some.
			fmt.Fprintf(text, "@@||d7.example^\n1.2.3.4 d7.example\n||second.example^\n")
			assert.Empty(t, mustConsume(t, b, secondID, text.String()))
			require.Greater(t, len(b.runEnds), 2)

			idx, err := b.Build()
			require.NoError(t, err)
			b.Close()
			t.Cleanup(func() { require.NoError(t, idx.Close()) })

			assert.Equal(t, n+3, idx.Len())
			for i := range n {
				name := fmt.Sprintf("d%d.example", i)
				rule, ok := idx.MatchDomain("www."+name, false)
				if want := (Rule{Text: "||" + name + "^", ListID: firstID}); !ok || rule != want {
					t.Fatalf("got %v, %t; want %v", rule, ok, want)
				}
			}

			rule, ok := idx.MatchDomain("second.example", false)
			require.True(t, ok)
			assert.Equal(t, secondID, rule.ListID)

			rule, ok = idx.MatchDomain("d7.example", true)
			require.True(t, ok)
			assert.Equal(t, Rule{Text: "@@||d7.example^", ListID: secondID}, rule)

			hosts := idx.MatchHosts("d7.example")
			require.Len(t, hosts, 1)
			assert.Equal(t, "1.2.3.4 d7.example", hosts[0].Text)

			_, ok = idx.MatchDomain("example", false)
			assert.False(t, ok)

			if tc.name != "file" {
				assert.Error(t, b.FileErr())
				assert.False(t, idx.IsFileBacked())

				return
			}

			assert.NoError(t, b.FileErr())
			assert.Equal(t, runtime.GOOS != "windows", idx.IsFileBacked())

			// Temporary files must not be left behind.
			entries, err := os.ReadDir(tc.dir)
			require.NoError(t, err)
			assert.Empty(t, entries)
		})
	}
}

// TestSpool_writeError checks that a failing file is replaced with memory
// without losing data.
func TestSpool_writeError(t *testing.T) {
	name := filepath.Join(t.TempDir(), "spool")
	require.NoError(t, os.WriteFile(name, []byte("first,"), 0o600))

	// Writing to a file opened for reading fails.
	f, err := os.Open(name)
	require.NoError(t, err)

	s := &spool{file: f, size: int64(len("first,"))}
	_, err = s.Write([]byte("second"))
	require.NoError(t, err)

	m, err := s.freeze()
	require.NoError(t, err)
	assert.Equal(t, "first,second", string(m.data))
	assert.NotEqual(t, mappingFile, m.kind)
	require.NoError(t, m.Close())
}

func TestIndex_hostAddresses(t *testing.T) {
	const text = "::ffff:1.2.3.4 h.example\n1.2.3.4 h.example\nfe80::1 h.example\n" +
		"fe80::1%lo0 h.example\n0.0.0.0 h.example H.example\n"

	b := NewBuilder(nil, "")

	// The index has no zones, so that rule must go to urlfilter.
	assert.Equal(t, "fe80::1%lo0 h.example\n", mustConsume(t, b, 1, text))
	mustConsume(t, b, 2, "1.2.3.4 h.example\n5.6.7.8 h.example\n")

	idx, err := b.Build()
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, idx.Close()) })

	var got []string
	for _, h := range idx.MatchHosts("h.example") {
		got = append(got, fmt.Sprintf("%d %s", h.ListID, h.IP))
	}

	assert.Equal(t, []string{
		"1 ::ffff:1.2.3.4",
		"1 1.2.3.4",
		"1 fe80::1",
		"1 0.0.0.0",
		"2 5.6.7.8",
	}, got)
	assert.Len(t, idx.MatchHosts("H.example"), 1)
}

// TestSpool_cleanupError checks that failing to close a file whose data has
// already been copied is not an error.
func TestSpool_cleanupError(t *testing.T) {
	s := newSpool(t.TempDir())
	_, err := s.Write([]byte("data"))
	require.NoError(t, err)
	require.NoError(t, s.moveToMemory())

	f, err := os.Create(filepath.Join(t.TempDir(), "closed"))
	require.NoError(t, err)
	require.NoError(t, f.Close())

	// Closing the file again fails.
	s.file = f
	s.closeFile()
	assert.Nil(t, s.file)

	m, err := s.freeze()
	require.NoError(t, err)
	assert.Equal(t, "data", string(m.data))
	require.NoError(t, m.Close())
}

// TestBuilder_writeError checks that no rules are lost when the file fails in
// the middle of a build.
func TestBuilder_writeError(t *testing.T) {
	const n = 100_000

	b := NewBuilder(nil, t.TempDir())
	t.Cleanup(b.Close)

	text := &strings.Builder{}
	for i := range n {
		fmt.Fprintf(text, "||d%d.example^\n", i)
	}

	mustConsume(t, b, 1, text.String())
	require.NotEmpty(t, b.runEnds)
	require.NotNil(t, b.spool.file)

	// Replace the file with one that has the same data but is read-only.
	data := make([]byte, b.spool.size)
	require.NoError(t, readFull(b.spool, data))
	name := filepath.Join(t.TempDir(), "readonly")
	require.NoError(t, os.WriteFile(name, data, 0o600))
	require.NoError(t, b.spool.file.Close())

	var err error
	b.spool.file, err = os.Open(name)
	require.NoError(t, err)

	mustConsume(t, b, 1, "||last.example^\n")
	idx, err := b.Build()
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, idx.Close()) })

	assert.Error(t, b.FileErr())
	assert.Equal(t, n+1, idx.Len())
}

// TestIndex_longNames checks the limit of the name length and addresses of one
// name that come from several runs.
func TestIndex_longNames(t *testing.T) {
	b := NewBuilder(nil, t.TempDir())
	t.Cleanup(b.Close)

	long := strings.Repeat("a", maxNameLen)
	assert.Equal(t, "1.1.1.1 b"+long+"\n", mustConsume(t, b, 1, "1.1.1.1 b"+long+"\n"))

	const n = 100
	for i := range n {
		assert.Empty(t, mustConsume(t, b, 1, fmt.Sprintf("10.0.0.%d %s\n", i, long)))
		require.NoError(t, b.flush())
	}

	idx, err := b.Build()
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, idx.Close()) })

	hosts := idx.MatchHosts(long)
	require.Len(t, hosts, n)
	for i, h := range hosts {
		assert.Equal(t, fmt.Sprintf("10.0.0.%d", i), h.IP.String())
	}
}

// TestSpool_mapError checks that the data is copied and the reason is kept when
// the file cannot be mapped.
func TestSpool_mapError(t *testing.T) {
	for _, tc := range []struct {
		err     error
		wantErr error
		name    string
	}{{
		err:     os.ErrPermission,
		wantErr: os.ErrPermission,
		name:    "failure",
	}, {
		err:     errNoFileMapping,
		wantErr: nil,
		name:    "not_implemented",
	}} {
		t.Run(tc.name, func(t *testing.T) {
			s := newSpool(t.TempDir())
			s.mapFile = func(_ *os.File, _ int) (data []byte, err error) { return nil, tc.err }

			_, err := s.Write([]byte("data"))
			require.NoError(t, err)

			m, err := s.freeze()
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, m.Close()) })

			assert.Equal(t, "data", string(m.data))
			assert.NotEqual(t, mappingFile, m.kind)
			assert.ErrorIs(t, s.fileErr, tc.wantErr)
		})
	}
}

// TestSpool_lateRemove checks that a file that could not be unlinked early is
// removed when it is closed.
func TestSpool_lateRemove(t *testing.T) {
	dir := t.TempDir()
	f, err := os.CreateTemp(dir, tempPattern)
	require.NoError(t, err)

	s := &spool{file: f}
	s.Close()

	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	assert.Empty(t, entries)
}

func TestRemoveTemp(t *testing.T) {
	// Use a directory name that is also a pattern.
	dir := filepath.Join(t.TempDir(), "agh[1]")
	require.NoError(t, os.Mkdir(dir, 0o700))

	keep := filepath.Join(dir, "1.txt")
	require.NoError(t, os.WriteFile(keep, nil, 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, ".domainindex-123.tmp"), nil, 0o600))

	require.NoError(t, RemoveTemp(dir))

	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	require.Len(t, entries, 1)
	assert.Equal(t, "1.txt", entries[0].Name())
}
