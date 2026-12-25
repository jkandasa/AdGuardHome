package filtering

import (
	"bytes"
	"fmt"
	"io"
	"io/fs"
	"os"

	"github.com/AdguardTeam/AdGuardHome/internal/filtering/domainindex"
	"github.com/AdguardTeam/golibs/errors"
	"github.com/AdguardTeam/urlfilter/filterlist"
)

// compileFilters splits filters into a compact domain index and the rule lists
// that still need urlfilter.  Simple "||domain^", "@@||domain^", and hosts-file
// lines go into the index.  Modifiers, regular expressions, and other syntax
// stay in the returned lists.  tmpDir is the directory for the index and its
// temporary files; if it is not writable, they are kept in memory.
// In that case, fileErr is the reason.
func compileFilters(
	filters []Filter,
	tmpDir string,
) (lists []filterlist.Interface, idx *domainindex.Index, fileErr, err error) {
	if len(filters) == 0 {
		return nil, nil, nil, nil
	}

	// Read the lists twice instead of keeping them in memory.  The first pass
	// records $badfilter targets, which may be in any list.
	var excluded map[string]struct{}
	for _, flt := range filters {
		err = readFilter(flt, func(r io.Reader) (err error) {
			excluded, err = domainindex.CollectExcluded(r, excluded)

			return err
		})
		if err != nil {
			return nil, nil, nil, err
		}
	}

	builder := domainindex.NewBuilder(excluded, tmpDir)
	defer builder.Close()

	for _, flt := range filters {
		var rest []byte
		err = readFilter(flt, func(r io.Reader) (err error) {
			rest, err = builder.Consume(flt.ID, r)

			return err
		})
		if err != nil {
			return nil, nil, nil, err
		}

		if len(rest) == 0 {
			continue
		}

		lists = append(lists, filterlist.NewBytes(&filterlist.BytesConfig{
			ID: flt.ID,
			// Don't retain the spare capacity.
			RulesText:      bytes.Clone(rest),
			IgnoreCosmetic: true,
		}))
	}

	idx, err = builder.Build()
	if err != nil {
		return nil, nil, nil, fmt.Errorf("building domain index: %w", err)
	}

	return lists, idx, builder.FileErr(), nil
}

// readFilter calls read with the contents of flt.  A missing file is an empty
// list.
func readFilter(flt Filter, read func(r io.Reader) (err error)) (err error) {
	defer func() { err = errors.Annotate(err, "reading filter %d: %w", flt.ID) }()

	if len(flt.Data) != 0 {
		return read(bytes.NewReader(flt.Data))
	} else if flt.FilePath == "" {
		return nil
	}

	// #nosec G304 -- FilePath is a filter location chosen by the configuration.
	f, err := os.Open(flt.FilePath)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	defer func() { err = errors.WithDeferred(err, f.Close()) }()

	return read(f)
}
