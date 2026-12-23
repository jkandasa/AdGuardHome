package filtering

import (
	"fmt"
	"io/fs"
	"os"

	"github.com/AdguardTeam/AdGuardHome/internal/filtering/domainindex"
	"github.com/AdguardTeam/golibs/errors"
	"github.com/AdguardTeam/urlfilter/filterlist"
)

// compileFilters splits filters into a compact domain index and the rule lists
// that still need urlfilter.  Simple "||domain^", "@@||domain^", and hosts-file
// lines go into the index.  Modifiers, regular expressions, and other syntax
// stay in the returned lists.
func compileFilters(
	filters []Filter,
) (lists []filterlist.Interface, idx *domainindex.Index, err error) {
	if len(filters) == 0 {
		return nil, nil, nil
	}

	// Scan twice so only one list is in memory at a time.  The first pass
	// records $badfilter targets; the second pass builds the index.
	var excluded map[string]struct{}
	for _, flt := range filters {
		var data []byte
		data, err = readFilter(flt)
		if err != nil {
			return nil, nil, err
		}

		excluded = domainindex.CollectExcluded(data, excluded)
	}

	builder := domainindex.NewBuilder(excluded)
	for _, flt := range filters {
		var data []byte
		data, err = readFilter(flt)
		if err != nil {
			return nil, nil, err
		}

		if len(data) == 0 {
			continue
		}

		complex := builder.Consume(flt.ID, data)
		if len(complex) == 0 {
			continue
		}

		lists = append(lists, filterlist.NewBytes(&filterlist.BytesConfig{
			ID:             flt.ID,
			RulesText:      complex,
			IgnoreCosmetic: true,
		}))
	}

	idx, err = builder.Build()
	if err != nil {
		return nil, nil, fmt.Errorf("building domain index: %w", err)
	}

	return lists, idx, nil
}

// readFilter returns the rule-list bytes for flt.  A missing file is an empty
// list, matching the previous loader.
func readFilter(flt Filter) (data []byte, err error) {
	if len(flt.Data) != 0 {
		return flt.Data, nil
	}

	if flt.FilePath == "" {
		return nil, nil
	}

	// #nosec G304 -- FilePath is a filter location chosen by the configuration.
	data, err = os.ReadFile(flt.FilePath)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	} else if err != nil {
		return nil, fmt.Errorf("reading filter file %q: %w", flt.FilePath, err)
	}

	return data, nil
}
