package compact

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"

	"github.com/AdguardTeam/AdGuardHome/internal/filtering/compact/domainindex"
	"github.com/AdguardTeam/golibs/errors"
	"github.com/AdguardTeam/golibs/logutil/slogutil"
	"github.com/AdguardTeam/urlfilter/filterlist"
)

// compileLists splits lists into a compact domain index and the rule lists
// that still need urlfilter.  Simple "||domain^", "@@||domain^", and hosts-file
// lines go into the index.  Modifiers, regular expressions, and other syntax
// are returned in other.  tmpDir is the directory for the index and its
// temporary files; if it is not writable, they are kept in memory.
// In that case, fileErr is the reason.
//
// If a list can't be read completely, a warning is logged, and the rules before
// the error are used, which is what urlfilter does.
func compileLists(
	ctx context.Context,
	logger *slog.Logger,
	lists []List,
	tmpDir string,
) (other []filterlist.Interface, idx *domainindex.Index, fileErr, err error) {
	if len(lists) == 0 {
		return nil, nil, nil, nil
	}

	// Read the lists twice instead of keeping them in memory.  The first pass
	// records $badfilter targets, which may be in any list.
	var excluded map[string]struct{}
	for _, l := range lists {
		// Ignore the read error here, since the second pass reports it.
		_, err = readList(l, func(r io.Reader) (err error) {
			excluded, err = domainindex.CollectExcluded(r, excluded)

			return err
		})
		if err != nil {
			return nil, nil, nil, err
		}
	}

	builder := domainindex.NewBuilder(excluded, tmpDir)
	defer builder.Close()

	for _, l := range lists {
		var rest []byte
		var readErr error
		readErr, err = readList(l, func(r io.Reader) (err error) {
			rest, err = builder.Consume(l.ID, r)

			return err
		})
		if err != nil {
			return nil, nil, nil, err
		} else if readErr != nil {
			logger.WarnContext(
				ctx,
				"filtering-rule list is incomplete",
				"id", l.ID,
				"path", l.FilePath,
				slogutil.KeyError, readErr,
			)
		}

		if len(rest) == 0 {
			continue
		}

		other = append(other, filterlist.NewBytes(&filterlist.BytesConfig{
			ID: l.ID,
			// Don't retain the spare capacity.
			RulesText:      bytes.Clone(rest),
			IgnoreCosmetic: true,
		}))
	}

	idx, err = builder.Build()
	if err != nil {
		return nil, nil, nil, fmt.Errorf("building domain index: %w", err)
	}

	return other, idx, builder.FileErr(), nil
}

// readList calls read with the contents of l.  A missing file is an empty list.
// If reading fails, read sees the end of the list, and the error is returned as
// readErr.
func readList(l List, read func(r io.Reader) (err error)) (readErr, err error) {
	defer func() { err = errors.Annotate(err, "reading list %d: %w", l.ID) }()

	if len(l.Data) != 0 {
		return nil, read(bytes.NewReader(l.Data))
	} else if l.FilePath == "" {
		return nil, nil
	}

	// #nosec G304 -- FilePath is a filter location chosen by the configuration.
	f, err := os.Open(l.FilePath)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	defer func() { err = errors.WithDeferred(err, f.Close()) }()

	r := &tolerantReader{r: f}
	err = read(r)

	return r.err, err
}

// tolerantReader is an [io.Reader] that turns errors into the end of the data.
type tolerantReader struct {
	r io.Reader

	// err is the error that has ended the data, if any.
	err error
}

// Read implements the [io.Reader] interface for *tolerantReader.
func (r *tolerantReader) Read(p []byte) (n int, err error) {
	if r.err != nil {
		return 0, io.EOF
	}

	n, err = r.r.Read(p)
	if err != nil && err != io.EOF {
		r.err = err
		err = io.EOF
	}

	return n, err
}
