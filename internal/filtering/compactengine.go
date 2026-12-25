package filtering

import (
	"context"
	"log/slog"
	"path/filepath"

	"github.com/AdguardTeam/AdGuardHome/internal/filtering/compact"
	"github.com/AdguardTeam/AdGuardHome/internal/filtering/rulelist"
	"github.com/AdguardTeam/golibs/logutil/slogutil"
	"github.com/AdguardTeam/urlfilter"
)

// compactEngine adapts [compact.Engine] to the [ruleEngine] interface.  Package
// compact can't import this one, so the types are converted here.
type compactEngine struct {
	*compact.Engine

	// flt is used for its logger and for converting urlfilter results.
	flt *DNSFilter
}

// newCompactEngineBuilder returns a function that builds compact engines.
func (d *DNSFilter) newCompactEngineBuilder(ctx context.Context) (b engineBuilder) {
	tmpDir := ""
	if d.conf.DataDir != "" {
		tmpDir = filepath.Join(d.conf.DataDir, filterDir)
		err := compact.RemoveTemp(tmpDir)
		if err != nil {
			d.logger.WarnContext(ctx, "removing old temporary files", slogutil.KeyError, err)
		}
	}

	return func(ctx context.Context, allow, block []Filter) (e ruleEngine, err error) {
		ce, err := compact.New(ctx, &compact.Config{
			Logger: d.logger,
			TmpDir: tmpDir,
			Allow:  toCompactLists(allow),
			Block:  toCompactLists(block),
		})
		if err != nil {
			// Don't wrap the error, because it's informative enough as is.
			return nil, err
		}

		return &compactEngine{
			Engine: ce,
			flt:    d,
		}, nil
	}
}

// toCompactLists converts filters into lists for a compact engine.
func toCompactLists(filters []Filter) (lists []compact.List) {
	lists = make([]compact.List, 0, len(filters))
	for _, f := range filters {
		lists = append(lists, compact.List{
			FilePath: f.FilePath,
			Data:     f.Data,
			ID:       f.ID,
		})
	}

	return lists
}

// type check
var _ ruleEngine = (*compactEngine)(nil)

// match implements the [ruleEngine] interface for *compactEngine.
func (e *compactEngine) match(
	ctx context.Context,
	req *urlfilter.DNSRequest,
	protectionEnabled bool,
) (res Result, err error) {
	if protectionEnabled {
		m, ok := e.MatchAllow(req)
		if ok && m.Other != nil {
			return e.flt.matchHostProcessAllowList(ctx, req.Hostname, m.Other)
		} else if ok {
			return e.toResult(ctx, req, m), nil
		}
	}

	other, matched := e.MatchOther(req)

	// Check DNS rewrites first.  They apply even if protection is disabled.
	res = e.flt.processDNSResultRewrites(other, req.Hostname)
	if res.Reason != NotFilteredNotFound {
		return res, nil
	}

	if !protectionEnabled {
		return Result{}, nil
	}

	m, ok := e.MatchBlock(req, other, matched)
	if !ok {
		return Result{}, nil
	}

	return e.toResult(ctx, req, m), nil
}

// toResult converts m into a result and logs its rules.
func (e *compactEngine) toResult(
	ctx context.Context,
	req *urlfilter.DNSRequest,
	m compact.Match,
) (res Result) {
	if m.Other != nil {
		res = e.flt.matchHostProcessDNSResult(req.DNSType, m.Other)
	} else {
		res.Reason = FilteredBlockList
		if m.Allow {
			res.Reason = NotFilteredAllowList
		}

		res.IsFiltered = !m.Allow
		for _, r := range m.Rules {
			res.Rules = append(res.Rules, &ResultRule{
				Text:         r.Text,
				IP:           r.IP,
				FilterListID: rulelist.APIID(r.ListID),
			})
		}
	}

	if !e.flt.logger.Enabled(ctx, slog.LevelDebug) {
		return res
	}

	for _, r := range res.Rules {
		e.flt.logger.DebugContext(
			ctx,
			"found rule for host",
			"host", req.Hostname,
			"rule", r.Text,
			"filter_list_id", r.FilterListID,
		)
	}

	return res
}
